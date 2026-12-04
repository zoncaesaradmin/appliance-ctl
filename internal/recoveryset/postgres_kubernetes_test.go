package recoveryset

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubernetesPostgresExporterStreamsCustomDump(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database.dump")
	var got []string
	e := KubernetesPostgresExporter{Kubeconfig: "/kube", Namespace: "ace-infra", StatefulSet: "platform-postgres", Image: "registry.local/postgis@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Stream: func(_ context.Context, destination, name string, args ...string) error {
		if name != "kubectl" || destination != path {
			t.Fatalf("stream target %q %q", name, destination)
		}
		got = args
		return os.WriteFile(destination, []byte("dump"), 0o600)
	}}
	artifact, err := e.Export(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{"exec statefulset/platform-postgres", "-c postgres", "pg_dump --format=custom"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("command %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "POSTGRES_PASSWORD") {
		t.Fatalf("password must not appear in host command: %q", joined)
	}
	if artifact.Engine != "postgres" || artifact.Format != "custom" || len(artifact.SHA256) != 64 {
		t.Fatalf("artifact %#v", artifact)
	}
}

func TestKubernetesPostgresExporterVerifiesInDisposablePod(t *testing.T) {
	var calls []string
	var applied []byte
	var copied string
	e := KubernetesPostgresExporter{Kubeconfig: "/kube", Namespace: "ace-infra", Image: "registry.local/postgis@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Apply: func(_ context.Context, input []byte, name string, args ...string) (string, error) {
		applied = append([]byte(nil), input...)
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}, Run: func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}, Copy: func(_ context.Context, source, name string, args ...string) error {
		copied = source + " -> " + name + " " + strings.Join(args, " ")
		return nil
	}}
	a := DatabaseArtifact{Engine: "postgres", Format: "custom", Path: "/tmp/database.dump", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	if err := e.VerifyRestore(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{"apply -f -", "pg_isready", "pg_restore --list", "delete pod recovery-verify-bbbbbbbbbbbb"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("calls missing %q:\n%s", want, joined)
		}
	}
	if !strings.Contains(copied, "exec -i recovery-verify-bbbbbbbbbbbb") || !strings.Contains(copied, "cat > /tmp/database.dump") {
		t.Fatalf("unexpected streamed copy: %s", copied)
	}
	for _, want := range []string{"runAsNonRoot", "runAsUser", "RuntimeDefault", "memory", "256Mi"} {
		if !strings.Contains(string(applied), want) {
			t.Fatalf("restricted verifier manifest missing %q: %s", want, applied)
		}
	}
	for _, want := range []string{"initdb -D", "/var/lib/postgresql/data/pgdata", "exec postgres -D", "unix_socket_directories", `"name":"PGHOST","value":"/tmp"`} {
		if !strings.Contains(string(applied), want) {
			t.Fatalf("restricted verifier startup command missing %q: %s", want, applied)
		}
	}
	if strings.Contains(string(applied), "initContainers") || strings.Contains(string(applied), `"runAsUser":0`) {
		t.Fatalf("verifier must not require a root init container: %s", applied)
	}
	if strings.Contains(string(applied), `"mountPath":"/var/run/postgresql"`) || strings.Contains(string(applied), `"name":"run"`) {
		t.Fatalf("verifier must use the image-owned PostgreSQL runtime directory: %s", applied)
	}
}

func TestKubernetesPostgresVerifierRetriesTransientCopyReset(t *testing.T) {
	var copyAttempts int
	var waitCalls int
	e := KubernetesPostgresExporter{
		Kubeconfig: "/kube",
		Namespace:  "ace-infra",
		Image:      "registry.local/postgis@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Apply: func(_ context.Context, _ []byte, _ string, _ ...string) (string, error) {
			return "", nil
		},
		Run: func(_ context.Context, _ string, args ...string) (string, error) {
			if strings.Contains(strings.Join(args, " "), "wait --for=condition=Ready") {
				waitCalls++
			}
			return "", nil
		},
		Copy: func(_ context.Context, _ string, _ string, _ ...string) error {
			copyAttempts++
			if copyAttempts < 3 {
				return fmt.Errorf("cli: kubectl exec: connection reset by peer")
			}
			return nil
		},
	}
	artifact := DatabaseArtifact{Engine: "postgres", Format: "custom", Path: "/tmp/database.dump", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	if err := e.VerifyRestore(context.Background(), artifact); err != nil {
		t.Fatal(err)
	}
	if copyAttempts != 3 || waitCalls != 1 {
		t.Fatalf("copy attempts=%d readiness checks=%d, want 3 and 1", copyAttempts, waitCalls)
	}
}

func TestRetryableVerifierStreamError(t *testing.T) {
	if !retryableVerifierStreamError(fmt.Errorf("error reading from error stream: connection reset by peer")) {
		t.Fatal("connection reset should be retryable")
	}
	if !retryableVerifierStreamError(fmt.Errorf("failed to create exec \\\"abc\\\": task 123 not found")) {
		t.Fatal("lost runtime exec task should be retryable")
	}
	if retryableVerifierStreamError(fmt.Errorf("pod does not exist")) {
		t.Fatal("missing pod should not be classified as a transient stream error")
	}
	if retryableVerifierStreamError(fmt.Errorf("container not found")) {
		t.Fatal("missing container should not be classified as a transient stream error")
	}
}

func TestDatabaseRestoreRecreatesControlPlaneDatabase(t *testing.T) {
	command := DatabaseRestoreCommand()
	for _, want := range []string{
		`ALTER ROLE %I WITH LOGIN PASSWORD %L`,
		`-d postgres -c "SELECT pg_terminate_backend(pid)`,
		`DROP DATABASE IF EXISTS \"$POSTGRES_DB\"`,
		`CREATE DATABASE \"$POSTGRES_DB\" OWNER \"$POSTGRES_USER\"`,
		`grep -v ' TABLE DATA public spatial_ref_sys '`,
		`pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION '`,
		`--use-list="/tmp/recovery-dbs/$database.list"`,
	} {
		if !strings.Contains(command, want) {
			t.Fatalf("database restore command missing %q:\n%s", want, command)
		}
	}
	if strings.Contains(command, "DROP SCHEMA public CASCADE") {
		t.Fatalf("database restore must not leave non-public PostGIS schemas behind:\n%s", command)
	}
}

func TestDatabaseVerifyRestoreCreatesApplicationRoles(t *testing.T) {
	command := databaseVerifyRestoreCommand()
	for _, want := range []string{
		"for role in geo provider offering; do",
		`SELECT 1 FROM pg_roles WHERE rolname = '$role'`,
		`CREATE ROLE \"$role\" NOLOGIN`,
		`CREATE EXTENSION IF NOT EXISTS postgis`,
		`CREATE EXTENSION IF NOT EXISTS pgcrypto`,
		`--use-list="/tmp/recovery-dbs/$database.list"`,
		`pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION '`,
		`grep -v ' TABLE DATA public spatial_ref_sys '`,
	} {
		if !strings.Contains(command, want) {
			t.Fatalf("database verifier command missing %q:\n%s", want, command)
		}
	}
	if strings.Index(command, "CREATE ROLE") > strings.Index(command, "for database in geodata provider offering; do") {
		t.Fatalf("database verifier must create application roles before creating databases:\n%s", command)
	}
}
