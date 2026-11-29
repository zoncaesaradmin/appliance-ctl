package recoveryset

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubernetesPostgresExporterStreamsCustomDump(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database.dump")
	var got []string
	e := KubernetesPostgresExporter{Kubeconfig: "/kube", Namespace: "ace-infra", StatefulSet: "platform-postgres", Image: "registry.local/postgres@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Stream: func(_ context.Context, destination, name string, args ...string) error {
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
	e := KubernetesPostgresExporter{Kubeconfig: "/kube", Namespace: "ace-infra", Image: "registry.local/postgres@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Apply: func(_ context.Context, input []byte, name string, args ...string) (string, error) {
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
	for _, want := range []string{"apply -f -", "pg_restore --list", "delete pod recovery-verify-bbbbbbbbbbbb"} {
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
}
