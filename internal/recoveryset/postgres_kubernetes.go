package recoveryset

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
)

// The apiserver exec stream can be reset independently of the verifier pod's
// readiness.  Keep retries bounded, but do not issue another long kubectl
// wait after a reset: that wait uses the same fragile API stream and can turn
// a recoverable interruption into a fatal context kill.
const verifierCopyAttempts = 5

// KubernetesPostgresExporter runs pg_dump inside the database container, so
// credentials remain Kubernetes Secret-backed environment variables and never
// cross the host command line. Its stdout is streamed to the protected path.
type KubernetesPostgresExporter struct {
	Kubeconfig, Namespace, StatefulSet string
	Image                              string
	RequiredMiniAppDatabases           []string
	CNPG                               bool
	Stream                             func(context.Context, string, string, ...string) error
	Copy                               cli.FileInputRunner
	Run                                cli.Runner
	Apply                              cli.InputRunner
}

func (e KubernetesPostgresExporter) Export(ctx context.Context, destination string) (DatabaseArtifact, error) {
	if e.Stream == nil {
		e.Stream = cli.ExecToFile
	}
	if e.Kubeconfig == "" || e.Namespace == "" || e.StatefulSet == "" || !strings.HasPrefix(e.Image, "registry.local/postgis@sha256:") {
		return DatabaseArtifact{}, fmt.Errorf("recovery set: Kubernetes PostgreSQL exporter is incomplete")
	}
	target := "statefulset/" + e.StatefulSet
	command := databaseDumpCommand()
	if e.CNPG {
		run := e.Run
		if run == nil {
			run = cli.Exec
		}
		primary, err := CNPGPrimary(ctx, run, e.Kubeconfig, e.Namespace)
		if err != nil {
			return DatabaseArtifact{}, err
		}
		target = "pod/" + primary
		command = cnpgDumpCommand()
	}
	args := []string{"--kubeconfig", e.Kubeconfig, "--namespace", e.Namespace, "exec", target, "-c", "postgres", "--", "sh", "-ec", command}
	if err := e.Stream(ctx, destination, "kubectl", args...); err != nil {
		return DatabaseArtifact{}, fmt.Errorf("recovery set: pg_dump: %w", err)
	}
	if err := RequireMiniAppDatabaseDumps(destination, e.RequiredMiniAppDatabases); err != nil {
		return DatabaseArtifact{}, err
	}
	sum, err := ChecksumFile(destination)
	if err != nil {
		return DatabaseArtifact{}, fmt.Errorf("recovery set: checksum logical dump: %w", err)
	}
	return DatabaseArtifact{Engine: "postgres", Format: "custom", Path: destination, SHA256: sum}, nil
}

func (e KubernetesPostgresExporter) VerifyRestore(ctx context.Context, artifact DatabaseArtifact) error {
	return e.verifyRestore(ctx, artifact)
}

func (e KubernetesPostgresExporter) verifyRestore(ctx context.Context, artifact DatabaseArtifact) error {
	if e.Run == nil {
		e.Run = cli.Exec
	}
	if e.Apply == nil {
		e.Apply = cli.ExecInput
	}
	if e.Copy == nil {
		e.Copy = cli.ExecFileInput
	}
	if e.Kubeconfig == "" || e.Namespace == "" || !strings.HasPrefix(e.Image, "registry.local/postgis@sha256:") {
		return fmt.Errorf("recovery set: Kubernetes PostgreSQL verifier is incomplete")
	}
	if artifact.Engine != "postgres" || artifact.Format != "custom" || artifact.Path == "" || len(artifact.SHA256) < 12 {
		return fmt.Errorf("recovery set: unsupported database artifact")
	}
	if err := RequireMiniAppDatabaseDumps(artifact.Path, e.RequiredMiniAppDatabases); err != nil {
		return err
	}
	name := "recovery-verify-" + artifact.SHA256[:12]
	base := []string{"--kubeconfig", e.Kubeconfig, "--namespace", e.Namespace}
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "labels": map[string]string{"app.kubernetes.io/name": "platform-postgres-recovery-verify"}},
		"spec": map[string]any{
			"restartPolicy": "Never", "automountServiceAccountToken": false,
			"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 999, "runAsGroup": 999, "fsGroup": 999, "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": map[string]string{"type": "RuntimeDefault"}},
			"containers": []any{map[string]any{
				"name": "postgres", "image": e.Image, "imagePullPolicy": "IfNotPresent",
				// The PostGIS image's postgres user is uid 999. Restricted pods
				// cannot chown a fresh emptyDir, so initialize PGDATA directly
				// as that user and then exec postgres.
				"command":         []string{"sh", "-ec"},
				"args":            []string{"if [ ! -s \"$PGDATA/PG_VERSION\" ]; then initdb -D \"$PGDATA\" --auth=trust; fi; exec postgres -D \"$PGDATA\" -c unix_socket_directories=\"$PGHOST\""},
				"env":             []map[string]string{{"name": "POSTGRES_HOST_AUTH_METHOD", "value": "trust"}, {"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"}, {"name": "PGHOST", "value": "/tmp"}},
				"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": map[string][]string{"drop": {"ALL"}}},
				"resources":       map[string]any{"requests": map[string]string{"cpu": "25m", "memory": "64Mi"}, "limits": map[string]string{"cpu": "250m", "memory": "256Mi"}},
				"volumeMounts":    []map[string]string{{"name": "data", "mountPath": "/var/lib/postgresql/data"}, {"name": "tmp", "mountPath": "/tmp"}},
			}},
			"volumes": []map[string]any{{"name": "data", "emptyDir": map[string]any{}}, {"name": "tmp", "emptyDir": map[string]any{}}},
		},
	})
	if err != nil {
		return fmt.Errorf("recovery set: encode verifier pod: %w", err)
	}
	if _, err := e.Apply(ctx, manifest, "kubectl", append(base, "apply", "-f", "-")...); err != nil {
		return fmt.Errorf("recovery set: create isolated PostgreSQL verifier: %w", err)
	}
	defer func() {
		_, _ = e.Run(context.Background(), "kubectl", append(base, "delete", "pod", name, "--ignore-not-found")...)
	}()
	waitCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if _, err := e.Run(waitCtx, "kubectl", append(base, "wait", "--for=condition=Ready", "pod/"+name, "--timeout=90s")...); err != nil {
		return fmt.Errorf("recovery set: wait for isolated PostgreSQL verifier: %w", err)
	}
	// Stream over exec stdin instead of kubectl cp's tar/SPDY path. The latter
	// can reset the K3s API stream even when the verifier pod is Ready. The
	// exec stream can still be interrupted by a transient apiserver/K3s reset;
	// retry the idempotent overwrite while the verifier pod remains isolated.
	copyArgs := append(base, "exec", "-i", name, "-c", "postgres", "--", "sh", "-ec", "cat > /tmp/database.dump")
	var copyErr error
	for attempt := 1; attempt <= verifierCopyAttempts; attempt++ {
		copyErr = e.Copy(ctx, artifact.Path, "kubectl", copyArgs...)
		if copyErr == nil {
			// kubectl can report a successful exec after the apiserver has
			// accepted the stream but before any bytes reach the container.
			// Verify the remote file before attempting pg_restore so an empty
			// stream is retried instead of being treated as a corrupt backup.
			if _, verifyErr := e.Run(ctx, "kubectl", append(base, "exec", name, "-c", "postgres", "--", "sh", "-ec", "test -s /tmp/database.dump")...); verifyErr == nil {
				break
			} else {
				copyErr = fmt.Errorf("recovery set: verifier dump is empty: %w", verifyErr)
			}
		}
		if (!retryableVerifierStreamError(copyErr) && !strings.Contains(copyErr.Error(), "verifier dump is empty")) || attempt == verifierCopyAttempts {
			return fmt.Errorf("recovery set: copy logical dump to verifier: %w", copyErr)
		}
		// The initial readiness gate above establishes the pod/container.  A
		// failed copy only means that this particular exec stream was reset;
		// retry the idempotent overwrite directly.  If the pod has actually
		// disappeared, kubectl returns a non-transient error and we fail closed.
		timer := time.NewTimer(time.Duration(1<<(attempt-1)) * 500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("recovery set: copy logical dump to verifier: %w", ctx.Err())
		case <-timer.C:
		}
	}
	restore := "for i in $(seq 1 60); do pg_isready -h \"$PGHOST\" -U postgres >/dev/null 2>&1 && break; sleep 1; done; pg_isready -h \"$PGHOST\" -U postgres >/dev/null && " + databaseVerifyRestoreCommand()
	if _, err := e.Run(ctx, "kubectl", append(base, "exec", name, "-c", "postgres", "--", "sh", "-ec", restore)...); err != nil {
		return fmt.Errorf("recovery set: restore logical dump in verifier: %w", err)
	}
	return nil
}

func databaseDumpCommand() string {
	return `set -eu
dumpdir="${dumpdir:-/tmp}"
pg_dump --format=custom --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f "$dumpdir/controlplane.dump"
files=controlplane.dump
for database in geodata provider offering; do
  exists="$(psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT 1 FROM pg_database WHERE datname = '$database'")"
  if [ "$exists" = 1 ]; then
    pg_dump --format=custom --no-owner --no-acl -U "$POSTGRES_USER" -d "$database" -f "$dumpdir/$database.dump"
    files="$files $database.dump"
  fi
done
mini_apps="$(psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -tAc "SELECT datname FROM pg_database WHERE datname ~ '^zonapp_[a-z][a-z0-9_]{1,39}$' ORDER BY datname")"
for database in $mini_apps; do
  pg_dump --format=custom --no-owner --no-acl -U "$POSTGRES_USER" -d "$database" -f "$dumpdir/$database.dump"
  files="$files $database.dump"
done
tar -C "$dumpdir" -cf - $files`
}

// DatabaseRestoreCommand loads a platform dump. A tar containing
// controlplane.dump and optional geodata.dump restores both databases. A
// single custom-format dump restores only the control-plane database.
func DatabaseRestoreCommand() string {
	return `set -eu
# The Kubernetes connection Secret is authoritative for the restored
# workload. A logical dump does not contain cluster-level role passwords, so
# an existing PostgreSQL data directory can otherwise leave the role password
# out of sync with the Secret rendered by Helm.
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
  -v target_user="$POSTGRES_USER" -v target_password="$POSTGRES_PASSWORD" <<'SQL'
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'target_user', :'target_password') \gexec
SQL
if tar -tf /tmp/recovery-set.dump >/dev/null 2>&1; then
  mkdir -p /tmp/recovery-dbs
  tar -xf /tmp/recovery-set.dump -C /tmp/recovery-dbs
  # Recreate the database instead of clearing only public.  PostGIS owns
  # schemas such as topology outside public; leaving those behind makes a
  # valid dump fail when pg_restore recreates them.
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$POSTGRES_DB' AND pid <> pg_backend_pid();"
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS \"$POSTGRES_DB\";"
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "CREATE DATABASE \"$POSTGRES_DB\" OWNER \"$POSTGRES_USER\";"
  pg_restore --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB" /tmp/recovery-dbs/controlplane.dump
  for database in geodata provider offering; do
    if [ -s "/tmp/recovery-dbs/$database.dump" ]; then
      owner="$database"
      [ "$database" = geodata ] && owner=geo
      psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$database' AND pid <> pg_backend_pid();"
      psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "DROP DATABASE IF EXISTS \"$database\""
      psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE \"$database\" OWNER \"$owner\""
      if [ "$database" = geodata ]; then
        psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS postgis'
        psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto'
        pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION ' | grep -v ' TABLE DATA public spatial_ref_sys ' > "/tmp/recovery-dbs/$database.list"
        pg_restore --use-list="/tmp/recovery-dbs/$database.list" --no-owner --no-acl --role="$owner" -U "$POSTGRES_USER" -d "$database" "/tmp/recovery-dbs/$database.dump"
      else
        psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto'
        pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION ' > "/tmp/recovery-dbs/$database.list"
        pg_restore --use-list="/tmp/recovery-dbs/$database.list" --no-owner --no-acl --role="$owner" -U "$POSTGRES_USER" -d "$database" "/tmp/recovery-dbs/$database.dump"
      fi
    fi
  done
  dumpdir=/tmp/recovery-dbs
` + miniAppRestoreCommand() + `
  rm -rf /tmp/recovery-set.dump /tmp/recovery-dbs
else
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$POSTGRES_DB' AND pid <> pg_backend_pid();"
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS \"$POSTGRES_DB\";"
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "CREATE DATABASE \"$POSTGRES_DB\" OWNER \"$POSTGRES_USER\";"
  pg_restore --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB" /tmp/recovery-set.dump
  rm -f /tmp/recovery-set.dump
fi`
}

func databaseVerifyRestoreCommand() string {
	return `if tar -tf /tmp/database.dump >/dev/null 2>&1; then
  mkdir -p /tmp/recovery-dbs
  tar -xf /tmp/database.dump -C /tmp/recovery-dbs
  pg_restore --list /tmp/recovery-dbs/controlplane.dump >/dev/null
  pg_restore --no-owner --no-acl -U postgres -d postgres /tmp/recovery-dbs/controlplane.dump
  for role in geo provider offering; do
    if ! psql -v ON_ERROR_STOP=1 -U postgres -d postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$role'" | grep -q 1; then
      psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "CREATE ROLE \"$role\" NOLOGIN"
    fi
  done
  for database in geodata provider offering; do
    if [ -s "/tmp/recovery-dbs/$database.dump" ]; then
      owner="$database"
      [ "$database" = geodata ] && owner=geo
      psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "CREATE DATABASE \"$database\" OWNER \"$owner\""
      if [ "$database" = geodata ]; then
        psql -v ON_ERROR_STOP=1 -U postgres -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS postgis'
        psql -v ON_ERROR_STOP=1 -U postgres -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto'
        pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION ' | grep -v ' TABLE DATA public spatial_ref_sys ' > "/tmp/recovery-dbs/$database.list"
        pg_restore --use-list="/tmp/recovery-dbs/$database.list" --no-owner --no-acl --role="$owner" -U postgres -d "$database" "/tmp/recovery-dbs/$database.dump"
      else
        psql -v ON_ERROR_STOP=1 -U postgres -d "$database" -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto'
        pg_restore -l "/tmp/recovery-dbs/$database.dump" | grep -v ' EXTENSION ' > "/tmp/recovery-dbs/$database.list"
        pg_restore --use-list="/tmp/recovery-dbs/$database.list" --no-owner --no-acl --role="$owner" -U postgres -d "$database" "/tmp/recovery-dbs/$database.dump"
      fi
    fi
  done
  dumpdir=/tmp/recovery-dbs
  export POSTGRES_USER=postgres
` + miniAppRestoreCommand() + `
else
  pg_restore --list /tmp/database.dump >/dev/null && pg_restore --no-owner --no-acl -U postgres -d postgres /tmp/database.dump
fi`
}

func retryableVerifierStreamError(err error) bool {
	message := strings.ToLower(err.Error())
	// K3s/containerd can lose the short-lived exec task while the pod remains
	// Ready.  Keep this narrower than a generic "not found" match so a pod
	// deletion or missing container still fails closed.
	if strings.Contains(message, "failed to create exec") &&
		strings.Contains(message, "task ") && strings.Contains(message, " not found") {
		return true
	}
	for _, marker := range []string{
		"connection reset by peer",
		"connection refused",
		"error reading from error stream",
		"unexpected eof",
		"i/o timeout",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func RestorePostgresProvider(ctx context.Context, run cli.Runner, copy cli.FileInputRunner, kubeconfig, namespace, dumpPath string, cnpg bool, requiredMiniApps ...string) error {
	if err := RequireMiniAppDatabaseDumps(dumpPath, requiredMiniApps); err != nil {
		return err
	}
	if cnpg {
		if info, err := os.Stat(dumpPath); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("install: recovery-set database artifact is missing or invalid")
		}
		return RestoreCNPG(ctx, run, copy, kubeconfig, namespace, dumpPath)
	}
	return restoreBootstrapPostgres(ctx, run, copy, kubeconfig, namespace, dumpPath)
}

func restoreBootstrapPostgres(ctx context.Context, run cli.Runner, copyFile cli.FileInputRunner, kubeconfig, namespace, dumpPath string) error {
	if info, err := os.Stat(dumpPath); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("install: recovery-set database artifact is missing or invalid")
	}
	const pod = "platform-postgres-0"
	if copyFile == nil {
		copyFile = cli.ExecFileInput
	}
	if err := copyFile(ctx, dumpPath, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "exec", "-i", pod, "-c", "postgres", "--", "sh", "-ec", "cat > /tmp/recovery-set.dump"); err != nil {
		return fmt.Errorf("install: copy recovery-set database artifact: %w", err)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "exec", pod, "-c", "postgres", "--", "sh", "-ec", DatabaseRestoreCommand()); err != nil {
		return fmt.Errorf("install: restore recovery-set database artifact: %w", err)
	}
	return nil
}
