package recoveryset

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
)

var cnpgPodName = regexp.MustCompile(`^platform-postgres-ha-[1-9][0-9]*$`)

// CNPGPrimary selects the observed primary from the verified cluster's status.
// The subsequent SQL operation verifies it is still writable, so an
// intervening failover fails the operation instead of using a standby.
func CNPGPrimary(ctx context.Context, run cli.Runner, kubeconfig, namespace string) (string, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "cluster.postgresql.cnpg.io/platform-postgres-ha", "-o", "json")
	if err != nil {
		return "", err
	}
	var cluster struct {
		Status struct {
			CurrentPrimary string `json:"currentPrimary"`
			ReadyInstances int    `json:"readyInstances"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &cluster); err != nil {
		return "", err
	}
	if cluster.Status.ReadyInstances < 1 || !cnpgPodName.MatchString(cluster.Status.CurrentPrimary) {
		return "", fmt.Errorf("recovery set: CNPG has no observed ready primary")
	}
	return cluster.Status.CurrentPrimary, nil
}

const cnpgSocket = `export PGHOST=/controller/run POSTGRES_USER=postgres POSTGRES_DB=controlplane
test "$(psql -At -U postgres -d postgres -c 'SELECT pg_is_in_recovery()')" = f
`

func cnpgDumpCommand() string {
	// CNPG mounts a private, postgres-owned scratch directory at /controller/run.
	// The container root filesystem, including /tmp, is read-only.
	return "set -eu\n" + cnpgSocket + `umask 077
dumpdir="$(mktemp -d /controller/run/zon-recovery.XXXXXX)"
trap 'rm -rf "$dumpdir"' EXIT
` + databaseDumpCommand() + "\n" + cnpgSocket
}

// RestoreCNPG restores into the fresh, reconciled CNPG databases before the
// application Deployments are started. CNPG manages passwords and extension
// ownership, so restore only logical objects under the database owner.
// --clean --if-exists makes interrupted restoration retryable, while the
// caller must enforce the fresh/recovery bootstrap gate.
func RestoreCNPG(ctx context.Context, run cli.Runner, copy cli.FileInputRunner, kubeconfig, namespace, dumpPath string) error {
	primary, err := CNPGPrimary(ctx, run, kubeconfig, namespace)
	if err != nil {
		return err
	}
	base := []string{"--kubeconfig", kubeconfig, "--namespace", namespace, "exec"}
	if copy == nil {
		copy = cli.ExecFileInput
	}
	if err := copy(ctx, dumpPath, "kubectl", append(append([]string{}, base...), "-i", primary, "-c", "postgres", "--", "sh", "-ec", "umask 077; cat > /controller/run/zon-recovery-set.dump")...); err != nil {
		return fmt.Errorf("CNPG restore: copy logical artifact: %w", err)
	}
	_, err = run(ctx, "kubectl", append(append([]string{}, base...), primary, "-c", "postgres", "--", "sh", "-ec", cnpgRestoreCommand())...)
	if err != nil {
		return fmt.Errorf("CNPG restore: %w", err)
	}
	return nil
}

func cnpgRestoreCommand() string {
	return "set -eu\n" + cnpgSocket + `umask 077
dumpdir="$(mktemp -d /controller/run/zon-restore.XXXXXX)"
trap 'rm -rf "$dumpdir" /controller/run/zon-recovery-set.dump' EXIT
if tar -tf /controller/run/zon-recovery-set.dump >/dev/null 2>&1; then
  tar -xf /controller/run/zon-recovery-set.dump -C "$dumpdir"
else
  cp /controller/run/zon-recovery-set.dump "$dumpdir/controlplane.dump"
fi
test -s "$dumpdir/controlplane.dump"
for database in controlplane geodata provider offering; do
  dump="$dumpdir/$database.dump"
  [ -s "$dump" ] || continue
  owner="$database"
  [ "$database" != geodata ] || owner=geo
  # Extensions are installed declaratively as postgres before this gate.
  # It is not safe for the application role to recreate them or load
  # extension-owned spatial_ref_sys rows a second time.
  pg_restore --list "$dump" | grep -v ' EXTENSION ' | grep -v ' TABLE DATA public spatial_ref_sys ' > "$dump.list"
  pg_restore --exit-on-error --clean --if-exists --no-owner --no-acl --role="$owner" --use-list="$dump.list" -U postgres -d "$database" "$dump"
  psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "REVOKE CONNECT ON DATABASE \"$database\" FROM PUBLIC"
done
` + miniAppRestoreCommand() + `
test "$(psql -At -U postgres -d postgres -c 'SELECT pg_is_in_recovery()')" = f
`
}
