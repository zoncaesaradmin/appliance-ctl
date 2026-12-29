package recoveryset

import (
	"context"
	"strings"
	"testing"
)

func TestCNPGPrimaryAndRestore(t *testing.T) {
	ctx := context.Background()
	primaryStatus := `{"status":{"currentPrimary":"platform-postgres-ha-3","readyInstances":2}}`
	run := func(_ context.Context, name string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), " get ") {
			return primaryStatus, nil
		}
		joined := strings.Join(args, " ")
		for _, required := range []string{"platform-postgres-ha-3", "pg_is_in_recovery", "--role=", "--exit-on-error", "--no-owner", "/controller/run/zon-restore."} {
			if !strings.Contains(joined, required) {
				t.Fatalf("restore missing %s", required)
			}
		}
		return "", nil
	}
	copy := func(_ context.Context, source, name string, args ...string) error {
		if source != "artifact.dump" || !strings.Contains(strings.Join(args, " "), "platform-postgres-ha-3") ||
			!strings.Contains(strings.Join(args, " "), "/controller/run/zon-recovery-set.dump") {
			t.Fatal("restore did not target observed primary")
		}
		return nil
	}
	if err := RestoreCNPG(ctx, run, copy, "kubeconfig", "ace-infra", "artifact.dump"); err != nil {
		t.Fatal(err)
	}
	primaryStatus = `{"status":{"currentPrimary":"platform-postgres-ha-3","readyInstances":0}}`
	if _, err := CNPGPrimary(ctx, run, "kubeconfig", "ace-infra"); err == nil {
		t.Fatal("unready primary accepted")
	}
	for _, required := range []string{"PGHOST=/controller/run", "mktemp -d /controller/run/zon-recovery.", "pg_is_in_recovery", "pg_dump", "tar -C"} {
		if !strings.Contains(cnpgDumpCommand(), required) {
			t.Fatalf("dump missing %s", required)
		}
	}
}
