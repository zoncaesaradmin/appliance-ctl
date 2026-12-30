package upgrade

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestAutomationMigrationQuiescesBeforeUsingRetainedClaim(t *testing.T) {
	var calls []string
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		call := strings.Join(args, " ")
		calls = append(calls, call)
		switch {
		case strings.Contains(call, "get pods"):
			return `{"items":[]}`, nil
		case strings.Contains(call, "get pod") && strings.Contains(call, "--ignore-not-found"):
			return "", nil
		case strings.Contains(call, "get pod") && strings.Contains(call, "jsonpath"):
			return "Succeeded", nil
		case strings.Contains(call, "apply -f"):
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				t.Fatal(err)
			}
			var list struct{ Items []json.RawMessage }
			if err := json.Unmarshal(data, &list); err != nil {
				t.Fatal(err)
			}
			if len(list.Items) != 4 {
				t.Fatalf("expected restricted policies and migration pod, got %d", len(list.Items))
			}
			pod := string(list.Items[3])
			for _, want := range []string{`"claimName":"automation-runtime-data"`, `"readOnly":true`, `"command":["/appliance-automation-runtime","migrate-legacy-state"]`, `"image":"signed:image"`, `"name":"controlplane-database-connection"`, `"automountServiceAccountToken":false`} {
				if !strings.Contains(pod, want) {
					t.Fatalf("missing %s in migration pod", want)
				}
			}
		}
		return "", nil
	}
	if err := migrateAutomationState(context.Background(), run, "fixture", "signed:image"); err != nil {
		t.Fatal(err)
	}
	if len(calls) < 5 || !strings.Contains(calls[0], "scale deployment/automation-runtime --replicas=0") || !strings.Contains(calls[1], "get pods") || !strings.Contains(calls[len(calls)-1], "delete -f") {
		t.Fatalf("unexpected migration sequence: %v", calls)
	}
}
