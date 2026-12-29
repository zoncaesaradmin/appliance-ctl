package deploymentconfig

import "testing"

func TestParseDefaultsAndOverrides(t *testing.T) {
	config, err := Parse("")
	if err != nil || config != nil {
		t.Fatalf("omitted deployment = %#v, %v", config, err)
	}
	config, err = Parse(`{"environment":"lan","workloads":{"ui-server":{"replicas":1,"resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":1,"memory":"128Mi"}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.Workloads["ui-server"].Resources.Limits.CPU; got != "1" {
		t.Fatalf("numeric CPU limit = %q", got)
	}
}

func TestParseRejectsUnsupportedDeployment(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}` + `{}`, `{"profile":"multi-node-ha-v1"}`,
		`{"environment":"unknown"}`, `{"database":{"mode":"external"}}`,
		`{"workloads":{"ui-server":{"replicas":2}}}`,
		`{"workloads":{"ui-server":{"resources":{"requests":{"cpu":"500m","memory":"1Gi"},"limits":{"cpu":"50m","memory":"128Mi"}}}}}`,
		`{"workloads":{"ui-server":{"resources":{"requests":{"cpu":"50m"},"limits":{"cpu":"100m","memory":"128Mi"}}}}}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("unsupported deployment accepted: %s", raw)
		}
	}
}
