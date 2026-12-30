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
		`{"profile":"cnpg-postgres-v1","workloads":{"controlplane":{"replicas":2}}}`,
		`{"profile":"cnpg-postgres-v1","workloads":{"ui-server":{"replicas":4}}}`,
		`{"profile":"cnpg-postgres-v1","workloads":{"auth-service":{"replicas":0}}}`,
		`{"workloads":{"ui-server":{"resources":{"requests":{"cpu":"500m","memory":"1Gi"},"limits":{"cpu":"50m","memory":"128Mi"}}}}}`,
		`{"workloads":{"ui-server":{"resources":{"requests":{"cpu":"50m"},"limits":{"cpu":"100m","memory":"128Mi"}}}}}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("unsupported deployment accepted: %s", raw)
		}
	}
}

func TestQualifiedReplicaCapacity(t *testing.T) {
	config, err := Parse(`{"profile":"cnpg-postgres-v1","workloads":{"ui-server":{"replicas":3},"auth-service":{"replicas":2},"application-identity":{"replicas":2},"provider-svc":{"replicas":2},"offering-svc":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if config.Replicas("controlplane") != 1 || !config.UsesMultipleReplicas() {
		t.Fatal("incorrect singleton defaults or scale detection")
	}
	if err := config.ValidateReplicaCapacity(3); err != nil {
		t.Fatal(err)
	}
	if err := config.ValidateReplicaCapacity(1); err == nil {
		t.Fatal("accepted greater replica count than inventory")
	}
}

func TestClusteredInfrastructurePolicy(t *testing.T) {
	config, err := Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed","storage_size":"50Gi"},"workloads":{"controlplane":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if config.InfrastructurePolicy() != "nats:2Gi,blob:50Gi" {
		t.Fatalf("unexpected policy %s", config.InfrastructurePolicy())
	}
	if err := config.ValidateReplicaCapacity(3); err != nil {
		t.Fatal(err)
	}
	for _, nodes := range []int{1, 2, 5} {
		if config.ValidateReplicaCapacity(nodes) == nil {
			t.Fatalf("accepted %d HA nodes", nodes)
		}
	}
}
