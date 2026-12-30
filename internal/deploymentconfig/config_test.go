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

func TestAdditiveInfrastructureMigration(t *testing.T) {
	singleton, err := Parse(`{"profile":"cnpg-postgres-v1"}`)
	if err != nil {
		t.Fatal(err)
	}
	messaging, err := Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"}}`)
	if err != nil {
		t.Fatal(err)
	}
	target, err := Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	resized, err := Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered","storage_size":"3Gi"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*Config{{singleton, messaging}, {messaging, target}, {target, target}} {
		if err := ValidateInfrastructureTransition(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]*Config{{target, messaging}, {target, resized}, {nil, target}} {
		if err := ValidateInfrastructureTransition(pair[0], pair[1]); err == nil {
			t.Fatal("accepted unsafe storage transition")
		}
	}
}

func TestMergePreparedInfrastructurePolicy(t *testing.T) {
	for _, test := range []struct {
		prepared, requested, want string
		invalid                   bool
	}{
		{"nats:2Gi", "", "nats:2Gi", false},
		{"blob:100Gi", "nats:2Gi", "nats:2Gi,blob:100Gi", false},
		{"nats:2Gi,blob:100Gi", "blob:100Gi", "nats:2Gi,blob:100Gi", false},
		{"nats:2Gi", "nats:3Gi", "", true},
		{"nats:2Gi,nats:2Gi", "", "", true},
	} {
		got, err := MergePreparedInfrastructurePolicy(test.prepared, test.requested)
		if got != test.want || (err != nil) != test.invalid {
			t.Fatalf("merge %q with %q: %q, %v", test.prepared, test.requested, got, err)
		}
	}
}

func TestIngressAvailabilityPolicy(t *testing.T) {
	legacy, err := Parse("")
	if err != nil || legacy.IngressReplicas(1) != 1 || legacy.IngressReplicas(3) != 1 {
		t.Fatalf("legacy ingress default: %#v %v", legacy, err)
	}
	ingress, err := Parse(`{"ingress":{"replicas":3}}`)
	if err != nil || ingress.IngressReplicas(3) != 3 || ingress.ValidateReplicaCapacity(3) != nil || ingress.ValidateReplicaCapacity(1) == nil {
		t.Fatalf("ingress-only policy: %#v %v", ingress, err)
	}
	if _, err := Parse(`{"availability":"ha"}`); err == nil {
		t.Fatal("HA availability accepted missing durable providers")
	}
	high, err := Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"},"workloads":{"ui-server":{"replicas":3}}}`)
	if err != nil || high.IngressReplicas(3) != 3 || high.Replicas("controlplane") != 2 || high.Replicas("ui-server") != 3 || high.Replicas("channel-integration") != 2 || high.Replicas("geo-data-api") != 2 {
		t.Fatalf("HA preset: %#v %v", high, err)
	}
	if err := high.ValidateReplicaCapacity(1); err == nil {
		t.Fatal("HA policy accepted on one server")
	}
}
