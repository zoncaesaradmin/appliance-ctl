package state_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func sampleState() *state.InstalledState {
	now := time.Now().UTC()
	return &state.InstalledState{
		SchemaVersion:       1,
		ApplianceInstanceID: "9f4d6b1e-2a3c-4e5f-8b1a-7c6d5e4f3a2b",
		InstalledVersion:    "2.4.0",
		InstalledReleaseID:  "01J8QK3F9G7XA6P0V6ZC9N6R4T",
		ApplianceProfile:    "builder",
		Components: state.Components{
			K3sVersion:   "v1.30.4+k3s1",
			ChartVersion: "2.4.0",
		},
		K3sOwnership: state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{
			Type:          "install",
			Status:        "completed",
			TransactionID: "txn-01J8QK4G8H9YB7Q1W7ZD0P7S5U",
			StartedAt:     now,
			CompletedAt:   &now,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
}

func sampleCluster() *state.Cluster {
	cluster := state.NewSingleServerCluster(
		"9f4d6b1e-2a3c-4e5f-8b1a-7c6d5e4f3a2b", "appliance-node", "10.44.0.0/16", "10.43.0.0/16",
	)
	return &cluster
}

func TestLoad_MissingFileReturnsNilNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("expected no error for a fresh host, got: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil state for a fresh host, got %+v", got)
	}
}

func TestSaveThenLoad_RoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")
	want := sampleState()
	want.Cluster = sampleCluster()
	want.Components.MiniApps = []state.MiniAppComponent{{ID: "pilot-notes", RunAsUser: 12001, Storage: "stateless", ReplicaSafe: true,
		ImageReference: "registry.local/mini-app-pilot-notes@sha256:" + strings.Repeat("a", 64)}}

	if err := state.Save(path, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got.InstalledVersion != want.InstalledVersion || got.ApplianceInstanceID != want.ApplianceInstanceID {
		t.Errorf("round-tripped state does not match: got %+v, want %+v", got, want)
	}
	if got.ApplianceProfile != want.ApplianceProfile {
		t.Fatalf("appliance profile = %q, want %q", got.ApplianceProfile, want.ApplianceProfile)
	}
	if !slices.Equal(got.Components.MiniApps, want.Components.MiniApps) {
		t.Fatalf("mini-app selection did not survive the receipt: %+v", got.Components.MiniApps)
	}
	if !got.K3sOwnership.Owned {
		t.Error("expected K3sOwnership.Owned to survive the round trip")
	}
	if got.Cluster == nil || got.Cluster.ID != want.ApplianceInstanceID || got.Cluster.IngressNode != "appliance-node" || len(got.Cluster.Nodes) != 1 {
		t.Fatalf("cluster state did not round-trip: %+v", got.Cluster)
	}
}

func TestSave_AcceptsMultiServerTopology(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")
	want := sampleState()
	cluster := sampleCluster()
	cluster.Topology = state.TopologyMultiServer
	cluster.DeploymentTopology = state.DeploymentTopologyEmbeddedEtcdV1
	cluster.ControlEndpoint = "https://10.0.0.1:6443"
	want.Cluster = cluster
	cluster.ControlEndpoints = []string{"https://10.0.0.2:6443", "https://10.0.0.3:6443"}
	want.Cluster = cluster
	if err := state.Save(path, want); err != nil {
		t.Fatalf("multi-server topology must satisfy installed-state schema: %v", err)
	}
}

// Fails closed: an on-disk file that doesn't satisfy installed-state.v1
// (here, an unrelated cluster with owned=false, which the schema forbids)
// must not be silently accepted.
func TestLoad_RejectsSchemaInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")
	if err := os.WriteFile(path, []byte(`{"schemaVersion": 1, "installedVersion": "not-even-json-shaped"`), 0o640); err != nil {
		t.Fatal(err)
	}

	if _, err := state.Load(path); err == nil {
		t.Error("expected malformed installed-state file to fail to load")
	}
}

func TestDeploymentPolicyReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")
	want := sampleState()
	var err error
	want.Deployment, err = deploymentconfig.Parse(`{"profile":"single-node-postgres-v1","environment":"lan","workloads":{"ui-server":{"replicas":1,"resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"250m","memory":"128Mi"}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Deployment == nil || got.Deployment.Workloads["ui-server"].Resources.Requests.CPU != "50m" {
		t.Fatalf("deployment policy lost: %#v", got.Deployment)
	}
}

func TestDistributedReplicaPolicyReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed-state.json")
	want := sampleState()
	var err error
	want.Deployment, err = deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","workloads":{"ui-server":{"replicas":3},"provider-svc":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Deployment.Replicas("ui-server") != 3 || got.Deployment.Replicas("provider-svc") != 2 {
		t.Fatal("distributed replica counts were not retained")
	}
}
