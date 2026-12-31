package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
)

func TestCNPGSelectionAndStorage(t *testing.T) {
	inventory := clustertopology.Inventory{
		Topology: clustertopology.EmbeddedEtcdV1, BootstrapNode: "node-a",
		Nodes: []clustertopology.Node{
			{Name: "node-a", Address: "192.168.1.10"},
			{Name: "node-b", Address: "192.168.1.11"},
			{Name: "node-c", Address: "192.168.1.12"},
		},
	}
	data, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	resolved := Resolved{}
	config := &deploymentconfig.Config{Profile: deploymentconfig.CNPGProfile}
	if selected, err := SelectCNPG(&resolved, nil, ""); err != nil || selected != nil {
		t.Fatalf("default provider selected CNPG: %v %v", selected, err)
	}
	if _, err := SelectCNPG(&resolved, config, path); err == nil {
		t.Fatal("expected signed candidate check")
	}
	resolved.Compatibility.K3sVersion = deploymentconfig.CNPGK3sVersion
	resolved.Compatibility.DeploymentTopology = clustertopology.EmbeddedEtcdV1
	if _, err := SelectCNPG(&resolved, config, path); err == nil {
		t.Fatal("expected missing artifacts check")
	}
	resolved.CNPGOperatorChartPath = filepath.Join(t.TempDir(), "operator.tgz")
	resolved.CNPGOperatorImageReference = "registry.local/cnpg-operator@sha256:" + strings.Repeat("a", 64)
	resolved.CNPGPostgresImageReference = "registry.local/cnpg-postgis@sha256:" + strings.Repeat("b", 64)
	selected, err := SelectCNPG(&resolved, config, path)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Values().Instances != len(inventory.Nodes) || !resolved.CNPGEnabled {
		t.Fatal("instance count did not come from inventory")
	}
	err = PrepareCNPGStorage(context.Background(), func(_ context.Context, name string, args ...string) (string, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected command %s", name)
		}
		payload, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return "", err
		}
		var list struct {
			Items []struct {
				Kind string
				Spec struct {
					Local                         struct{ Path string }
					PersistentVolumeReclaimPolicy string
					NodeAffinity                  any
				}
				VolumeBindingMode string
			}
		}
		if err := json.Unmarshal(payload, &list); err != nil {
			return "", err
		}
		if len(list.Items) != len(inventory.Nodes)+1 || list.Items[0].VolumeBindingMode != "WaitForFirstConsumer" {
			t.Fatal("invalid local volume layout")
		}
		for _, pv := range list.Items[1:] {
			if pv.Kind != "PersistentVolume" || pv.Spec.PersistentVolumeReclaimPolicy != "Retain" || pv.Spec.NodeAffinity == nil || pv.Spec.Local.Path == "" {
				t.Fatalf("invalid retained volume %+v", pv)
			}
		}
		return "", nil
	}, "kubeconfig", selected)
	if err != nil {
		t.Fatal(err)
	}
	release, cleanup, err := CNPGOperatorRelease(selected)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	payload, err := os.ReadFile(release.ValuesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "bundled@sha256:") || !strings.Contains(string(payload), `"replicaCount":2`) {
		t.Fatal("operator values missing pinned image or replica policy")
	}
}

func TestWaitCNPGRequiresDistinctReadyNodes(t *testing.T) {
	selected := &CNPGSelection{FastRecovery: true, Inventory: clustertopology.Inventory{
		Nodes: []clustertopology.Node{{Name: "node-a"}, {Name: "node-b"}, {Name: "node-c"}},
	}}
	thirdNode := "node-c"
	leaseApplied := true
	walRetryApplied := true
	checkedPods := make(map[string]bool)
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, " wait --for=jsonpath={.spec.leaseDurationSeconds}=10 lease/platform-postgres-ha") && !leaseApplied {
			return "", fmt.Errorf("primary still holds its old lease")
		}
		if strings.Contains(joined, "SHOW wal_retrieve_retry_interval") {
			for _, name := range []string{"platform-postgres-ha-1", "platform-postgres-ha-2", "platform-postgres-ha-3"} {
				if strings.Contains(joined, " exec "+name+" ") {
					checkedPods[name] = true
				}
			}
			if !walRetryApplied {
				return "5s", nil
			}
			return "2s", nil
		}
		if strings.Contains(joined, " get cluster.") {
			return `{"spec":{"instances":3},"status":{"readyInstances":3,"currentPrimary":"platform-postgres-ha-1"}}`, nil
		}
		if strings.Contains(joined, " get pods ") {
			return `{"items":[
				{"metadata":{"name":"platform-postgres-ha-1"},"spec":{"nodeName":"node-a"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
				{"metadata":{"name":"platform-postgres-ha-2"},"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
				{"metadata":{"name":"platform-postgres-ha-3"},"spec":{"nodeName":"` + thirdNode + `"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}
			]}`, nil
		}
		return "", nil
	}
	if _, err := WaitPostgresProvider(context.Background(), run, "kubeconfig", Resolved{}, selected); err != nil {
		t.Fatal(err)
	}
	if len(checkedPods) != 3 {
		t.Fatalf("WAL retry policy was not checked on all three instances: %v", checkedPods)
	}
	walRetryApplied = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WaitPostgresProvider(ctx, run, "kubeconfig", Resolved{}, selected); err == nil || !strings.Contains(err.Error(), "WAL retry") {
		t.Fatalf("CNPG readiness accepted an unapplied WAL retry policy: %v", err)
	}
	walRetryApplied = true
	leaseApplied = false
	if _, err := WaitPostgresProvider(context.Background(), run, "kubeconfig", Resolved{}, selected); err == nil {
		t.Fatal("CNPG readiness accepted an unapplied recovery lease")
	}
	leaseApplied = true
	thirdNode = "node-a"
	if _, err := WaitPostgresProvider(context.Background(), run, "kubeconfig", Resolved{}, selected); err == nil {
		t.Fatal("CNPG readiness accepted colocated database instances")
	}
}

func TestEnsureInventoryCoreDNSUsesInventoryAndChecksPlacement(t *testing.T) {
	ctx := context.Background()
	neverRun := func(_ context.Context, _ string, _ ...string) (string, error) {
		t.Fatal("an absent inventory must preserve the existing CoreDNS configuration")
		return "", nil
	}
	for _, selection := range []clustertopology.Inventory{{}} {
		if checks, err := EnsureInventoryCoreDNS(ctx, neverRun, "kubeconfig", selection); err != nil || len(checks) != 0 {
			t.Fatalf("unexpected single-node CoreDNS result: %v, %v", checks, err)
		}
	}
	for _, test := range []struct {
		name      string
		nodeNames []string
		placement string
		wantErr   bool
	}{
		{"one node", []string{"a"}, "a True\n", false},
		{"three nodes", []string{"a", "b", "c"}, "a True\nb True\nc True\n", false},
		{"five nodes", []string{"a", "b", "c", "d", "e"}, "a True\nb True\nc True\nd True\ne True\n", false},
		{"co-located pods", []string{"a", "b", "c"}, "a True\nb True\nb True\n", true},
		{"unready pod", []string{"a", "b", "c"}, "a True\nb True\nc False\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selection := clustertopology.Inventory{}
			for _, node := range test.nodeNames {
				selection.Nodes = append(selection.Nodes, clustertopology.Node{Name: node})
			}
			desired := strconv.Itoa(len(test.nodeNames))
			var scaled bool
			run := func(_ context.Context, name string, args ...string) (string, error) {
				if name != "kubectl" {
					t.Fatalf("unexpected command %s", name)
				}
				command := strings.Join(args, " ")
				switch {
				case strings.Contains(command, "scale deployment/coredns --replicas="+desired):
					scaled = true
					return "", nil
				case strings.Contains(command, "rollout status deployment/coredns"):
					return "", nil
				case strings.Contains(command, "get pods -l k8s-app=kube-dns"):
					return test.placement, nil
				default:
					t.Fatalf("unexpected command %s", command)
					return "", nil
				}
			}
			_, err := EnsureInventoryCoreDNS(ctx, run, "kubeconfig", selection)
			if !scaled || (err != nil) != test.wantErr {
				t.Fatalf("scaled=%t, err=%v, wantErr=%t", scaled, err, test.wantErr)
			}
		})
	}
}

func TestApplicationReplicaPlacementAfterReplacement(t *testing.T) {
	configuration, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","workloads":{"ui-server":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	selection := &CNPGSelection{Inventory: clustertopology.Inventory{Nodes: []clustertopology.Node{{Name: "node-a"}, {Name: "node-b"}, {Name: "node-c"}}}}
	for _, scenario := range []struct {
		name, pods string
		success    bool
	}{
		{"normal placement", `{"items":[{"spec":{"nodeName":"node-a"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`, true},
		{"replacement after node-a loss", `{"items":[{"metadata":{"deletionTimestamp":"2026-01-01"},"spec":{"nodeName":"node-a"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"spec":{"nodeName":"node-c"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`, true},
		{"colocated replicas", `{"items":[{"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`, false},
		{"replacement still pending", `{"items":[{"spec":{"nodeName":"node-b"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"spec":{"nodeName":"node-c"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) (string, error) {
				joined := strings.Join(args, " ")
				if strings.Contains(joined, "rollout status deployment/ui-server") {
					return "successfully rolled out", nil
				}
				if strings.Contains(joined, "get deployment ui-server") {
					return "2", nil
				}
				if strings.Contains(joined, "get pods -l app.kubernetes.io/name=ui-server") {
					return scenario.pods, nil
				}
				t.Fatalf("unexpected command: %s", joined)
				return "", nil
			}
			checks, err := VerifyApplicationReplicaPlacement(context.Background(), run, "fixture", configuration, selection.Inventory, Resolved{EffectiveProfile: "core"})
			if (err == nil) != scenario.success || len(checks) != 1 {
				t.Fatalf("checks=%+v error=%v", checks, err)
			}
		})
	}
}

func TestFreshDeploymentUsesInventoryProviderPolicy(t *testing.T) {
	var resolved Resolved
	resolved.Compatibility.DeploymentTopology = clustertopology.EmbeddedEtcdV1
	resolved.Compatibility.K3sVersion = deploymentconfig.CNPGK3sVersion
	standard := FreshDeployment(resolved, nil)
	for _, nodes := range []int{1, 3} {
		if !standard.UsesCNPG() || !standard.UsesInventoryPlacement() || !standard.UsesRetainedMessaging() || standard.Validate() != nil || standard.ValidateReplicaCapacity(nodes) != nil {
			t.Fatalf("common standard policy invalid for %d nodes: %#v", nodes, standard)
		}
		if standard.MessagingReplicas(nodes) != 1 || standard.BlobReplicas(nodes) != 1 || standard.DatabaseStorageSize() != "8Gi" || standard.BlobStorageSize() != "8Gi" {
			t.Fatalf("standard provider count differs for inventory of %d", nodes)
		}
	}
	ha, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	ha = FreshDeployment(resolved, ha)
	if !ha.UsesInventoryPlacement() || ha.MessagingReplicas(3) != 3 || ha.BlobReplicas(3) != 3 || ha.ValidateReplicaCapacity(3) != nil || ha.ValidateReplicaCapacity(1) == nil {
		t.Fatal("HA inventory policy invalid")
	}
	if err := deploymentconfig.ValidateInfrastructureTransition(standard, ha); err == nil {
		t.Fatal("provider membership changes need a verified logical recovery")
	}
}
