package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"gopkg.in/yaml.v3"
)

func cnpgOperatorFixture(count int, chart string, fastRecovery bool) *CNPGSelection {
	inventory := clustertopology.Inventory{Topology: clustertopology.EmbeddedEtcdV1, BootstrapNode: "server-1"}
	for i := 1; i <= count; i++ {
		inventory.Nodes = append(inventory.Nodes, clustertopology.Node{Name: fmt.Sprintf("server-%d", i), Address: fmt.Sprintf("10.10.0.%d", i)})
	}
	return &CNPGSelection{Inventory: inventory, OperatorChart: chart, FastRecovery: fastRecovery, OperatorImage: "registry.local/cnpg-operator@sha256:" + strings.Repeat("a", 64)}
}

func cnpgFixturePod(node clustertopology.Node, spec map[string]any) map[string]any {
	podSpec := make(map[string]any, len(spec)+1)
	for key, value := range spec {
		podSpec[key] = value
	}
	podSpec["nodeName"] = node.Name
	return map[string]any{
		"metadata": map[string]any{"name": "controller-" + node.Name},
		"spec":     podSpec,
		"status":   map[string]any{"hostIP": node.Address, "conditions": []any{map[string]string{"type": "Ready", "status": "True"}}},
	}
}

func assertCNPGOperatorPolicy(t *testing.T, selection *CNPGSelection, replicas int, affinity any, strategy any, podSpec map[string]any) {
	t.Helper()
	want := deploymentconfig.RedundantReplicas(len(selection.Inventory.Nodes))
	if replicas != want {
		t.Fatalf("operator replicas = %d, want %d", replicas, want)
	}
	var pods []any
	for _, node := range selection.Inventory.Nodes[:replicas] {
		pods = append(pods, cnpgFixturePod(node, podSpec))
	}
	encoded, err := json.Marshal(map[string]any{"items": pods})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyCNPGLocalAPIPods(string(encoded), selection.Inventory, "manager", replicas); err != nil {
		t.Fatal(err)
	}
	// Check the actual placement and update policy independent of map ordering.
	wantAffinity := map[string]any{
		"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{"nodeSelectorTerms": []any{map[string]any{
			"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": selection.Inventory.NodeNames()}},
		}}}},
		"podAntiAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": []any{map[string]any{
			"labelSelector": map[string]any{"matchLabels": map[string]string{"app.kubernetes.io/name": "cloudnative-pg"}}, "topologyKey": "kubernetes.io/hostname",
		}}},
	}
	wantStrategy := map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]int{"maxSurge": 0, "maxUnavailable": 1}}
	for _, check := range []struct {
		name      string
		got, want any
	}{{"affinity", affinity, wantAffinity}, {"rollout strategy", strategy, wantStrategy}} {
		gotJSON, err := json.Marshal(check.got)
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, err := json.Marshal(check.want)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("%s = %s, want %s", check.name, gotJSON, wantJSON)
		}
	}
}

func TestCNPGOperatorLocalAPIPolicy(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		nodes        int
		fastRecovery bool
	}{{"standard single server", 1, false}, {"standard multiple servers", 3, false}, {"HA multiple servers", 3, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			selection := cnpgOperatorFixture(scenario.nodes, filepath.Join(t.TempDir(), "operator.tgz"), scenario.fastRecovery)
			release, cleanup, err := CNPGOperatorRelease(selection)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			payload, err := os.ReadFile(release.ValuesPath)
			if err != nil {
				t.Fatal(err)
			}
			var values struct {
				ReplicaCount   int
				AdditionalEnv  []any
				Affinity       map[string]any
				UpdateStrategy map[string]any
			}
			if err := json.Unmarshal(payload, &values); err != nil {
				t.Fatal(err)
			}
			podSpec := map[string]any{"containers": []any{map[string]any{"name": "manager", "env": values.AdditionalEnv}}}
			assertCNPGOperatorPolicy(t, selection, values.ReplicaCount, values.Affinity, values.UpdateStrategy, podSpec)
		})
	}
}

func TestPinnedCNPGOperatorChartRendering(t *testing.T) {
	chart := os.Getenv("ZON_TEST_CNPG_OPERATOR_CHART")
	if chart == "" {
		t.Skip("set ZON_TEST_CNPG_OPERATOR_CHART to the verified upstream chart archive")
	}
	for _, count := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d servers", count), func(t *testing.T) {
			selection := cnpgOperatorFixture(count, chart, count > 1)
			release, cleanup, err := CNPGOperatorRelease(selection)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			rendered, err := exec.Command("helm", "template", release.Name, release.ChartPath, "--namespace", release.Namespace, "--values", release.ValuesPath, "--show-only", "templates/deployment.yaml").CombinedOutput()
			if err != nil {
				t.Fatalf("helm template: %v: %s", err, rendered)
			}
			var deployment struct {
				Spec struct {
					Replicas int
					Strategy map[string]any
					Template struct{ Spec map[string]any }
				}
			}
			if err := yaml.Unmarshal(rendered, &deployment); err != nil {
				t.Fatal(err)
			}
			spec := deployment.Spec
			assertCNPGOperatorPolicy(t, selection, spec.Replicas, spec.Template.Spec["affinity"], spec.Strategy, spec.Template.Spec)
		})
	}
}

func TestWaitCNPGOperatorRejectsStaleOrUnsafePlacement(t *testing.T) {
	selection := cnpgOperatorFixture(3, "operator.tgz", true)
	for _, scenario := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"valid", nil},
		{"old shared API binding", func(p map[string]any) {
			p["spec"].(map[string]any)["containers"] = []any{map[string]any{"name": "manager"}}
		}},
		{"wrong API port", func(p map[string]any) {
			p["spec"].(map[string]any)["containers"] = []any{map[string]any{"name": "manager", "env": []any{
				map[string]any{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
				map[string]string{"name": "KUBERNETES_SERVICE_PORT", "value": "443"},
			}}}
		}},
		{"wrong host IP", func(p map[string]any) { p["status"].(map[string]any)["hostIP"] = "10.10.0.99" }},
		{"outside inventory", func(p map[string]any) { p["spec"].(map[string]any)["nodeName"] = "worker" }},
		{"host networking", func(p map[string]any) { p["spec"].(map[string]any)["hostNetwork"] = true }},
		{"unready controller", func(p map[string]any) { p["status"].(map[string]any)["conditions"] = []any{} }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			spec := map[string]any{"containers": []any{map[string]any{"name": "manager", "env": []any{
				map[string]any{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
				map[string]string{"name": "KUBERNETES_SERVICE_PORT", "value": "6443"},
			}}}}
			first := cnpgFixturePod(selection.Inventory.Nodes[0], spec)
			second := cnpgFixturePod(selection.Inventory.Nodes[1], spec)
			if scenario.change != nil {
				scenario.change(second)
			}
			payload, err := json.Marshal(map[string]any{"items": []any{first, second}})
			if err != nil {
				t.Fatal(err)
			}
			rolloutComplete, crds := false, 0
			run := func(_ context.Context, command string, args ...string) (string, error) {
				if command != "kubectl" {
					t.Fatalf("unexpected command: %s", command)
				}
				switch joined := strings.Join(args, " "); {
				case strings.Contains(joined, "rollout status deployment/"+cnpgOperatorDeployment):
					rolloutComplete = true
					return "", nil
				case strings.Contains(joined, "get pods -l app.kubernetes.io/name=cloudnative-pg,app.kubernetes.io/instance="+CNPGReleaseName):
					if !rolloutComplete {
						t.Fatal("inspected pods before rollout completed")
					}
					return string(payload), nil
				case strings.Contains(joined, "--for=condition=Established"):
					crds++
					return "", nil
				default:
					t.Fatalf("unexpected command args: %s", joined)
					return "", nil
				}
			}
			_, err = WaitCNPGOperator(context.Background(), run, "fixture", selection.Inventory)
			wantErr := scenario.change != nil
			if (err != nil) != wantErr || (wantErr && crds != 0) || (!wantErr && crds != 3) {
				t.Fatalf("want error %t, got %v, CRD checks %d", wantErr, err, crds)
			}
		})
	}
}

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
	selected := cnpgOperatorFixture(3, "operator.tgz", true)
	thirdNode := selected.Inventory.Nodes[2]
	apiBindingApplied := true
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
			return `{"spec":{"instances":3},"status":{"readyInstances":3,"currentPrimary":"platform-postgres-ha-1","conditions":[{"type":"Ready","status":"True"}]}}`, nil
		}
		if strings.Contains(joined, " get pods ") {
			env := []any{
				map[string]any{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
				map[string]string{"name": "KUBERNETES_SERVICE_PORT", "value": "6443"},
			}
			if !apiBindingApplied {
				env = []any{}
			}
			spec := map[string]any{"containers": []any{map[string]any{"name": "postgres", "env": env}}}
			var pods []any
			for i, node := range []clustertopology.Node{selected.Inventory.Nodes[0], selected.Inventory.Nodes[1], thirdNode} {
				pod := cnpgFixturePod(node, spec)
				pod["metadata"] = map[string]string{"name": fmt.Sprintf("platform-postgres-ha-%d", i+1)}
				pods = append(pods, pod)
			}
			payload, err := json.Marshal(map[string]any{"items": pods})
			return string(payload), err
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
	apiBindingApplied = false
	if _, err := WaitPostgresProvider(ctx, run, "kubeconfig", Resolved{}, selected); err == nil || !strings.Contains(err.Error(), "local API binding") {
		t.Fatalf("CNPG readiness accepted the previous instance API policy: %v", err)
	}
	apiBindingApplied = true
	leaseApplied = false
	if _, err := WaitPostgresProvider(context.Background(), run, "kubeconfig", Resolved{}, selected); err == nil {
		t.Fatal("CNPG readiness accepted an unapplied recovery lease")
	}
	leaseApplied = true
	thirdNode = selected.Inventory.Nodes[0]
	if _, err := WaitPostgresProvider(ctx, run, "kubeconfig", Resolved{}, selected); err == nil {
		t.Fatal("CNPG readiness accepted colocated database instances")
	}
}

func TestStandardCNPGInstanceLocalAPI(t *testing.T) {
	for _, count := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d servers", count), func(t *testing.T) {
			selection := cnpgOperatorFixture(count, "operator.tgz", false)
			var pods []any
			for _, node := range selection.Inventory.Nodes {
				pod := cnpgFixturePod(node, map[string]any{"containers": []any{map[string]any{"name": "postgres", "env": []any{
					map[string]any{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
					map[string]string{"name": "KUBERNETES_SERVICE_PORT", "value": "6443"},
				}}}})
				pods = append(pods, pod)
			}
			payload, err := json.Marshal(map[string]any{"items": pods})
			if err != nil {
				t.Fatal(err)
			}
			run := func(_ context.Context, _ string, args ...string) (string, error) {
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, "lease/platform-postgres-ha"), strings.Contains(joined, "SHOW wal_retrieve_retry_interval"):
					t.Fatal("standard availability selected HA-only recovery timings")
				case strings.Contains(joined, " get cluster."):
					return fmt.Sprintf(`{"spec":{"instances":%d},"status":{"readyInstances":%d,"currentPrimary":"controller-server-1","conditions":[{"type":"Ready","status":"True"}]}}`, count, count), nil
				case strings.Contains(joined, " get pods "):
					return string(payload), nil
				}
				return "", nil
			}
			if _, err := WaitPostgresProvider(context.Background(), run, "fixture", Resolved{}, selection); err != nil {
				t.Fatal(err)
			}
		})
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

func TestDistributedBlobPlacementOnDelete(t *testing.T) {
	configuration, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	inventory := cnpgOperatorFixture(3, "", false).Inventory
	const current = `{"metadata":{"generation":2},"spec":{"replicas":3,"updateStrategy":{"type":"OnDelete"}},"status":{"observedGeneration":2,"replicas":3,"readyReplicas":3,"updatedReplicas":3,"currentRevision":"rev","updateRevision":"rev"}}`
	for _, scenario := range []struct {
		name, revision string
		colocated      bool
		success        bool
	}{
		{"current", current, false, true},
		{"stale generation", strings.Replace(current, `"observedGeneration":2`, `"observedGeneration":1`, 1), false, false},
		{"pending member", strings.Replace(current, `"updatedReplicas":3`, `"updatedReplicas":2`, 1), false, false},
		{"pending revision", strings.Replace(current, `"updateRevision":"rev"`, `"updateRevision":"next"`, 1), false, false},
		{"unready member", strings.Replace(current, `"readyReplicas":3`, `"readyReplicas":2`, 1), false, false},
		{"colocated pods", current, true, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) (string, error) {
				command := strings.Join(args, " ")
				switch {
				case strings.Contains(command, "rollout status statefulset/blob-storage"):
					t.Fatal("OnDelete StatefulSets do not support rollout status")
				case strings.Contains(command, "get statefulset blob-storage -o json") && !strings.Contains(command, "jsonpath"):
					return scenario.revision, nil
				case strings.Contains(command, "rollout status"):
					return "success", nil
				case strings.Contains(command, "jsonpath={.spec.replicas}"):
					if strings.Contains(command, "get statefulset") {
						return "3", nil
					}
					return strconv.Itoa(configuration.Replicas(args[len(args)-3])), nil
				case strings.Contains(command, "get pods"):
					count := 2
					if strings.Contains(command, "name=message-broker") || strings.Contains(command, "name=blob-storage") {
						count = 3
					}
					pods := make([]map[string]any, 0, count)
					for i := 0; i < count; i++ {
						node := inventory.Nodes[i].Name
						if scenario.colocated && strings.Contains(command, "name=blob-storage") {
							node = inventory.Nodes[0].Name
						}
						pods = append(pods, map[string]any{
							"spec":   map[string]any{"nodeName": node},
							"status": map[string]any{"conditions": []map[string]string{{"type": "Ready", "status": "True"}}},
						})
					}
					out, err := json.Marshal(map[string]any{"items": pods})
					return string(out), err
				}
				t.Fatalf("unexpected command: %s", command)
				return "", nil
			}
			checks, err := VerifyApplicationReplicaPlacement(context.Background(), run, "fixture", configuration, inventory, Resolved{EffectiveProfile: "core"})
			if (err == nil) != scenario.success || len(checks) == 0 || checks[len(checks)-1].ID != "blob-storage-replica-placement" {
				t.Fatalf("checks=%+v error=%v", checks, err)
			}
		})
	}
}
