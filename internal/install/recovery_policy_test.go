package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
)

func TestReconcileRecoveryPolicyRequiresInventoryConvergenceAndIsIdempotent(t *testing.T) {
	inventory := clustertopology.Inventory{Topology: clustertopology.EmbeddedEtcdV1, BootstrapNode: "server-a", Nodes: []clustertopology.Node{{Name: "server-a", Address: "10.0.0.11"}, {Name: "server-b", Address: "10.0.0.12"}, {Name: "server-c", Address: "10.0.0.13"}}}
	version := "v1.36.8+k3s1"
	var nodes []map[string]any
	var postgresPods []map[string]any
	for i, node := range inventory.Nodes {
		nodes = append(nodes, map[string]any{
			"metadata": map[string]any{"name": node.Name, "uid": "uid-" + node.Name, "labels": map[string]string{"node-role.kubernetes.io/control-plane": "true", "node-role.kubernetes.io/etcd": "true"}},
			"spec":     map[string]any{},
			"status":   map[string]any{"addresses": []map[string]string{{"type": "InternalIP", "address": node.Address}}, "conditions": []map[string]string{{"type": "Ready", "status": "True"}}, "nodeInfo": map[string]string{"kubeletVersion": version}},
		})
		postgresPods = append(postgresPods, map[string]any{
			"metadata": map[string]any{"name": fmt.Sprintf("platform-postgres-ha-%d", i+1)},
			"spec": map[string]any{"nodeName": node.Name, "containers": []map[string]any{{"name": "postgres", "env": []map[string]any{
				{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
				{"name": "KUBERNETES_SERVICE_PORT", "value": cnpgLocalAPIPort},
			}}}},
			"status": map[string]any{"hostIP": node.Address, "conditions": []map[string]string{{"type": "Ready", "status": "True"}}},
		})
	}
	nodeData, _ := json.Marshal(map[string]any{"items": nodes})
	podData, _ := json.Marshal(map[string]any{"items": postgresPods})
	root := t.TempDir()
	configPath, unitPath := filepath.Join(root, "config.yaml"), filepath.Join(root, "k3s.service")
	dataDir := filepath.Join(root, "data")
	checkedProviders, restarts, reloads := 0, 0, 0
	leaseTime := time.Now().UTC()
	leaseDuration := 20
	if err := k3s.WriteRecoveryPolicy(configPath, unitPath, dataDir, true); err != nil {
		t.Fatal(err)
	}
	paths := k3s.RecoveryPolicyPaths(configPath, unitPath, dataDir)
	for _, file := range []struct {
		path string
		old  *strings.Replacer
	}{
		{paths[0], strings.NewReplacer("leader-elect-lease-duration=8s", "leader-elect-lease-duration=10s", "leader-elect-renew-deadline=5s", "leader-elect-renew-deadline=7s", "leader-elect-retry-period=1s", "leader-elect-retry-period=2s", "node-monitor-grace-period=18s", "node-monitor-grace-period=20s")},
		{paths[2], strings.NewReplacer("nodeLeaseDurationSeconds: 16", "nodeLeaseDurationSeconds: 20", "nodeStatusUpdateFrequency: 4s", "nodeStatusUpdateFrequency: 5s")},
	} {
		data, err := os.ReadFile(file.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file.path, []byte(file.old.Replace(string(data))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	renewLease := func() {
		leaseTime = leaseTime.Add(time.Second)
		leaseDuration = 40
		if data, err := os.ReadFile(paths[2]); err == nil && strings.Contains(string(data), "nodeLeaseDurationSeconds: 16") {
			leaseDuration = k3s.RecoveryNodeLeaseSeconds
		}
	}
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get --raw=/readyz"):
			return "ok", nil
		case strings.Contains(command, "get nodes -o json"):
			return string(nodeData), nil
		case strings.Contains(command, "get lease server-b"):
			return fmt.Sprintf(`{"spec":{"renewTime":%q,"leaseDurationSeconds":%d}}`, leaseTime.Format(time.RFC3339Nano), leaseDuration), nil
		case strings.Contains(command, "get clusters.postgresql.cnpg.io"):
			return `{"items":[{"metadata":{"name":"platform-postgres-ha"},"spec":{"instances":3},"status":{"readyInstances":3,"currentPrimary":"platform-postgres-ha-1"}}]}`, nil
		case strings.Contains(command, "get pods -l cnpg.io/cluster=platform-postgres-ha"):
			return string(podData), nil
		case strings.Contains(command, "pg_stat_replication"):
			return `{"primary":true,"replicas":[{"name":"platform-postgres-ha-2","state":"streaming","sync":"quorum","current":true},{"name":"platform-postgres-ha-3","state":"streaming","sync":"quorum","current":true}]}`, nil
		case strings.Contains(command, "wget -qO- http://127.0.0.1:8222/healthz"):
			return `{"status":"ok"}`, nil
		case strings.Contains(command, "wget -qO- http://127.0.0.1:8222/jsz"):
			return `{"server_id":"test","meta_cluster":{"leader":"message-broker-0","cluster_size":3,"replicas":[{"name":"message-broker-1","current":true},{"name":"message-broker-2","current":true}]}}`, nil
		case strings.Contains(command, "get statefulsets"):
			checkedProviders++
			return `{"items":[{"metadata":{"name":"message-broker"},"spec":{"replicas":3},"status":{"readyReplicas":3}}]}`, nil
		default:
			t.Fatalf("unexpected command %s", command)
			return "", nil
		}
	}
	ops := k3s.Ops{DaemonReload: func() error { reloads++; return nil }, Restart: func(_ string) error {
		if checkedProviders != (restarts+1)*2-1 {
			t.Fatalf("restart before provider gate: %d", checkedProviders)
		}
		if _, err := os.Stat(k3s.RecoveryPolicyPaths(configPath, unitPath, dataDir)[0] + ".pending"); err != nil {
			t.Fatal(err)
		}
		restarts++
		renewLease()
		return nil
	}}
	for _, enabled := range []bool{true, true, false, false} {
		if err := ReconcileNodeRecoveryPolicy(context.Background(), ops, run, inventory, version, "server-b", "kubeconfig", configPath, unitPath, dataDir, "k3s.service", enabled, 0); err != nil {
			t.Fatal(err)
		}
	}
	if restarts != 2 || reloads != 2 || checkedProviders != 4 {
		t.Fatalf("restarts=%d reloads=%d provider checks=%d", restarts, reloads, checkedProviders)
	}
	// A failed policy removal restores the previous healthy HA setting and
	// retains a pending receipt for an ordinary release retry.
	if err := k3s.WriteRecoveryPolicy(configPath, unitPath, dataDir, true); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	ops.Restart = func(string) error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("simulated restart failure")
		}
		renewLease()
		return nil
	}
	if err := ReconcileNodeRecoveryPolicy(context.Background(), ops, run, inventory, version, "server-b", "kubeconfig", configPath, unitPath, dataDir, "k3s.service", false, 0); err == nil {
		t.Fatal("failed restart was accepted")
	}
	changed, err := k3s.RecoveryPolicyChanged(configPath, unitPath, dataDir, true)
	if err != nil || changed || attempts != 2 {
		t.Fatalf("previous HA policy not restored: changed=%v attempts=%d err=%v", changed, attempts, err)
	}
	if err := ReconcileNodeRecoveryPolicy(context.Background(), ops, run, inventory, version, "server-b", "kubeconfig", configPath, unitPath, dataDir, "k3s.service", false, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(k3s.RecoveryPolicyPaths(configPath, unitPath, dataDir)[0] + ".pending"); !os.IsNotExist(err) {
		t.Fatal("successful retry retained pending receipt")
	}
}

func TestDistributedBlobRestartRequiresVerifiedRedundancy(t *testing.T) {
	called := false
	verify := func(_ context.Context, replicas int) error {
		called = true
		if replicas != 3 {
			t.Fatal("wrong inventory")
		}
		return errors.New("missing shard")
	}
	if err := requireBlobRestartProof(context.Background(), 3, verify); err == nil || !called || !strings.Contains(err.Error(), "missing shard") {
		t.Fatalf("incomplete scan authorized member restart: %v", err)
	}
	if err := requireBlobRestartProof(context.Background(), 3, func(context.Context, int) error { return nil }); err != nil {
		t.Fatal(err)
	}
	called = false
	if err := requireBlobRestartProof(context.Background(), 1, verify); err != nil || called {
		t.Fatal("distributed gate was applied to singleton blob")
	}
}
