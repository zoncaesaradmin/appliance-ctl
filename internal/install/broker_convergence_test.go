package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

func TestBrokerReleaseSelectsSignedRecoveryImage(t *testing.T) {
	const ref = "registry.local/appliance-control-plane:test"
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte("image:\n  repository: registry.local/appliance-control-plane\n  tag: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resolved := Resolved{MessageBrokerImageReference: "registry.local/nats@sha256:" + strings.Repeat("a", 64), OCIImages: []images.Image{{Name: ref}}}
	for _, mode := range []string{"standalone", "clustered"} {
		t.Run(mode, func(t *testing.T) {
			config, err := deploymentconfig.Parse(fmt.Sprintf(`{"profile":"cnpg-postgres-v1","messaging":{"mode":%q}}`, mode))
			if err != nil {
				t.Fatal(err)
			}
			inventory := clustertopology.Inventory{Nodes: []clustertopology.Node{{Name: "node-a"}, {Name: "node-b"}, {Name: "node-c"}}}
			rel, clean, err := BrokerRelease(resolved, config, inventory, values)
			if err != nil {
				t.Fatal(err)
			}
			defer clean()
			raw, err := os.ReadFile(rel.ValuesPath)
			if err != nil {
				t.Fatal(err)
			}
			var data struct {
				Recovery     struct{ Image string }
				ReplicaCount int
			}
			if err := json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			if mode == "clustered" {
				if data.Recovery.Image != ref || data.ReplicaCount != 3 {
					t.Fatalf("invalid clustered values: %s", raw)
				}
				invalid := resolved
				invalid.OCIImages = nil
				if _, _, err := BrokerRelease(invalid, config, inventory, values); err == nil {
					t.Fatal("unverified recovery image accepted")
				}
			} else if data.Recovery.Image != "" || data.ReplicaCount != 1 {
				t.Fatalf("invalid singleton values: %s", raw)
			}
		})
	}
}

func TestBrokerReplicationGateRejectsReadyButStaleMember(t *testing.T) {
	for _, stale := range []bool{false, true} {
		calls := 0
		run := func(_ context.Context, _ string, args ...string) (string, error) {
			calls++
			if strings.HasSuffix(args[len(args)-1], "/healthz") {
				return `{"status":"ok"}`, nil
			}
			ready := !stale
			return fmt.Sprintf(`{"server_id":"test","meta_cluster":{"leader":"message-broker-0","cluster_size":3,"replicas":[{"name":"message-broker-1","current":%t},{"name":"message-broker-2","current":true}]}}`, ready), nil
		}
		err := recoveryset.BrokerReplicationCurrent(context.Background(), run, "kubeconfig", 3)
		if (err != nil) != stale {
			t.Fatalf("stale=%t err=%v", stale, err)
		}
		if !stale && calls != 6 {
			t.Fatalf("checked %d requests instead of all replicas", calls)
		}
	}
	if err := recoveryset.BrokerReplicationCurrent(context.Background(), nil, "kubeconfig", 1); err != nil {
		t.Fatal(err)
	}
}

func TestBrokerReplicationGateRejectsUnhealthyMonitor(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if args[5] == "message-broker-1" && strings.HasSuffix(args[len(args)-1], "/healthz") {
			return "", fmt.Errorf("HTTP 503: monitor goroutine not running")
		}
		if strings.HasSuffix(args[len(args)-1], "/healthz") {
			return `{"status":"ok"}`, nil
		}
		return `{"server_id":"test","meta_cluster":{"leader":"message-broker-0","cluster_size":3,"replicas":[{"name":"message-broker-1","current":true},{"name":"message-broker-2","current":true}]}}`, nil
	}
	err := recoveryset.BrokerReplicationCurrent(context.Background(), run, "kubeconfig", 3)
	if err == nil || !strings.Contains(err.Error(), "JetStream full health on message-broker-1") {
		t.Fatalf("expected the restored broker health gate to reject HTTP 503, got %v", err)
	}
}
