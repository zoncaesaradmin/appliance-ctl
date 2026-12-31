package k3s_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
)

func TestRecoveryPolicyDropIns(t *testing.T) {
	root := t.TempDir()
	config, unit := filepath.Join(root, "config.yaml"), filepath.Join(root, "k3s.service")
	dataDir := filepath.Join(root, "data")
	for _, enabled := range []bool{false, true, true, false} {
		if err := k3s.WriteRecoveryPolicy(config, unit, dataDir, enabled); err != nil {
			t.Fatal(err)
		}
		changed, err := k3s.RecoveryPolicyChanged(config, unit, dataDir, enabled)
		if err != nil || changed {
			t.Fatalf("policy did not converge: %v %v", changed, err)
		}
		paths := k3s.RecoveryPolicyPaths(config, unit, dataDir)
		if enabled {
			configBytes, err := os.ReadFile(paths[0])
			if err != nil || !strings.Contains(string(configBytes), "node-monitor-grace-period=20s") || !strings.Contains(string(configBytes), "node-monitor-period=2s") || !strings.Contains(string(configBytes), "leader-elect-lease-duration=10s") || !strings.Contains(string(configBytes), "leader-elect-renew-deadline=7s") || !strings.Contains(string(configBytes), "leader-elect-retry-period=2s") {
				t.Fatalf("unexpected controller config: %s %v", configBytes, err)
			}
			unitBytes, err := os.ReadFile(paths[1])
			if err != nil || !strings.Contains(string(unitBytes), "HTTP2_READ_IDLE_TIMEOUT_SECONDS=10") || !strings.Contains(string(unitBytes), "HTTP2_PING_TIMEOUT_SECONDS=5") {
				t.Fatalf("unexpected unit config: %s %v", unitBytes, err)
			}
			kubeletBytes, err := os.ReadFile(paths[2])
			if err != nil || !strings.Contains(string(kubeletBytes), "nodeLeaseDurationSeconds: 20") || !strings.Contains(string(kubeletBytes), "nodeStatusUpdateFrequency: 5s") || !strings.Contains(string(kubeletBytes), "nodeStatusReportFrequency: 5m") {
				t.Fatalf("unexpected kubelet config: %s %v", kubeletBytes, err)
			}
		} else {
			for _, p := range paths {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("standard profile retained %s", p)
				}
			}
		}
	}
}
