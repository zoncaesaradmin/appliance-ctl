package helm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type readinessFakeCLI struct {
	calls                  []string
	nodePolls              int
	corednsPolls           int
	storageClassPolls      int
	provisionerPolls       int
	nodeReadyAfter         int
	corednsReadyAfter      int
	storageClassReadyAfter int
	provisionerReadyAfter  int
}

func (f *readinessFakeCLI) Run(_ context.Context, name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)

	switch {
	case name == "kubectl" && contains(args, "get") && contains(args, "nodes"):
		f.nodePolls++
		if f.nodePolls < f.nodeReadyAfter {
			return "appliance-node   NotReady   control-plane   1m   v1.30.4+k3s1\n", nil
		}
		return "appliance-node   Ready   control-plane   1m   v1.30.4+k3s1\n", nil
	case name == "kubectl" && contains(args, "get") && contains(args, "deployment") && contains(args, "coredns"):
		f.corednsPolls++
		if f.corednsPolls < f.corednsReadyAfter {
			return "1 0", nil
		}
		return "1 1", nil
	case name == "kubectl" && contains(args, "get") && contains(args, "storageclass"):
		f.storageClassPolls++
		if f.storageClassPolls < f.storageClassReadyAfter {
			return "", fmt.Errorf("simulated storage class not found")
		}
		return "storageclass.storage.k8s.io/local-path", nil
	case name == "kubectl" && contains(args, "get") && contains(args, "deployment") && contains(args, "local-path-provisioner"):
		f.provisionerPolls++
		if f.provisionerPolls < f.provisionerReadyAfter {
			return "1 0", nil
		}
		return "1 1", nil
	default:
		return "", nil
	}
}

func TestEnsureClusterBaseline_WaitsForNodeAndLocalPathProvisioner(t *testing.T) {
	dir := t.TempDir()
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("persistence:\n  enabled: true\n  storageClassName: local-path\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	fake := &readinessFakeCLI{
		nodeReadyAfter:         2,
		corednsReadyAfter:      2,
		storageClassReadyAfter: 2,
		provisionerReadyAfter:  2,
	}
	checks, err := EnsureClusterBaseline(context.Background(), fake.Run, "kubeconfig", valuesPath)
	if err != nil {
		t.Fatalf("expected readiness checks to eventually pass, got: %v", err)
	}
	if len(checks) != 4 {
		t.Fatalf("expected 4 readiness checks, got %d", len(checks))
	}
	if fake.nodePolls < 2 || fake.corednsPolls < 2 || fake.storageClassPolls < 2 || fake.provisionerPolls < 2 {
		t.Fatalf("expected retries across readiness checks, got polls nodes=%d coredns=%d storage=%d provisioner=%d", fake.nodePolls, fake.corednsPolls, fake.storageClassPolls, fake.provisionerPolls)
	}
}

func TestEnsureClusterBaseline_SkipsStorageChecksWhenPersistenceDisabled(t *testing.T) {
	dir := t.TempDir()
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("persistence:\n  enabled: false\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	fake := &readinessFakeCLI{
		nodeReadyAfter:         1,
		corednsReadyAfter:      1,
		storageClassReadyAfter: 99,
		provisionerReadyAfter:  99,
	}
	checks, err := EnsureClusterBaseline(context.Background(), fake.Run, "kubeconfig", valuesPath)
	if err != nil {
		t.Fatalf("expected readiness checks to pass, got: %v", err)
	}
	if len(checks) != 2 {
		t.Fatalf("expected node and coredns readiness checks, got %d", len(checks))
	}
	if fake.storageClassPolls != 0 || fake.provisionerPolls != 0 {
		t.Fatalf("expected storage-related checks to be skipped, got polls storage=%d provisioner=%d", fake.storageClassPolls, fake.provisionerPolls)
	}
}

func TestCollectWaitFailureSnapshot_IncludesWorkloadLogsBeforeVerboseOutput(t *testing.T) {
	run := func(_ context.Context, name string, args ...string) (string, error) {
		joined := name + " " + strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "get pods,pvc"):
			return "NAME READY\ncontrolplane-zkgbm 0/1\ncontrolplane-data Pending", nil
		case strings.Contains(joined, "logs --previous"):
			return "fatal: database connection refused", nil
		case strings.Contains(joined, "logs --all-containers=true"):
			return "starting controlplane", nil
		case strings.Contains(joined, "describe deployment controlplane"):
			return "Replicas: 1 desired | 0 available\nPVC ace-control/controlplane-data: PVC is not bound", nil
		case strings.Contains(joined, "get events"):
			return "Warning FailedMount PVC is not bound", nil
		default:
			return "", fmt.Errorf("unexpected command %s", joined)
		}
	}
	got := collectWaitFailureSnapshot(context.Background(), run, "kubeconfig", "ace-control", "deployment", "controlplane")
	for _, want := range []string{"controlplane-data Pending", "fatal: database connection refused", "starting controlplane", "PVC is not bound", "FailedMount"} {
		if !strings.Contains(got, want) {
			t.Fatalf("snapshot missing %q:\n%s", want, got)
		}
	}
	if strings.Index(got, "fatal: database connection refused") > strings.Index(got, "Replicas: 1 desired") {
		t.Fatalf("expected previous logs before verbose deployment output:\n%s", got)
	}
}

func contains(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func TestDeploymentReadinessRequiresAllDesiredReplicas(t *testing.T) {
	calls := 0
	run := func(_ context.Context, _ string, _ ...string) (string, error) {
		calls++
		if calls == 1 {
			return "2 1", nil
		}
		return "2 2", nil
	}
	check, err := WaitDeploymentAvailable(context.Background(), run, "fixture", "ace-apps", "ui-server", "ui-ready")
	if err != nil || calls < 2 || !strings.Contains(check.Message, "2/2") {
		t.Fatalf("readiness did not wait for total replicas: %+v, %v, polls=%d", check, err, calls)
	}
}
