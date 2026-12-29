package helm_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
)

// fakeCLI simulates kubectl/helm invocations without a real cluster,
// recording every call for ordering/idempotency/rollback assertions.
type fakeCLI struct {
	missingNamespace     bool
	namespaceTerminating bool
	namespacePolls       int
	failApply            bool
	failUpgrade          bool
	failRollback         bool
	secrets              map[string]bool
	calls                [][]string
}

func (f *fakeCLI) Run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, append([]string{name}, args...))

	switch {
	case name == "kubectl" && contains(args, "get") && contains(args, "deployment"):
		if contains(args, `jsonpath={.spec.replicas}{" "}{.status.availableReplicas}`) {
			return "1 1", nil
		}
		return "deployment.apps/auth-service\ndeployment.apps/ui-server\n", nil
	case name == "kubectl" && contains(args, "get") && contains(args, "namespace"):
		if f.namespaceTerminating {
			f.namespacePolls++
			if f.namespacePolls < 2 {
				return "Terminating", nil
			}
			f.namespaceTerminating = false
			f.missingNamespace = true
			return "", errors.New("simulated namespace not found after terminating")
		}
		if f.missingNamespace {
			return "", errors.New("simulated namespace not found")
		}
		return "Active", nil
	case name == "kubectl" && contains(args, "create") && contains(args, "namespace"):
		f.missingNamespace = false
		return "", nil
	case name == "kubectl" && contains(args, "label") && contains(args, "namespace"):
		return "", nil
	case name == "kubectl" && contains(args, "get") && contains(args, "secret"):
		if f.secrets == nil {
			f.secrets = map[string]bool{}
		}
		secret := args[len(args)-1]
		if f.secrets[secret] {
			return "", nil
		}
		return "", errors.New("simulated missing secret")
	case name == "kubectl" && contains(args, "create") && contains(args, "secret"):
		if f.secrets == nil {
			f.secrets = map[string]bool{}
		}
		for i, arg := range args {
			if arg == "generic" && i+1 < len(args) {
				f.secrets[args[i+1]] = true
				return "", nil
			}
		}
		return "", errors.New("simulated malformed secret create")
	case name == "kubectl" && contains(args, "delete") && contains(args, "secret"):
		if f.secrets == nil {
			f.secrets = map[string]bool{}
		}
		for i, arg := range args {
			if arg == "secret" && i+1 < len(args) {
				delete(f.secrets, args[i+1])
				return "", nil
			}
		}
		return "", nil
	case name == "kubectl" && contains(args, "rollout") && contains(args, "restart"):
		return "", nil
	case name == "kubectl" && contains(args, "apply"):
		if f.failApply {
			return "", errors.New("simulated apply failure")
		}
		return "", nil
	case name == "helm" && contains(args, "upgrade"):
		if f.failUpgrade {
			return "", errors.New("simulated upgrade failure")
		}
		return "", nil
	case name == "helm" && (contains(args, "rollback") || contains(args, "uninstall")):
		if f.failRollback {
			return "", errors.New("simulated rollback failure")
		}
		return "", nil
	}
	return "", fmt.Errorf("unrecognized invocation: %s %v", name, args)
}

func contains(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func joinCall(call []string) string { return strings.Join(call, " ") }

func sampleRelease(t *testing.T, dir string) helm.ChartRelease {
	t.Helper()
	chartPath := filepath.Join(dir, "appliance-chart-2.4.0.tgz")
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(chartPath, []byte("fake chart bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valuesPath, []byte("replicaCount: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return helm.ChartRelease{Name: "appliance", ChartPath: chartPath, Namespace: "appliance", ValuesPath: valuesPath, GeoEnabled: true}
}

func TestInstallOrUpgrade_DisablesGeoForNonGeoProfile(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)
	rel.GeoEnabled = false
	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}
	if _, err := a.InstallOrUpgrade(context.Background(), rel); err != nil {
		t.Fatal(err)
	}
	call := joinCall(fake.calls[len(fake.calls)-1])
	if !strings.Contains(call, "--set geo.enabled=false") {
		t.Fatalf("expected non-Geo profile to disable Geo in every rollout slice, got: %s", call)
	}
}

func TestRestartDeploymentUsesRolloutRestart(t *testing.T) {
	fake := &fakeCLI{}
	check, err := helm.RestartDeployment(context.Background(), fake.Run, "kubeconfig", "ace-control", "controlplane", "controlplane-restart")
	if err != nil {
		t.Fatal(err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("restart check = %s: %s", check.Status, check.Message)
	}
	if len(fake.calls) != 1 || joinCall(fake.calls[0]) != "kubectl --kubeconfig kubeconfig --namespace ace-control rollout restart deployment/controlplane" {
		t.Fatalf("unexpected rollout restart call: %v", fake.calls)
	}
}

func TestRestartDeploymentsUsesNamespaceRolloutRestart(t *testing.T) {
	fake := &fakeCLI{}
	check, err := helm.RestartDeployments(context.Background(), fake.Run, "kubeconfig", "ace-apps", "apps-restart")
	if err != nil {
		t.Fatal(err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("restart check = %s: %s", check.Status, check.Message)
	}
	expectedCalls := []string{
		"kubectl --kubeconfig kubeconfig --namespace ace-apps get deployment -o name",
		"kubectl --kubeconfig kubeconfig --namespace ace-apps rollout restart deployment/auth-service",
		"kubectl --kubeconfig kubeconfig --namespace ace-apps rollout restart deployment/ui-server",
		"kubectl --kubeconfig kubeconfig --namespace ace-apps get deployment auth-service -o jsonpath={.spec.replicas}{\" \"}{.status.availableReplicas}",
		"kubectl --kubeconfig kubeconfig --namespace ace-apps get deployment ui-server -o jsonpath={.spec.replicas}{\" \"}{.status.availableReplicas}",
	}
	if len(fake.calls) != len(expectedCalls) {
		t.Fatalf("unexpected namespace rollout restart call: %v", fake.calls)
	}
	for i, expected := range expectedCalls {
		if call := joinCall(fake.calls[i]); call != expected {
			t.Fatalf("call %d = %q, want %q", i, call, expected)
		}
	}
}

// Idempotency by construction: the wrapper must always use
// `helm upgrade --install`, never a bare `helm install`, so re-running it
// against an existing release is always safe.
func TestInstallOrUpgrade_UsesUpgradeInstall(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)

	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	check, err := a.InstallOrUpgrade(context.Background(), rel)
	if err != nil {
		t.Fatal(err)
	}
	if check.Status != evidence.StatusPass {
		t.Errorf("expected pass, got %s: %s", check.Status, check.Message)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("expected namespace check plus one helm invocation, got %v", fake.calls)
	}
	call := joinCall(fake.calls[0])
	if !strings.Contains(call, "kubectl --kubeconfig kubeconfig get namespace appliance") {
		t.Fatalf("expected namespace existence check first, got: %s", call)
	}
	call = joinCall(fake.calls[len(fake.calls)-1])
	if !strings.Contains(call, "upgrade --install") {
		t.Errorf("expected an idempotent `upgrade --install` invocation, got: %s", call)
	}
	if !strings.Contains(call, "--reset-values") {
		t.Errorf("expected complete signed values to replace stale release values, got: %s", call)
	}
	for _, want := range []string{
		"--set rollout.aceInfra.enabled=false",
		"--set rollout.aceSystem.enabled=true",
		"--set rollout.aceAppCore.enabled=false",
		"--set rollout.aceApps.enabled=false",
		"--set rollout.dnsSupport.enabled=false",
		"--set geo.enabled=true",
	} {
		if !strings.Contains(call, want) {
			t.Errorf("expected ownership pin %q, got: %s", want, call)
		}
	}
	if strings.Contains(call, "--create-namespace") {
		t.Errorf("expected namespace handling outside Helm, got: %s", call)
	}
	if strings.Contains(call, "--wait") || strings.Contains(call, "--timeout") {
		t.Errorf("runtime chart apply must not wait for readiness, got: %s", call)
	}
}

func TestInstallOrUpgrade_CoordinatedUpgradeUsesAtomicWait(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)
	rel.Atomic = true
	rel.Wait = true
	rel.Timeout = "15m"
	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}
	if _, err := a.InstallOrUpgrade(context.Background(), rel); err != nil {
		t.Fatal(err)
	}
	call := joinCall(fake.calls[len(fake.calls)-1])
	for _, want := range []string{"--atomic", "--wait", "--timeout 15m"} {
		if !strings.Contains(call, want) {
			t.Fatalf("coordinated upgrade missing %q: %s", want, call)
		}
	}
}

func TestInstallOrUpgrade_CreatesNamespaceWhenMissing(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)

	fake := &fakeCLI{missingNamespace: true}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	check, err := a.InstallOrUpgrade(context.Background(), rel)
	if err != nil {
		t.Fatal(err)
	}
	if check.Status != evidence.StatusPass {
		t.Errorf("expected pass, got %s: %s", check.Status, check.Message)
	}

	var sawCreate bool
	for _, call := range fake.calls {
		if len(call) > 0 && call[0] == "kubectl" && contains(call, "create") && contains(call, "namespace") {
			sawCreate = true
			break
		}
	}
	if !sawCreate {
		t.Fatalf("expected namespace creation when missing, got calls: %v", fake.calls)
	}
}

func TestInstallOrUpgrade_AppliesNamespaceLabels(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)
	rel.NamespaceLabels = helm.PrivilegedNamespaceLabels()
	fake := &fakeCLI{missingNamespace: true}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	if _, err := a.InstallOrUpgrade(context.Background(), rel); err != nil {
		t.Fatal(err)
	}
	var sawLabel bool
	for _, call := range fake.calls {
		joined := joinCall(call)
		if strings.Contains(joined, "label namespace") && strings.Contains(joined, "pod-security.kubernetes.io/enforce=privileged") {
			sawLabel = true
			break
		}
	}
	if !sawLabel {
		t.Fatalf("expected privileged PSA namespace labels, got calls: %v", fake.calls)
	}
}

func TestInstallOrUpgrade_WaitsForTerminatingNamespaceThenRecreates(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)

	fake := &fakeCLI{namespaceTerminating: true}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	check, err := a.InstallOrUpgrade(context.Background(), rel)
	if err != nil {
		t.Fatal(err)
	}
	if check.Status != evidence.StatusPass {
		t.Errorf("expected pass, got %s: %s", check.Status, check.Message)
	}

	var sawCreate bool
	for _, call := range fake.calls {
		if len(call) > 0 && call[0] == "kubectl" && contains(call, "create") && contains(call, "namespace") {
			sawCreate = true
			break
		}
	}
	if !sawCreate {
		t.Fatalf("expected namespace recreation after terminating state, got calls: %v", fake.calls)
	}
}

// Missing artifact: chart or values file absent from the bundle.
func TestInstallOrUpgrade_MissingChartFailsClosed(t *testing.T) {
	dir := t.TempDir()
	rel := sampleRelease(t, dir)
	rel.ChartPath = filepath.Join(dir, "never-delivered.tgz")

	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	if _, err := a.InstallOrUpgrade(context.Background(), rel); err == nil {
		t.Fatal("expected missing chart to fail")
	}
	if len(fake.calls) != 0 {
		t.Errorf("expected no helm invocation for a missing chart, got %v", fake.calls)
	}
}

// Rollback: a fresh install that failed must be uninstalled; a failed
// upgrade of an existing release must roll back to its prior revision.
func TestApplier_Rollback(t *testing.T) {
	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	if err := a.Rollback(context.Background(), "appliance", true); err != nil {
		t.Fatal(err)
	}
	if !contains(fake.calls[len(fake.calls)-1], "uninstall") {
		t.Errorf("expected a fresh-install failure to uninstall, got %v", fake.calls)
	}

	if err := a.Rollback(context.Background(), "appliance", false); err != nil {
		t.Fatal(err)
	}
	if !contains(fake.calls[len(fake.calls)-1], "rollback") {
		t.Errorf("expected an upgrade failure to roll back, got %v", fake.calls)
	}
}

func TestApplier_RollbackFailurePropagates(t *testing.T) {
	fake := &fakeCLI{failRollback: true}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	if err := a.Rollback(context.Background(), "appliance", true); err == nil {
		t.Error("expected simulated rollback failure to propagate")
	}
}

// Offline regression: none of this package's own Go code should ever
// resolve a hostname; every operation runs against local files and the
// local K3s API server via the (faked here) CLI.
func TestHelm_RequiresNoNetworkAccess(t *testing.T) {
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("network access is not permitted in this test")
		},
	}
	t.Cleanup(func() { net.DefaultResolver = original })

	dir := t.TempDir()
	rel := sampleRelease(t, dir)

	fake := &fakeCLI{}
	a := &helm.Applier{Run: fake.Run, Kubeconfig: "kubeconfig"}

	if _, err := a.InstallOrUpgrade(context.Background(), rel); err != nil {
		t.Fatalf("InstallOrUpgrade should succeed offline: %v", err)
	}
	if err := a.Rollback(context.Background(), rel.Name, true); err != nil {
		t.Fatalf("Rollback should succeed offline: %v", err)
	}
}
