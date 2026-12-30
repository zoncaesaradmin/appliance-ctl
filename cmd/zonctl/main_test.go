package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/manifest"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/support"
)

func captureStdout(t *testing.T, fn func() int) (string, int) {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	var exitCode int
	done := make(chan struct{})
	var buf bytes.Buffer
	go func() {
		io.Copy(&buf, r)
		close(done)
	}()

	exitCode = fn()

	w.Close()
	os.Stdout = old
	<-done

	return buf.String(), exitCode
}

func TestRun_UnknownCommand(t *testing.T) {
	_, code := captureStdout(t, func() int { return run([]string{"frobnicate"}) })
	if code != 2 {
		t.Errorf("expected exit code 2, got %d", code)
	}
}

func TestRequireControlPlaneLifecycleRejectsWorkerReceipt(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "control-1", "10.44.0.0/16", "10.43.0.0/16")
	clusterRecord.Topology = state.TopologyServerWorkers
	clusterRecord.Nodes = append(clusterRecord.Nodes, state.ClusterNode{ID: "worker-1", Name: "worker-1", Role: state.NodeRoleWorker, Roles: []string{state.NodeRoleWorker}})
	installed := &state.InstalledState{SchemaVersion: 1, ApplianceInstanceID: "worker-receipt", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1", Cluster: &clusterRecord, Components: state.Components{K3sVersion: "v1", ChartVersion: "2.4.0"}, K3sOwnership: state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"}, LastOperation: state.Operation{Type: "cluster-join", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now}, CreatedAt: now, UpdatedAt: now}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	if err := requireControlPlaneLifecycle(cliOptions{stateDir: stateDir, nodeName: "worker-1"}); err == nil {
		t.Fatal("worker receipt was allowed to run a control-plane lifecycle operation")
	}
	if err := requireControlPlaneLifecycle(cliOptions{stateDir: stateDir, nodeName: "control-1"}); err != nil {
		t.Fatalf("control plane rejected: %v", err)
	}
}

func TestRequireControlPlaneLifecycleAcceptsDashIPWhenHostnameDiffers(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "192-168-1-155", "10.44.0.0/16", "10.43.0.0/16")
	installed := &state.InstalledState{SchemaVersion: 1, ApplianceInstanceID: "prime-receipt", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1", Cluster: &clusterRecord, Components: state.Components{K3sVersion: "v1", ChartVersion: "2.4.0"}, K3sOwnership: state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"}, LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now}, CreatedAt: now, UpdatedAt: now}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	old := localIPv4s
	localIPv4s = func() []string { return []string{"192.168.1.155"} }
	t.Cleanup(func() { localIPv4s = old })

	if err := requireControlPlaneLifecycle(cliOptions{stateDir: stateDir, nodeName: "zonsyssrv5"}); err != nil {
		t.Fatalf("advertised prime rejected by hostname: %v", err)
	}
	if got := resolveApplianceNodeName(stateDir, "zonsyssrv5"); got != "192-168-1-155" {
		t.Fatalf("resolveApplianceNodeName = %q, want 192-168-1-155", got)
	}
	localIPv4s = func() []string { return []string{"192.168.1.153"} }
	if err := requireControlPlaneLifecycle(cliOptions{stateDir: stateDir, nodeName: "zonsyssrv3"}); err == nil {
		t.Fatal("extra prime must not run advertised-prime factory-reset")
	}
}

func TestClusterEnrollmentCreateWritesProtectedArtifactAndClusterTrust(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "control-1", "10.44.0.0/16", "10.43.0.0/16")
	installed := &state.InstalledState{
		SchemaVersion: 1, ApplianceInstanceID: "cluster-1", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1",
		ApplianceProfile: "std-llm", ApplianceName: "zon", Cluster: &clusterRecord,
		Components:    state.Components{K3sVersion: "v1.30.4+k3s1", ChartVersion: "2.4.0"},
		K3sOwnership:  state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now},
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(stateDir, "server-ca.crt")
	if err := os.WriteFile(caPath, []byte("test server ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCAPath, oldBootstrapCreate := clusterServerCAPath, clusterBootstrapTokenCreate
	clusterServerCAPath = caPath
	var createArgs []string
	clusterBootstrapTokenCreate = func(_ context.Context, ttl, description string) (string, error) {
		createArgs = []string{ttl, description}
		return "K10bootstrap-token", nil
	}
	t.Cleanup(func() { clusterServerCAPath, clusterBootstrapTokenCreate = oldCAPath, oldBootstrapCreate })

	outPath := filepath.Join(stateDir, "worker.enrollment")
	result := runClusterEnrollmentCreate(cliOptions{stateDir: stateDir, nodeName: "control-1", workerName: "gpu-1", workerRole: "inference", controlEndpoint: "https://10.0.0.10:6443", enrollmentOut: outPath, enrollmentTTL: "15m"}, slog.Default(), commandResult{Command: "cluster-enrollment-create"})
	if result.Status != "succeeded" {
		t.Fatalf("result = %+v", result)
	}
	if len(createArgs) != 2 || createArgs[0] != "15m" || !strings.Contains(createArgs[1], "gpu-1") {
		t.Fatalf("bootstrap token create arguments = %v", createArgs)
	}
	if strings.Contains(string(result.Data), "K10bootstrap-token") {
		t.Fatalf("join token leaked into result: %s", result.Data)
	}
	info, err := os.Stat(outPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("enrollment artifact mode, info=%v err=%v", info, err)
	}
	updated, err := state.Load(filepath.Join(stateDir, "installed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if updated.Cluster.Topology != state.TopologyServerWorkers || updated.Cluster.EnrollmentSignerFingerprint == "" {
		t.Fatalf("cluster trust state = %+v", updated.Cluster)
	}
}

func TestClusterEnrollmentCreateAcceptsAnyKnownPrimeAPI(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "192-168-1-155", "10.44.0.0/16", "10.43.0.0/16")
	clusterRecord.SetPreferredAPI("192.168.1.155")
	clusterRecord.AddAPIEndpoints("192.168.1.153", "192.168.1.152")
	installed := &state.InstalledState{
		SchemaVersion: 1, ApplianceInstanceID: "cluster-1", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1",
		ApplianceProfile: "core", ApplianceName: "zon", Cluster: &clusterRecord,
		Components:    state.Components{K3sVersion: "v1.30.4+k3s1", ChartVersion: "2.4.0"},
		K3sOwnership:  state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now},
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(stateDir, "server-ca.crt")
	if err := os.WriteFile(caPath, []byte("test server ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCAPath, oldBootstrapCreate := clusterServerCAPath, clusterBootstrapTokenCreate
	clusterServerCAPath = caPath
	clusterBootstrapTokenCreate = func(_ context.Context, ttl, description string) (string, error) {
		return "K10bootstrap-token", nil
	}
	t.Cleanup(func() { clusterServerCAPath, clusterBootstrapTokenCreate = oldCAPath, oldBootstrapCreate })

	outPath := filepath.Join(stateDir, "worker.enrollment")
	result := runClusterEnrollmentCreate(cliOptions{stateDir: stateDir, nodeName: "192-168-1-155", workerName: "gpu-1", workerRole: "worker", controlEndpoint: "https://192.168.1.153:6443", enrollmentOut: outPath, enrollmentTTL: "15m"}, slog.Default(), commandResult{Command: "cluster-enrollment-create"})
	if result.Status != "succeeded" {
		t.Fatalf("result = %+v", result)
	}
	updated, err := state.Load(filepath.Join(stateDir, "installed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if updated.Cluster.ControlEndpoint != "https://192.168.1.155:6443" {
		t.Fatalf("preferred API overwritten: %q", updated.Cluster.ControlEndpoint)
	}
	rejected := runClusterEnrollmentCreate(cliOptions{stateDir: stateDir, nodeName: "192-168-1-155", workerName: "gpu-2", workerRole: "worker", controlEndpoint: "https://192.168.1.200:6443", enrollmentOut: filepath.Join(stateDir, "bad.enrollment"), enrollmentTTL: "15m"}, slog.Default(), commandResult{Command: "cluster-enrollment-create"})
	if rejected.Status == "succeeded" {
		t.Fatal("unknown API URL must be rejected")
	}
}

func TestClusterEnrollmentCreateRejectsFinalizedThreeServerTopology(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "server-a", "10.44.0.0/16", "10.43.0.0/16")
	clusterRecord.Topology = state.TopologyMultiServer
	clusterRecord.DeploymentTopology = state.DeploymentTopologyEmbeddedEtcdV1
	clusterRecord.SetPreferredAPI("10.0.0.11")
	clusterRecord.AddAPIEndpoints("10.0.0.12", "10.0.0.13")
	installed := &state.InstalledState{
		SchemaVersion: 1, ApplianceInstanceID: "cluster-1", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1",
		ApplianceProfile: "core", ApplianceName: "zon", Cluster: &clusterRecord,
		Components:    state.Components{K3sVersion: "v1.30.4+k3s1", ChartVersion: "2.4.0"},
		K3sOwnership:  state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now},
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}

	result := runClusterEnrollmentCreate(cliOptions{
		stateDir: stateDir, nodeName: "server-a", workerName: "worker-1", workerRole: "worker",
		controlEndpoint: "https://10.0.0.12:6443", enrollmentOut: filepath.Join(stateDir, "worker.enrollment"), enrollmentTTL: "15m",
	}, slog.Default(), commandResult{Command: "cluster-enrollment-create"})
	if result.Status == "succeeded" || !strings.Contains(result.Message, "not supported by the finalized embedded-etcd topology") {
		t.Fatalf("three-server enrollment must be rejected, result = %+v", result)
	}
}

func TestClusterEnrollmentCreatePrimeUsesServerToken(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	clusterRecord := state.NewSingleServerCluster("cluster-1", "control-1", "10.44.0.0/16", "10.43.0.0/16")
	installed := &state.InstalledState{
		SchemaVersion: 1, ApplianceInstanceID: "cluster-1", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1",
		ApplianceProfile: "core", ApplianceName: "zon", Cluster: &clusterRecord,
		Components:    state.Components{K3sVersion: "v1.30.4+k3s1", ChartVersion: "2.4.0"},
		K3sOwnership:  state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now},
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(stateDir, "server-ca.crt")
	if err := os.WriteFile(caPath, []byte("test server ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCAPath, oldBootstrapCreate, oldServerToken := clusterServerCAPath, clusterBootstrapTokenCreate, clusterServerTokenRead
	clusterServerCAPath = caPath
	bootstrapCalled := false
	clusterBootstrapTokenCreate = func(_ context.Context, ttl, description string) (string, error) {
		bootstrapCalled = true
		return "K10bootstrap-token", nil
	}
	clusterServerTokenRead = func() (string, error) {
		return "K10server-node-token", nil
	}
	t.Cleanup(func() {
		clusterServerCAPath, clusterBootstrapTokenCreate, clusterServerTokenRead = oldCAPath, oldBootstrapCreate, oldServerToken
	})

	outPath := filepath.Join(stateDir, "prime.enrollment")
	result := runClusterEnrollmentCreate(cliOptions{stateDir: stateDir, nodeName: "control-1", workerName: "prime-2", workerRole: "prime", controlEndpoint: "https://10.0.0.10:6443", enrollmentOut: outPath, enrollmentTTL: "15m"}, slog.Default(), commandResult{Command: "cluster-enrollment-create"})
	if result.Status != "succeeded" {
		t.Fatalf("result = %+v", result)
	}
	if bootstrapCalled {
		t.Fatal("prime enrollment must not create a K3s agent bootstrap token")
	}
	if strings.Contains(string(result.Data), "K10server-node-token") {
		t.Fatalf("server token leaked into result: %s", result.Data)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"nodeRole": "prime"`) && !strings.Contains(string(body), `"nodeRole":"prime"`) {
		t.Fatalf("enrollment missing prime role:\n%s", body)
	}
}

func TestRun_InvalidOutputFlag(t *testing.T) {
	_, code := captureStdout(t, func() int {
		return run([]string{"status", "--output", "xml", "--state-dir", t.TempDir()})
	})
	if code != 2 {
		t.Errorf("expected exit code 2 for invalid --output, got %d", code)
	}
}

// Destructive confirmation: uninstall must refuse without --confirm,
// before ever touching K3s.
func TestRun_UninstallRequiresConfirmation(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"uninstall", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "--confirm") {
		t.Errorf("expected a clear missing-confirmation error, got: %s", out)
	}
}

// Destructive confirmation: factory-reset must refuse at each of its
// three independent gates (token, acknowledgment, backup/override),
// never falling through to the actual teardown.
func TestRun_FactoryResetRequiresFullConfirmation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no confirm", nil, "--confirm"},
		{"no acknowledgment", []string{"--confirm", "yes"}, "--acknowledge-data-loss"},
		{"no backup or override", []string{"--confirm", "yes", "--acknowledge-data-loss"}, "--backup-id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"factory-reset", "--output", "json", "--state-dir", t.TempDir()}, tc.args...)
			out, code := captureStdout(t, func() int { return run(args) })
			if code != 1 {
				t.Errorf("expected exit code 1, got %d", code)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("expected error mentioning %q, got: %s", tc.want, out)
			}
		})
	}
}

func TestRun_FactoryResetDryRunReportsConfirmation(t *testing.T) {
	stateDir := t.TempDir()
	out, code := captureStdout(t, func() int {
		return run([]string{"factory-reset", "--output", "json", "--state-dir", stateDir, "--dry-run", "--confirm", "fixture", "--acknowledge-data-loss", "--force-data-loss"})
	})
	if code != 0 || !strings.Contains(out, "recovery inputs verified (dry run)") || !strings.Contains(out, `"confirmation"`) {
		t.Fatalf("dry run failed: %d %s", code, out)
	}
}

func TestRun_MutatingCommandWritesJournal(t *testing.T) {
	stateDir := t.TempDir()

	// No --bundle-dir: install's real body fails fast with a clear error,
	// but the journal must still record the attempted transaction.
	_, code := captureStdout(t, func() int {
		return run([]string{"install", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}

	journalPath := filepath.Join(stateDir, "transaction.json")
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("expected a transaction journal to be written, stat error: %v", err)
	}
}

// The signed bundle is the only supported v1 install source.
func TestRun_InstallRequiresBundleDir(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"install", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "--bundle-dir is required") {
		t.Errorf("expected a clear missing --bundle-dir error, got: %s", out)
	}
}

func TestInstalledBundleVersionMismatchIgnoresRebuiltReleaseID(t *testing.T) {
	installed := &state.InstalledState{InstalledVersion: "0.1.0", InstalledReleaseID: "local-0.1.0-old", Cluster: &state.Cluster{ID: "cluster-1"}}
	if err := installedBundleVersionMismatch(installed, "0.1.0"); err != nil {
		t.Fatalf("same version was rejected: %v", err)
	}
	if err := installedBundleVersionMismatch(installed, "0.2.0"); err == nil || !strings.Contains(err.Error(), "0.1.0") {
		t.Fatalf("different version was accepted: %v", err)
	}
	if err := installedBundleVersionMismatch(nil, "0.1.0"); err != nil {
		t.Fatalf("missing receipt was rejected: %v", err)
	}
}

func TestRun_ClusterHACheckRequiresVerifiedInputsWithoutHostMutation(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "not-created")
	out, code := captureStdout(t, func() int {
		return run([]string{"cluster-ha-check", "--output", "json", "--state-dir", stateDir})
	})
	if code != 2 || !strings.Contains(out, "--bundle-dir is required") {
		t.Fatalf("expected missing bundle rejection, code=%d output=%s", code, out)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("read-only HA check changed host state: %v", err)
	}
}

// With --bundle-dir present, install should advance to bundle loading
// rather than failing the upfront source-selection gate.
func TestRun_InstallBundleDirAdvancesToBundleLoad(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "not-created")
	out, code := captureStdout(t, func() int {
		return run([]string{"install", "--output", "json", "--state-dir", stateDir, "--bundle-dir", filepath.Join(t.TempDir(), "missing-bundle")})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if strings.Contains(out, "--bundle-dir is required") {
		t.Errorf("expected --bundle-dir to avoid the missing-bundle-dir error entirely, got: %s", out)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("invalid release input changed host state before verification: %v", err)
	}
}

func TestRun_DryRunDoesNotWriteJournal(t *testing.T) {
	stateDir := t.TempDir()

	_, code := captureStdout(t, func() int {
		return run([]string{"install", "--dry-run", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}

	journalPath := filepath.Join(stateDir, "transaction.json")
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Errorf("expected --dry-run to leave no journal file, stat err=%v", err)
	}
}

// The real preflight body now runs for real: it must produce a
// schema-shaped result with the two fields the command-result schema
// requires for preflight (overallStatus, evidenceReportId), whatever the
// actual verdict on this machine happens to be.
func TestRun_PreflightProducesSchemaShapedResult(t *testing.T) {
	stateDir := t.TempDir()

	out, _ := captureStdout(t, func() int {
		return run([]string{"preflight", "--output", "json", "--state-dir", stateDir})
	})
	if !strings.Contains(out, `"overallStatus"`) || !strings.Contains(out, `"evidenceReportId"`) {
		t.Errorf("expected preflight result data to include overallStatus and evidenceReportId, got: %s", out)
	}
}

func TestRecoveryBackupResultMatchesCommandSchema(t *testing.T) {
	data, err := json.Marshal(map[string]string{
		"recoverySetId":           "recovery-20261201T1433Z",
		"path":                    "/var/lib/zon/recovery/clean-reinstall-0.1.0-run",
		"databaseChecksum":        "sha256:database",
		"configurationRevisionId": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	result := finish(commandResult{
		SchemaVersion:    1,
		Command:          "backup",
		ApplianceVersion: version,
		StartedAt:        time.Now().UTC().Format(time.RFC3339),
	}, "succeeded", 0, "verified PostgreSQL recovery set created", data)
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Validate(manifest.KindCommandResult, raw); err != nil {
		t.Fatalf("recovery backup result failed schema validation: %v", err)
	}
}

func TestWithFailureDiagnosticsIncludesEvidencePathAndFirstDiagnostic(t *testing.T) {
	msg := withFailureDiagnostics(
		"install: helm failed",
		[]evidence.Check{
			{ID: "prep", Status: evidence.StatusPass, Message: "ok"},
			{ID: "helm-release-appliance-pod-logs", Status: evidence.StatusOperatorAction, Message: "line one\nline two"},
		},
		"/var/lib/zon/state/evidence/evidence-test.json",
	)
	for _, want := range []string{
		"install: helm failed",
		"evidence report: /var/lib/zon/state/evidence/evidence-test.json",
		"first diagnostic: helm-release-appliance-pod-logs: line one line two",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q missing %q", msg, want)
		}
	}
}

// Dependency failure: status must report an unhealthy k3s dependency
// (never running on this dev machine) with the correct schema shape and
// a non-zero exit code, without treating the command itself as failed.
func TestRun_StatusReportsK3sDependencyFailure(t *testing.T) {
	stateDir := t.TempDir()

	out, code := captureStdout(t, func() int {
		return run([]string{"status", "--output", "json", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected exit code 1 reflecting the unhealthy dependency, got %d", code)
	}

	var result struct {
		Status string `json:"status"`
		Data   struct {
			K3sHealthy      bool `json:"k3sHealthy"`
			ComponentHealth []struct {
				Name    string `json:"name"`
				Healthy bool   `json:"healthy"`
				Detail  string `json:"detail"`
			} `json:"componentHealth"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("expected valid JSON, got: %s (%v)", out, err)
	}
	if result.Status != "succeeded" {
		t.Errorf("expected the status command itself to succeed even when it reports bad health, got %q", result.Status)
	}
	if result.Data.K3sHealthy {
		t.Error("expected k3sHealthy=false since k3s is never running on this dev machine")
	}
	if len(result.Data.ComponentHealth) != 1 || result.Data.ComponentHealth[0].Detail == "" {
		t.Errorf("expected a componentHealth entry with a failure detail, got %+v", result.Data.ComponentHealth)
	}
}

// Dependency failure: verify must report the missing installed-state
// dependency, again as a successful command reporting a bad verdict.
func TestRun_VerifyReportsMissingInstalledState(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"verify", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, `"manifestValid":false`) {
		t.Errorf("expected manifestValid=false when nothing is installed, got: %s", out)
	}
}

// The support bundle must actually collect the real installed-state
// content when present, not just a diagnostics summary.
func TestRun_SupportBundleCollectsInstalledState(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	installed := &state.InstalledState{
		SchemaVersion:       1,
		ApplianceInstanceID: "test-instance",
		InstalledVersion:    "2.4.0",
		InstalledReleaseID:  "01J8QK3F9G7XA6P0V6ZC9N6R4T",
		Components:          state.Components{K3sVersion: "v1.30.4+k3s1", ChartVersion: "2.4.0"},
		K3sOwnership:        state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{
			Type: "install", Status: "completed", TransactionID: "txn-test",
			StartedAt: now, CompletedAt: &now,
		},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}

	out, code := captureStdout(t, func() int {
		return run([]string{"support-bundle", "--output", "json", "--state-dir", stateDir})
	})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d: %s", code, out)
	}

	var result struct {
		Data struct {
			BundlePath string `json:"bundlePath"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("expected valid JSON, got: %s (%v)", out, err)
	}

	files, err := support.Extract(result.Data.BundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["installed-state.json"]; !ok {
		t.Errorf("expected installed-state.json in the support bundle, got entries: %v", keysOf(files))
	}
	if !strings.Contains(string(files["installed-state.json"]), "2.4.0") {
		t.Error("expected the collected installed-state.json to contain the real installed version")
	}
}

func keysOf(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestRun_BackupRequiresInstalledState(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"backup", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "nothing is installed") {
		t.Errorf("expected a clear not-installed error, got: %s", out)
	}
}

func TestRequireLegacySingleHostLifecycleOnlyRejectsCoordinatedThreeServerReceipt(t *testing.T) {
	opts := cliOptions{stateDir: t.TempDir()}
	legacy := &state.InstalledState{Cluster: &state.Cluster{Topology: state.TopologyMultiServer}}
	if err := requireLegacySingleHostLifecycle(opts, legacy, "backup"); err != nil {
		t.Fatalf("legacy multi-server receipt unexpectedly rejected: %v", err)
	}

	coordinated := &state.InstalledState{Cluster: &state.Cluster{
		Topology:           state.TopologyMultiServer,
		DeploymentTopology: state.DeploymentTopologyEmbeddedEtcdV1,
	}}
	if err := requireLegacySingleHostLifecycle(opts, coordinated, "factory-reset"); err != nil {
		t.Fatalf("embedded-etcd factory-reset rejected: %v", err)
	}
	for _, command := range []string{"backup", "restore", "repair", "upgrade", "uninstall"} {
		if err := requireLegacySingleHostLifecycle(opts, coordinated, command); err == nil || !strings.Contains(err.Error(), "cluster-safe coordinated lifecycle") {
			t.Errorf("%s accepted coordinated receipt or gave unclear error: %v", command, err)
		}
	}
}

func TestRequireLegacySingleHostLifecycleRejectsStagedPeerWithoutInstalledReceipt(t *testing.T) {
	opts := cliOptions{stateDir: t.TempDir()}
	now := time.Now().UTC()
	staged := clustertopology.BootstrapState{
		SchemaVersion: clustertopology.BootstrapStateVersion, Topology: clustertopology.EmbeddedEtcdV1,
		InventoryFingerprint: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ClusterID:            "cluster-1", ApplianceName: "zon", ApplianceProfile: "core", DNSZone: "appliance.internal",
		ReleaseID: "release-1", BundleVersion: "2.4.0", K3sVersion: "v1.30.4+k3s1", LocalNode: "server-b",
		Phase: clustertopology.PhaseJoined, NodeUID: "node-uid", CreatedAt: now, UpdatedAt: now,
	}
	if err := clustertopology.SaveBootstrapState(filepath.Join(opts.stateDir, "cluster-bootstrap-state.json"), staged); err != nil {
		t.Fatal(err)
	}
	if err := requireLegacySingleHostLifecycle(opts, nil, "uninstall"); err == nil || !strings.Contains(err.Error(), "cluster-safe coordinated lifecycle") {
		t.Fatalf("staged peer was allowed to uninstall: %v", err)
	}
	if err := requireLegacySingleHostLifecycle(opts, nil, "factory-reset"); err != nil {
		t.Fatalf("staged peer factory-reset rejected: %v", err)
	}
	if note := embeddedEtcdFactoryResetScope(opts, nil); !strings.Contains(note, "every other embedded-etcd server") {
		t.Fatalf("staged peer reset scope = %q", note)
	}
}

func TestRun_BackupRefusesLegacySnapshotForPostgresControlPlane(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now().UTC()
	installed := &state.InstalledState{
		SchemaVersion: 1, ApplianceInstanceID: "postgres-control-plane", InstalledVersion: "2.4.0", InstalledReleaseID: "release-1",
		Components:    state.Components{K3sVersion: "v1", ChartVersion: "2.4.0", DatabaseEngine: "postgres"},
		K3sOwnership:  state.K3sOwnership{Owned: true, OwnerApplianceVersion: "2.4.0"},
		LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn-1", StartedAt: now, CompletedAt: &now},
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := state.Save(filepath.Join(stateDir, "installed-state.json"), installed); err != nil {
		t.Fatal(err)
	}
	out, code := captureStdout(t, func() int {
		return run([]string{"backup", "--output", "json", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "requires --recovery-set") {
		t.Errorf("expected PostgreSQL safety refusal, got: %s", out)
	}
}

func TestRun_UpgradeRequiresBundleDir(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"upgrade", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "--bundle-dir is required") {
		t.Errorf("expected a clear missing --bundle-dir error, got: %s", out)
	}
}

// With --bundle-dir present, upgrade should advance to bundle loading.
func TestRun_UpgradeBundleDirAdvancesToBundleLoad(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"upgrade", "--output", "json", "--state-dir", t.TempDir(), "--bundle-dir", filepath.Join(t.TempDir(), "missing-bundle")})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if strings.Contains(out, "--bundle-dir is required") {
		t.Errorf("expected --bundle-dir to avoid the missing-bundle-dir error entirely, got: %s", out)
	}
}

func TestRun_RestoreRequiresBackupID(t *testing.T) {
	out, code := captureStdout(t, func() int {
		return run([]string{"restore", "--output", "json", "--state-dir", t.TempDir()})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "--backup-id is required") {
		t.Errorf("expected a clear missing --backup-id error, got: %s", out)
	}
}

// Failure injection at the CLI layer: an interrupted prior operation must
// block a new mutating command, except the recovery commands (repair,
// uninstall, factory-reset).
func TestRun_InterruptedOperationBlocksNewCommandExceptRecovery(t *testing.T) {
	stateDir := t.TempDir()
	journalPath := filepath.Join(stateDir, "transaction.json")
	interrupted := `{"transactionId":"txn-crashed","type":"install","status":"in-progress","startedAt":"2026-07-03T20:00:00Z"}`
	if err := os.WriteFile(journalPath, []byte(interrupted), 0o640); err != nil {
		t.Fatal(err)
	}

	out, code := captureStdout(t, func() int {
		return run([]string{"install", "--output", "json", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(out, "txn-crashed") {
		t.Errorf("expected the blocked result to reference the interrupted transaction, got: %s", out)
	}
	if !strings.Contains(out, "uninstall") {
		t.Errorf("expected blocked message to mention uninstall recovery, got: %s", out)
	}

	_, code = captureStdout(t, func() int {
		return run([]string{"repair", "--output", "json", "--state-dir", stateDir})
	})
	if code != 1 {
		t.Errorf("expected repair to proceed past the interrupt gate, got exit code %d", code)
	}

	out, code = captureStdout(t, func() int {
		return run([]string{"uninstall", "--confirm", "yes", "--output", "json", "--state-dir", stateDir})
	})
	if strings.Contains(out, "did not complete") || strings.Contains(out, "txn-crashed") && strings.Contains(out, "run 'zonctl repair'") {
		t.Fatalf("uninstall must not be blocked by the interrupted-operation gate, got: %s", out)
	}
	// Teardown may still fail on non-Linux CI (no systemd); the gate itself is what this test covers.
	_ = code
}

func TestEffectiveTLSSANs_DefaultsToNodeName(t *testing.T) {
	got := effectiveTLSSANs("appliance.internal.example.com", "")
	if len(got) != 1 || got[0] != "appliance.internal.example.com" {
		t.Fatalf("effectiveTLSSANs = %#v, want appliance.internal.example.com", got)
	}
}

func TestEffectiveTLSSANs_PrefersFQDNAndKeepsExtras(t *testing.T) {
	got := effectiveTLSSANs("zonsyssrv1", "registry1.appliance.internal", "192.168.1.101", "zonsyssrv1")
	want := []string{"registry1.appliance.internal", "zonsyssrv1", "192.168.1.101"}
	if len(got) != len(want) {
		t.Fatalf("effectiveTLSSANs length = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("effectiveTLSSANs = %#v, want %#v", got, want)
		}
	}
}

func TestInstallTLSSANs_UsesApplianceIdentity(t *testing.T) {
	got := installTLSSANs(cliOptions{
		applianceName: "registry1",
		dnsZone:       "appliance.internal",
		nodeName:      "zonsyssrv1",
		tlsSANs:       []string{"192.168.1.101"},
	})
	want := []string{"registry1.appliance.internal", "zonsyssrv1", "registry1.local", "manage.ap", "10.42.0.1", "192.168.1.101"}
	if len(got) != len(want) {
		t.Fatalf("installTLSSANs = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("installTLSSANs = %#v, want %#v", got, want)
		}
	}
}

func TestInstallTLSSANs_AlwaysAddsMDNSAndWifiSANs(t *testing.T) {
	got := installTLSSANs(cliOptions{
		applianceName: "registry1",
		dnsZone:       "appliance.internal",
		nodeName:      "zonsyssrv1",
	})
	want := []string{"registry1.appliance.internal", "zonsyssrv1", "registry1.local", "manage.ap", "10.42.0.1"}
	if len(got) != len(want) {
		t.Fatalf("installTLSSANs = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("installTLSSANs = %#v, want %#v", got, want)
		}
	}
}

func TestRun_AudienceOriginFlagsAcceptedForLifecycleCommands(t *testing.T) {
	for _, command := range []string{"install", "upgrade", "cluster-finalize"} {
		t.Run(command, func(t *testing.T) {
			output, code := captureStdout(t, func() int {
				return run([]string{command, "--dry-run", "--output", "json", "--state-dir", t.TempDir(), "--public-origin", "https://app.customer.example:8443", "--provider-origin", "https://partners.other.test:9443", "--operator-origin", "https://staff.other.test:7443"})
			})
			expectedCode := 1
			if command == "cluster-finalize" {
				expectedCode = 2
			}
			if code != expectedCode || !strings.Contains(output, "--bundle-dir") {
				t.Fatalf("expected recognized flags to reach bundle validation, code=%d output=%s", code, output)
			}
		})
	}
}
