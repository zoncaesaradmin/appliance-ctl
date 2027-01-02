package teardown_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/teardown"
)

func TestMain(m *testing.M) {
	// Avoid touching the real host's systemd-resolved during unit tests.
	teardown.RestoreHostDNS = func() error { return nil }
	os.Exit(m.Run())
}

type fakeK3s struct {
	stopCalls         int
	stopErr           error
	cleanupCalls      int
	cleanupErr        error
	daemonReloadCalls int
	daemonReloadErr   error
	serviceMissing    bool
}

func (f *fakeK3s) ops() k3s.Ops {
	return k3s.Ops{
		DetectService: func(string) (k3s.ServiceSignal, error) {
			return k3s.ServiceSignal{Detected: !f.serviceMissing, Active: !f.serviceMissing}, nil
		},
		Stop: func(string) error {
			f.stopCalls++
			return f.stopErr
		},
		CleanupNodeNetwork: func(string, []string) error {
			f.cleanupCalls++
			return f.cleanupErr
		},
		DaemonReload: func() error {
			f.daemonReloadCalls++
			return f.daemonReloadErr
		},
		RemoveKubectlSymlink: k3s.RemoveKubectlSymlink,
	}
}

type installedFiles struct {
	stateDir                string
	binaryPath              string
	configPath              string
	registriesPath          string
	unitPath                string
	kubectlSymlinkPath      string
	installedStatePath      string
	dataDir                 string
	controlPlaneDatabaseDir string
	metadataBundlesDir      string
	inferenceModelsDir      string
	workspaceRootDir        string
	workspaceFilePath       string
	zonctlRealPath          string
	zonctlLauncherPath      string
	// Other things stateDir accumulates over normal operation, besides
	// installed-state.json — factory-reset must wipe these too, not just
	// that one file.
	installerLockPath   string
	transactionJSONPath string
	evidenceFilePath    string
	backupFilePath      string
}

func setupInstalledFiles(t *testing.T) installedFiles {
	t.Helper()
	stateDir := t.TempDir()
	f := installedFiles{
		stateDir:                stateDir,
		binaryPath:              filepath.Join(stateDir, "..", "bin", "k3s"),
		configPath:              filepath.Join(stateDir, "..", "k3s", "config.yaml"),
		registriesPath:          filepath.Join(stateDir, "..", "k3s", "registries.yaml"),
		unitPath:                filepath.Join(stateDir, "..", "systemd", "k3s.service"),
		kubectlSymlinkPath:      filepath.Join(stateDir, "..", "bin", "kubectl"),
		installedStatePath:      filepath.Join(stateDir, "installed-state.json"),
		dataDir:                 filepath.Join(stateDir, "..", "k3s-data"),
		controlPlaneDatabaseDir: filepath.Join(stateDir, "..", "data", "zon", "controlplane-database"),
		metadataBundlesDir:      filepath.Join(stateDir, "..", "data", "zon", "metadata-bundles"),
		inferenceModelsDir:      filepath.Join(stateDir, "..", "data", "zon", "inference", "models"),
		workspaceRootDir:        filepath.Join(stateDir, "..", "data", "zon", "workspaces"),
		zonctlRealPath:          filepath.Join(stateDir, "..", "zonctl-lib", "bin", "zonctl-real"),
		zonctlLauncherPath:      filepath.Join(stateDir, "..", "bin", "zonctl"),
		installerLockPath:       filepath.Join(stateDir, "installer.lock"),
		transactionJSONPath:     filepath.Join(stateDir, "transaction.json"),
		evidenceFilePath:        filepath.Join(stateDir, "evidence", "evidence-txn-0001.json"),
		backupFilePath:          filepath.Join(stateDir, "backups", "backup-0001", "manifest.json"),
	}
	f.workspaceFilePath = filepath.Join(f.workspaceRootDir, "myws", "repo", "README.md")
	helmPath := filepath.Join(filepath.Dir(f.zonctlRealPath), "helm")

	for _, p := range []string{f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.installedStatePath, f.zonctlRealPath, f.zonctlLauncherPath, helmPath, f.installerLockPath, f.transactionJSONPath, f.evidenceFilePath, f.backupFilePath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("content"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(f.binaryPath, f.kubectlSymlinkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dataDir, "state.db"), []byte("appliance data"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.controlPlaneDatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.controlPlaneDatabaseDir, "PG_VERSION"), []byte("17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.metadataBundlesDir, "appliance-metadata-bundle-2.4.0.0"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.metadataBundlesDir, "appliance-metadata-bundle-2.4.0.0", "bundle.yaml"), []byte("policy: test"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.inferenceModelsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.inferenceModelsDir, "registry.json"), []byte(`{"models":{}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(f.workspaceFilePath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.workspaceFilePath, []byte("workspace data"), 0o640); err != nil {
		t.Fatal(err)
	}
	return f
}

func runFactoryResetForTest(t *testing.T, f installedFiles, fake *fakeK3s, recentBackupVerified, dataLossOverride bool) error {
	t.Helper()
	_, err := teardown.FactoryReset(context.Background(), fake.ops(), "k3s.service", f.stateDir, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), []string{"cni0", "flannel.1"}, f.dataDir, f.controlPlaneDatabaseDir, f.metadataBundlesDir, f.inferenceModelsDir, f.zonctlRealPath, f.zonctlLauncherPath, recentBackupVerified, dataLossOverride)
	return err
}

func TestUninstall_RestoresHostDNS(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}
	called := false
	teardown.RestoreHostDNS = func() error {
		called = true
		return nil
	}
	t.Cleanup(func() { teardown.RestoreHostDNS = func() error { return nil } })

	checks, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !called {
		t.Fatal("expected RestoreHostDNS to be called")
	}
	var saw bool
	for _, c := range checks {
		if c.ID == "teardown-restore-host-dns" && c.Status == evidence.StatusPass {
			saw = true
			break
		}
	}
	if !saw {
		t.Fatalf("missing teardown-restore-host-dns pass check: %#v", checks)
	}
}

// Data preservation: uninstall must remove K3s and the ownership record
// but must never touch the data directory.
func TestUninstall_PreservesDataDirectory(t *testing.T) {
	f := setupInstalledFiles(t)
	if err := k3s.WriteRecoveryPolicy(f.configPath, f.unitPath, f.dataDir, true); err != nil {
		t.Fatal(err)
	}
	fake := &fakeK3s{}

	checks, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"})
	if err != nil {
		t.Fatalf("expected uninstall to succeed, got: %v", err)
	}
	if fake.stopCalls != 1 {
		t.Errorf("expected k3s to be stopped exactly once, got %d", fake.stopCalls)
	}
	if fake.cleanupCalls != 1 {
		t.Errorf("expected K3s CNI cleanup exactly once, got %d", fake.cleanupCalls)
	}
	if fake.daemonReloadCalls != 1 {
		t.Errorf("expected systemd daemon-reload exactly once after removing the unit file, got %d", fake.daemonReloadCalls)
	}
	if len(checks) == 0 {
		t.Error("expected evidence checks")
	}

	for _, p := range []string{f.binaryPath, f.configPath, f.unitPath, f.installedStatePath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed, stat err=%v", p, err)
		}
	}

	for _, path := range k3s.RecoveryPolicyPaths(f.configPath, f.unitPath, f.dataDir) {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected owned policy file removed, got %v", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(f.dataDir, "state.db"))
	if err != nil {
		t.Fatalf("expected the data directory to survive uninstall: %v", err)
	}
	if string(data) != "appliance data" {
		t.Error("expected data directory contents to be unchanged")
	}
}

// Uninstall must keep zonctl itself in place — you need it on the host
// to reinstall afterward. Only factory-reset removes it.
func TestUninstall_KeepsZonctlBinaries(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}

	if _, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"}); err != nil {
		t.Fatalf("expected uninstall to succeed, got: %v", err)
	}
	for _, p := range []string{f.zonctlRealPath, f.zonctlLauncherPath} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected %s to survive a plain uninstall, stat err=%v", p, err)
		}
	}
}

// This is the exact incident this test guards against: a stale "kubectl"
// symlink left pointing at a removed k3s binary silently breaks every
// future `kubectl` invocation (zonctl's own included) until the next
// install happens to overwrite it. Uninstall must clean it up itself.
func TestUninstall_RemovesKubectlSymlink(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}

	if _, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"}); err != nil {
		t.Fatalf("expected uninstall to succeed, got: %v", err)
	}
	if _, err := os.Lstat(f.kubectlSymlinkPath); !os.IsNotExist(err) {
		t.Errorf("expected the kubectl symlink to be removed, stat err=%v", err)
	}
}

func TestUninstall_StopFailurePropagatesAndPreservesFiles(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{stopErr: os.ErrPermission}

	if _, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"}); err == nil {
		t.Fatal("expected a stop failure to fail the uninstall")
	}
	if _, err := os.Stat(f.binaryPath); err != nil {
		t.Error("expected the binary to remain if k3s could not be stopped")
	}
}

func TestUninstall_RemovesStateWhenK3sServiceAlreadyMissing(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{serviceMissing: true}

	if _, err := teardown.Uninstall(context.Background(), fake.ops(), "k3s.service", f.installedStatePath, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), f.dataDir, []string{"cni0", "flannel.1"}); err != nil {
		t.Fatalf("expected uninstall to clean stale state when k3s is already missing, got: %v", err)
	}
	if fake.stopCalls != 0 {
		t.Errorf("expected no stop call for an already-missing service, got %d", fake.stopCalls)
	}
	if _, err := os.Stat(f.installedStatePath); !os.IsNotExist(err) {
		t.Errorf("expected stale installed-state to be removed, stat err=%v", err)
	}
}

// Destructive confirmation, at the package level: factory-reset refuses
// outright without a verified backup or an explicit override.
func TestFactoryReset_RefusesWithoutBackupOrOverride(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}

	if err := runFactoryResetForTest(t, f, fake, false, false); err == nil {
		t.Fatal("expected factory-reset to refuse without a verified backup or override")
	}
	if fake.stopCalls != 0 {
		t.Error("expected no k3s mutation when factory-reset refuses")
	}
	if _, err := os.Stat(f.dataDir); err != nil {
		t.Error("expected the data directory to survive a refused factory-reset")
	}
	if _, err := os.Stat(f.workspaceFilePath); err != nil {
		t.Error("expected workspaces to survive a refused factory-reset")
	}
}

func TestFactoryReset_WipesDataWithVerifiedBackup(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}
	tokenPath := filepath.Join(filepath.Dir(f.configPath), "zon-server-token")
	if err := os.WriteFile(tokenPath, []byte("stale-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runFactoryResetForTest(t, f, fake, true, false); err != nil {
		t.Fatalf("expected factory-reset to succeed with a verified backup, got: %v", err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Errorf("expected the peer join token to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(f.dataDir); !os.IsNotExist(err) {
		t.Errorf("expected the data directory to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(f.controlPlaneDatabaseDir); !os.IsNotExist(err) {
		t.Errorf("expected the control-plane database directory to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(f.metadataBundlesDir); !os.IsNotExist(err) {
		t.Errorf("expected the metadata-bundles directory to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(f.inferenceModelsDir); !os.IsNotExist(err) {
		t.Errorf("expected the inference models directory to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(f.workspaceFilePath); err != nil {
		t.Errorf("expected legacy workspace data to remain untouched, stat err=%v", err)
	}
}

func TestFactoryReset_WipesDataWithExplicitOverride(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}

	if err := runFactoryResetForTest(t, f, fake, false, true); err != nil {
		t.Fatalf("expected factory-reset to succeed with an explicit override, got: %v", err)
	}
	if _, err := os.Stat(f.dataDir); !os.IsNotExist(err) {
		t.Errorf("expected the data directory to be removed, stat err=%v", err)
	}
}

func TestFactoryReset_RetiresExplicitlyDiscardedVolumes(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}
	retained := t.TempDir()
	data := filepath.Join(retained, "provider-data")
	if err := os.WriteFile(data, []byte("old provider data"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := teardown.FactoryReset(context.Background(), fake.ops(), "k3s.service", f.stateDir, f.binaryPath, f.configPath, f.registriesPath, f.unitPath, f.kubectlSymlinkPath, filepath.Join(f.stateDir, "cni", "networks", "cbr0"), []string{"cni0", "flannel.1"}, f.dataDir, f.controlPlaneDatabaseDir, f.metadataBundlesDir, f.inferenceModelsDir, f.zonctlRealPath, f.zonctlLauncherPath, false, true, retained)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(retained)
	if err != nil || len(entries) != 0 {
		t.Fatalf("retired directory root must survive empty: %v %v", entries, err)
	}
	if _, err := os.Stat(f.workspaceFilePath); err != nil {
		t.Fatal("workspace data should remain")
	}
}

func TestFactoryReset_RemovesZonctlBinaries(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}
	helmPath := filepath.Join(filepath.Dir(f.zonctlRealPath), "helm")

	if err := runFactoryResetForTest(t, f, fake, false, true); err != nil {
		t.Fatalf("expected factory-reset to succeed, got: %v", err)
	}
	for _, p := range []string{f.zonctlRealPath, f.zonctlLauncherPath, helmPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed by factory-reset, stat err=%v", p, err)
		}
	}
}

// This is the actual gap a real deployment hit: factory-reset only ever
// removed the single installed-state.json file, leaving the installer
// lock, transaction journal, evidence history, and — most importantly —
// zonctl backup's own snapshots of appliance data sitting in stateDir.
// A "factory reset" that leaves old backups on disk defeats the point.
func TestFactoryReset_WipesEntireStateDirNotJustInstalledState(t *testing.T) {
	f := setupInstalledFiles(t)
	fake := &fakeK3s{}

	if err := runFactoryResetForTest(t, f, fake, false, true); err != nil {
		t.Fatalf("expected factory-reset to succeed, got: %v", err)
	}
	if _, err := os.Stat(f.stateDir); !os.IsNotExist(err) {
		t.Errorf("expected the entire state directory to be removed, stat err=%v", err)
	}
}
