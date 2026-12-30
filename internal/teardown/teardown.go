// Package teardown implements uninstall (data-preserving) and
// factory-reset (destructive, separately guarded). "uninstall preserves
// appliance data by default. factory-reset requires a recent verified
// backup or a separately confirmed data-loss override." (docs/release-plan.md)
package teardown

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdns"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/zonctlhost"
)

// RestoreHostDNS undoes the install-time systemd-resolved stub disable.
// Tests may replace this; production uses hostdns.Restore.
var RestoreHostDNS = hostdns.Restore

// removeK3s stops the K3s service and removes the unit, binary, and
// config files this appliance installed. It never touches the data
// directory: that decision belongs to the caller (Uninstall preserves
// it; FactoryReset wipes it).
func removeK3s(ops k3s.Ops, unitName, binaryPath, configPath, registriesPath, unitPath, kubectlSymlinkPath, cniNetworkDir string, cniInterfaceNames []string) ([]evidence.Check, error) {
	var checks []evidence.Check

	stopStart := time.Now()
	signal, err := ops.DetectService(unitName)
	if err != nil {
		return checks, fmt.Errorf("teardown: detect k3s service: %w", err)
	}
	if signal.Detected {
		if err := ops.Stop(unitName); err != nil {
			return checks, fmt.Errorf("teardown: stop k3s: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "teardown-stop-k3s", Category: "k3s", Status: evidence.StatusPass,
			Message: "k3s stopped", Timestamp: stopStart.UTC(),
			DurationMs: time.Since(stopStart).Milliseconds(), Idempotent: true, SecretsRedacted: true,
		})
	} else {
		checks = append(checks, evidence.Check{
			ID: "teardown-stop-k3s", Category: "k3s", Status: evidence.StatusPass,
			Message: "k3s service already absent", Timestamp: stopStart.UTC(),
			DurationMs: time.Since(stopStart).Milliseconds(), Idempotent: true, SecretsRedacted: true,
		})
	}

	if err := ops.CleanupNodeNetwork(cniNetworkDir, cniInterfaceNames); err != nil {
		checks = append(checks, evidence.Check{
			ID: "teardown-clean-k3s-network-state", Category: "k3s", Status: evidence.StatusFail,
			Message: err.Error(), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		return checks, fmt.Errorf("teardown: clean k3s network state: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-clean-k3s-network-state", Category: "k3s", Status: evidence.StatusPass,
		Message: "stale K3s CNI/IPAM state removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	// Removed before the binary itself: RemoveKubectlSymlink only acts
	// when the symlink still points at binaryPath, so it must run while
	// that target still exists to identify. Left in place, it would
	// dangle after the binary is removed below and silently break every
	// future `kubectl` invocation — zonctl's own included — until the
	// next install happens to recreate it.
	if err := ops.RemoveKubectlSymlink(binaryPath, kubectlSymlinkPath); err != nil {
		checks = append(checks, evidence.Check{
			ID: "teardown-remove-kubectl-symlink", Category: "k3s", Status: evidence.StatusFail,
			Message: err.Error(), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		return checks, fmt.Errorf("teardown: remove kubectl symlink: %w", err)
	}

	// The peer join secret sits beside the K3s config and is not part of the
	// K3s data directory. Leaving it behind makes the next fresh stage look
	// like an unrecorded cluster.
	tokenPath := ""
	if dir := filepath.Dir(strings.TrimSpace(configPath)); dir != "." && dir != string(filepath.Separator) {
		tokenPath = filepath.Join(dir, "zon-server-token")
	}
	for _, path := range []string{unitPath, binaryPath, configPath, registriesPath, tokenPath} {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			checks = append(checks, evidence.Check{
				ID: "teardown-remove-" + evidence.SanitizeIDSegment(filepath.Base(path)), Category: "k3s", Status: evidence.StatusFail,
				Message: err.Error(), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
			return checks, fmt.Errorf("teardown: remove %s: %w", path, err)
		}
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-remove-k3s-files", Category: "k3s", Status: evidence.StatusPass,
		Message: "k3s unit, binary, config, and registries removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	// Without this, systemd's cached unit-file list (what DetectService's
	// presence check reads) keeps reporting the just-deleted unit as
	// present, and every subsequent install permanently sees an
	// "existing K3s cluster" and refuses to proceed without force-adopt.
	if err := ops.DaemonReload(); err != nil {
		checks = append(checks, evidence.Check{
			ID: "teardown-daemon-reload", Category: "k3s", Status: evidence.StatusFail,
			Message: err.Error(), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		return checks, fmt.Errorf("teardown: daemon-reload: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-daemon-reload", Category: "k3s", Status: evidence.StatusPass,
		Message: "systemd unit-file cache refreshed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	return checks, nil
}

// Uninstall removes K3s (service, binary, config) and the
// installed-state record, but leaves dataDir untouched: "uninstall
// preserves appliance data by default."
func Uninstall(ctx context.Context, ops k3s.Ops, unitName, installedStatePath, binaryPath, configPath, registriesPath, unitPath, kubectlSymlinkPath, cniNetworkDir string, cniInterfaceNames []string) ([]evidence.Check, error) {
	checks, err := removeK3s(ops, unitName, binaryPath, configPath, registriesPath, unitPath, kubectlSymlinkPath, cniNetworkDir, cniInterfaceNames)
	if err != nil {
		return checks, err
	}

	if err := os.Remove(installedStatePath); err != nil && !os.IsNotExist(err) {
		return checks, fmt.Errorf("teardown: remove installed-state: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-preserve-data", Category: "backup-restore", Status: evidence.StatusPass,
		Message: "appliance data directory preserved", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	dnsChecks, dnsErr := restoreHostDNSCheck()
	checks = append(checks, dnsChecks...)
	if dnsErr != nil {
		return checks, dnsErr
	}
	return checks, nil
}

// FactoryReset does everything Uninstall does, plus wipes K3s data,
// the platform PostgreSQL data directory (controlplane and geodata),
// stateDir, host-visible inference models, and removes zonctl itself.
// It refuses outright unless recentBackupVerified or dataLossOverride
// is true.
func FactoryReset(ctx context.Context, ops k3s.Ops, unitName, stateDir, binaryPath, configPath, registriesPath, unitPath, kubectlSymlinkPath, cniNetworkDir string, cniInterfaceNames []string, dataDir, controlPlaneDatabaseDir, metadataBundlesDir, inferenceModelsDir, miniAppsDataDir, zonctlRealPath, zonctlLauncherPath string, recentBackupVerified, dataLossOverride bool, portableDataDirs ...string) ([]evidence.Check, error) {
	if !recentBackupVerified && !dataLossOverride {
		return nil, fmt.Errorf("teardown: factory-reset requires a recent verified backup or an explicit data-loss override")
	}

	// Only the caller's verified portable recovery contract authorizes
	// wiping the contents of separate provider mounts. Keep their root and
	// filesystem so the signed profile can bind the same storage again.
	for _, dir := range portableDataDirs {
		if !recentBackupVerified || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == string(filepath.Separator) {
			return nil, fmt.Errorf("teardown: invalid portable recovery retirement path")
		}
		info, err := os.Lstat(dir)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil && !info.IsDir() {
			return nil, fmt.Errorf("teardown: portable retirement path is not a directory: %s", dir)
		}
	}
	checks, err := removeK3s(ops, unitName, binaryPath, configPath, registriesPath, unitPath, kubectlSymlinkPath, cniNetworkDir, cniInterfaceNames)
	if err != nil {
		return checks, err
	}

	for _, dir := range portableDataDirs {
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return checks, err
		}
		for _, entry := range entries {
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return checks, fmt.Errorf("teardown: retire recovered volume %s: %w", dir, err)
			}
		}
		checks = append(checks, evidence.Check{ID: "teardown-retire-recovered-" + filepath.Base(dir), Category: "backup-restore", Status: evidence.StatusPass, Message: "verified recovery storage retired: " + dir, Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}

	if err := os.RemoveAll(dataDir); err != nil {
		return checks, fmt.Errorf("teardown: remove data directory: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-wipe-data", Category: "backup-restore", Status: evidence.StatusPass,
		Message: "appliance data directory removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	// PostgreSQL uses a static hostPath outside K3s's own data directory.
	// Leaving it behind makes the next fresh install correctly refuse to
	// overwrite it, but would make factory-reset fail to deliver its promised
	// clean target. A recovery set is required when this data must survive.
	controlPlaneDatabaseDir = filepath.Clean(strings.TrimSpace(controlPlaneDatabaseDir))
	if controlPlaneDatabaseDir != "" && controlPlaneDatabaseDir != "." && controlPlaneDatabaseDir != string(filepath.Separator) && filepath.IsAbs(controlPlaneDatabaseDir) {
		if err := os.RemoveAll(controlPlaneDatabaseDir); err != nil {
			return checks, fmt.Errorf("teardown: remove control-plane database directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "teardown-wipe-controlplane-database", Category: "backup-restore", Status: evidence.StatusPass,
			Message: "control-plane PostgreSQL data directory removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	metadataBundlesDir = strings.TrimSpace(metadataBundlesDir)
	if metadataBundlesDir == "" {
		metadataBundlesDir = "/data/zon/metadata-bundles"
	}
	if err := os.RemoveAll(metadataBundlesDir); err != nil {
		return checks, fmt.Errorf("teardown: remove metadata-bundles directory: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-wipe-metadata-bundles", Category: "backup-restore", Status: evidence.StatusPass,
		Message: "metadata-bundles host directory removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	inferenceModelsDir = filepath.Clean(strings.TrimSpace(inferenceModelsDir))
	if inferenceModelsDir != "" && inferenceModelsDir != "." && inferenceModelsDir != string(filepath.Separator) && filepath.IsAbs(inferenceModelsDir) {
		if err := os.RemoveAll(inferenceModelsDir); err != nil {
			return checks, fmt.Errorf("teardown: remove inference models directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "teardown-wipe-inference-models", Category: "backup-restore", Status: evidence.StatusPass,
			Message: "host inference models directory removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	// Legacy backup sets omit app-local volumes. Portable recovery verified
	// them before authorizing fresh volume creation.
	miniAppsDataDir = filepath.Clean(strings.TrimSpace(miniAppsDataDir))
	if (dataLossOverride || len(portableDataDirs) > 0) && filepath.IsAbs(miniAppsDataDir) && miniAppsDataDir != string(filepath.Separator) {
		if err := os.RemoveAll(miniAppsDataDir); err != nil {
			return checks, fmt.Errorf("teardown: remove mini-app data directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "teardown-wipe-mini-app-data", Category: "backup-restore", Status: evidence.StatusPass,
			Message: "mini-app data directory removed", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	// stateDir holds more than installed-state.json: the installer lock,
	// transaction journal, evidence history, support bundles, and —
	// notably — zonctl backup's own snapshots of appliance data.
	// "Factory reset" leaving old backups sitting on disk would defeat
	// the point, so this removes the whole directory, not just the one
	// file. The caller recreates it fresh (via MkdirAll) to persist this
	// very operation's own evidence report immediately afterward, which
	// is the one thing intentionally left behind: a receipt that a
	// factory-reset happened.
	if err := os.RemoveAll(stateDir); err != nil {
		return checks, fmt.Errorf("teardown: remove state directory: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-wipe-state-dir", Category: "backup-restore", Status: evidence.StatusPass,
		Message:   "state directory removed (installer lock, transaction journal, evidence history, support bundles, backups)",
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	// Last step, deliberately: every other check above has already
	// succeeded, so this is the one point of no return. Safe even though
	// it deletes the binary this very process is running from — see
	// zonctlhost.Uninstall's doc comment.
	if err := zonctlhost.Uninstall(zonctlRealPath, zonctlLauncherPath); err != nil {
		checks = append(checks, evidence.Check{
			ID: "teardown-remove-zonctl", Category: "manifest", Status: evidence.StatusFail,
			Message: err.Error(), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		return checks, fmt.Errorf("teardown: remove zonctl: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "teardown-remove-zonctl", Category: "manifest", Status: evidence.StatusPass,
		Message: "zonctl removed from host", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	dnsChecks, dnsErr := restoreHostDNSCheck()
	checks = append(checks, dnsChecks...)
	if dnsErr != nil {
		return checks, dnsErr
	}
	return checks, nil
}

func restoreHostDNSCheck() ([]evidence.Check, error) {
	if RestoreHostDNS == nil {
		return nil, nil
	}
	start := time.Now()
	if err := RestoreHostDNS(); err != nil {
		return []evidence.Check{{
			ID: "teardown-restore-host-dns", Category: "host", Status: evidence.StatusFail,
			Message: err.Error(), Timestamp: start.UTC(),
			DurationMs: time.Since(start).Milliseconds(), Idempotent: true, SecretsRedacted: true,
		}}, fmt.Errorf("teardown: restore host DNS: %w", err)
	}
	return []evidence.Check{{
		ID: "teardown-restore-host-dns", Category: "host", Status: evidence.StatusPass,
		Message:   "restored systemd-resolved DNSStubListener / resolv.conf after removing appliance DNS (node /etc/hosts entry kept)",
		Timestamp: start.UTC(), DurationMs: time.Since(start).Milliseconds(), Idempotent: true, SecretsRedacted: true,
	}}, nil
}
