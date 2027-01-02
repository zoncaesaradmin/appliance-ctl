package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/backup"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cloudflared"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/teardown"
)

func runUninstall(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	if opts.confirm == "" {
		return finish(result, "failed", 1, "uninstall: --confirm <token> is required to acknowledge this destructive operation", nil)
	}
	installed, err := state.Load(installedStatePath(opts.stateDir))
	if err != nil {
		return finish(result, "failed", 1, "uninstall: "+err.Error(), nil)
	}
	if err := requireLegacySingleHostLifecycle(opts, installed, "uninstall"); err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	if err := ensureNoRecoveryJournal(opts.stateDir, "ha-migration.json", "ha-backup.json", "ha-restore.json"); err != nil {
		return finish(result, "failed", 1, "uninstall: "+err.Error(), nil)
	}

	ops := k3s.DefaultOps()
	checks, err := teardown.Uninstall(ctx, ops, defaultK3sUnitName, installedStatePath(opts.stateDir), defaultK3sBinaryDestPath, defaultK3sConfigPath, defaultK3sRegistriesPath, defaultK3sUnitPath, defaultKubectlSymlinkPath, defaultK3sCNINetworkDir, defaultK3sDataDir, append([]string(nil), defaultK3sCNIInterfaces...))

	reportID := "evidence-" + time.Now().UTC().Format("20060102T150405Z0700")
	if report, buildErr := evidence.BuildReport("uninstall", version, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			}
		}
	} else {
		logger.Warn("failed to build uninstall evidence report", "error", buildErr)
	}

	if err != nil {
		logger.Error("uninstall failed", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}
	// Disable day-2 host features before removing host-agentd so apply(desired=false)
	// can tear down avahi/hostapd; then wipe durable state so reinstall starts Off.
	if err := hostagent.EnsureDay2FeaturesDisabled(ctx, defaultHostAgentSocketPath); err != nil {
		logger.Warn("uninstall: disable/clear day-2 host features", "error", err)
	}
	if err := hostagent.Uninstall(hostagent.InstallSpec{
		BinaryDestPath: defaultHostAgentBinaryPath,
		UnitPath:       defaultHostAgentUnitPath,
		UnitName:       defaultHostAgentUnitName,
	}); err != nil {
		logger.Error("uninstall failed removing host agent", "error", err)
		return finish(result, "failed", 1, fmt.Sprintf("uninstall complete but failed removing host agent: %v", err), nil)
	}
	if err := cloudflared.Uninstall(cloudflared.InstallSpec{
		BinaryDestPath: defaultCloudflaredBinaryPath,
		UnitPath:       defaultCloudflaredUnitPath,
		UnitName:       defaultCloudflaredUnitName,
		TokenDestPath:  defaultCloudflaredTokenPath,
	}); err != nil {
		logger.Error("uninstall failed removing Cloudflare Tunnel connector", "error", err)
		return finish(result, "failed", 1, fmt.Sprintf("uninstall complete but failed removing Cloudflare Tunnel connector: %v", err), nil)
	}

	logger.Info("uninstall complete", "dataPreserved", true)
	data, _ := json.Marshal(map[string]any{"dataPreserved": true})
	result.Confirmation = &confirmation{Mode: "non-interactive", AcknowledgedDataLoss: false, Token: opts.confirm}
	return finish(result, "succeeded", 0, "uninstall complete; platform data preserved", data)
}

// Every enrolled server is protected by the same verified appliance backup.
// Peers do not have an installed-state receipt, so use their observed
// enrollment identity rather than accepting an arbitrary verified archive.
func recoverySetProtectsHost(recovered, installed *state.InstalledState, staged *clustertopology.BootstrapState, portable ...bool) bool {
	full := len(portable) > 0 && portable[0]
	if recovered == nil || (!full && recovered.Deployment.InfrastructurePolicy() != "") {
		return false
	}
	if installed != nil {
		if full && (recovered.InstalledReleaseID != installed.InstalledReleaseID || recovered.Deployment.InfrastructurePolicy() != installed.Deployment.InfrastructurePolicy() || (installed.Cluster != nil && (recovered.Cluster == nil || recovered.Cluster.ID != installed.Cluster.ID))) {
			return false
		}
		return recovered.ApplianceInstanceID == installed.ApplianceInstanceID &&
			recovered.InstalledVersion == installed.InstalledVersion &&
			recovered.ApplianceProfile == installed.ApplianceProfile &&
			recovered.Components.PostgresImageReference == installed.Components.PostgresImageReference &&
			recovered.Components.CNPGPostgresImageReference == installed.Components.CNPGPostgresImageReference
	}
	if staged == nil || recovered.Cluster == nil || recovered.Cluster.ID != staged.ClusterID ||
		recovered.ApplianceName != staged.ApplianceName || recovered.DNSZone != staged.DNSZone ||
		staged.NodeUID == "" {
		return false
	}
	for _, node := range recovered.Cluster.Nodes {
		if node.Name == staged.LocalNode && node.NodeUID == staged.NodeUID {
			return true
		}
	}
	return false
}

// plannedResetFence permits a factory reset while the backup writer fence is
// held only for the verified portable set that created that fence.
func plannedResetFence(stateDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, portableCutoverJournal))
	if os.IsNotExist(err) {
		return "", ensureNoRecoveryJournal(stateDir, "ha-backup.json")
	}
	if err != nil {
		return "", err
	}
	var id string
	if json.Unmarshal(data, &id) != nil || id == "" {
		return "", fmt.Errorf("invalid planned reset fence")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "ha-backup.json")); err != nil {
		return "", fmt.Errorf("planned reset writer fence is missing: %w", err)
	}
	return id, nil
}

// standaloneDiscardDirs permits explicit data-loss retirement only for a
// completed, single-server standalone infrastructure receipt. Replicated
// providers or a prepared-only receipt still require coordinated recovery.
func standaloneDiscardDirs(installed *state.InstalledState, staged *clustertopology.BootstrapState) ([]hostdirs.OwnedDir, bool) {
	if installed == nil || installed.Cluster == nil || installed.Deployment == nil {
		return nil, false
	}
	c, d := installed.Cluster, installed.Deployment
	if c.DeploymentTopology != state.DeploymentTopologyEmbeddedEtcdV1 || len(c.Nodes) != 1 || c.ControlPlaneNode == "" || c.Nodes[0].Name != c.ControlPlaneNode || d.UsesHAAvailability() || d.InfrastructurePolicy() == "" {
		return nil, false
	}
	if (d.Messaging != nil && d.Messaging.Mode != "standalone") || (d.BlobStorage != nil && d.BlobStorage.Mode != "standalone") {
		return nil, false
	}
	if staged != nil && (staged.Phase != clustertopology.PhaseFinalized || staged.ClusterID != c.ID || staged.LocalNode != c.ControlPlaneNode || staged.InfrastructurePolicy != d.InfrastructurePolicy()) {
		return nil, false
	}
	dirs := hostdirs.RetainedProviderDirs(d.UsesCNPG(), d.UsesRetainedMessaging(), d.UsesRetainedBlob())
	dirs = append(dirs, hostdirs.OwnedDir{Path: hostdirs.BlobStorageDir, UID: hostdirs.BlobStorageDirOwnerUID, GID: hostdirs.ApplianceSharedFSGID})
	dirs = append(dirs, hostdirs.GeoSnapshotDirs(true)...)
	return dirs, true
}

func validateDiscardDirectory(dir hostdirs.OwnedDir) error {
	info, err := os.Lstat(dir.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(dir.Path)
	if err != nil || !info.IsDir() || resolved != dir.Path {
		return fmt.Errorf("factory-reset: retained storage path is not a canonical directory: %s", dir.Path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != dir.UID || int(stat.Gid) != dir.GID {
		return fmt.Errorf("factory-reset: unexpected retained storage ownership at %s (expected %d:%d)", dir.Path, dir.UID, dir.GID)
	}
	return nil
}

func runFactoryReset(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	if opts.confirm == "" {
		return finish(result, "failed", 1, "factory-reset: --confirm <token> is required", nil)
	}
	if !opts.acknowledgeDataLoss {
		return finish(result, "failed", 1, "factory-reset: --acknowledge-data-loss is required", nil)
	}
	installed, stateErr := state.Load(installedStatePath(opts.stateDir))
	if stateErr != nil {
		return finish(result, "failed", 1, "factory-reset: "+stateErr.Error(), nil)
	}
	if err := requireLegacySingleHostLifecycle(opts, installed, "factory-reset"); err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}
	if err := ensureNoRecoveryJournal(opts.stateDir, "ha-migration.json", "ha-restore.json"); err != nil {
		return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
	}

	staged, err := clustertopology.LoadBootstrapState(filepath.Join(opts.stateDir, "cluster-bootstrap-state.json"))
	if err != nil {
		return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
	}
	clustered := (staged != nil && staged.InfrastructurePolicy != "") || (installed != nil && installed.Deployment.InfrastructurePolicy() != "")
	cutoverID, err := plannedResetFence(opts.stateDir)
	if err != nil {
		return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
	}
	var portableDirs []string
	var fullRecovery bool
	backupVerified := false
	// PostgreSQL recovery sets live at an operator-chosen durable location;
	// unlike legacy backup IDs, they are intentionally not retained in the
	// state directory that factory-reset destroys.
	if opts.recoverySetPath != "" {
		fullRecovery, err = recoveryset.IsPortable(opts.recoverySetPath)
		if err != nil {
			return finish(result, "failed", 1, "factory-reset: inspect recovery set: "+err.Error(), nil)
		}
		if clustered && !fullRecovery {
			return finish(result, "failed", 1, "factory-reset: clustered infrastructure requires a verified portable recovery set", nil)
		}
		var key []byte
		if fullRecovery {
			if opts.confirm != "portable-recovery-reset" {
				return finish(result, "failed", 1, "factory-reset: portable recovery requires --confirm portable-recovery-reset", nil)
			}
			key, err = readPortableRecoveryKey(opts.configurationArchiveKeyFile)
			if err != nil {
				return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
			}
		}
		root, set, cleanup, err := recoveryset.OpenPortable(opts.recoverySetPath, key)
		if err != nil {
			return finish(result, "failed", 1, "factory-reset: verify recovery set: "+err.Error(), nil)
		}
		if cleanup != nil {
			defer cleanup()
		}
		if hasLogicalProviders(set) {
			if err := recoveryset.ValidateProviderBackup(root, set, true, true); err != nil {
				return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
			}
		} else if !set.DeclaresArtifact("blob-storage.tar") {
			return finish(result, "failed", 1, "factory-reset: recovery set has no blob-storage artifact", nil)
		}
		if !set.DeclaresArtifact("installed-state.json") {
			return finish(result, "failed", 1, "factory-reset: recovery set has no declared installation receipt", nil)
		}
		recovered, err := state.Load(filepath.Join(root, "installed-state.json"))
		if err != nil || recovered == nil || set.PlatformVersion != recovered.InstalledVersion || !recoverySetProtectsHost(recovered, installed, staged, fullRecovery) {
			return finish(result, "failed", 1, "factory-reset: recovery set does not protect this appliance or enrolled server", nil)
		}
		if cutoverID != "" && (!fullRecovery || set.ID != cutoverID) {
			return finish(result, "failed", 1, "factory-reset: planned reset requires the same fenced portable recovery set", nil)
		}
		if fullRecovery {
			if _, err := recoveryset.LoadRuntime(root, set, recovered); err != nil {
				return finish(result, "failed", 1, "factory-reset: portable runtime verification: "+err.Error(), nil)
			}
			portableDirs = []string{hostdirs.BlobStorageDir, hostdirs.GeoSnapshotDir}
			if recovered.Deployment.UsesRetainedMessaging() {
				portableDirs = append(portableDirs, hostdirs.HAMessagingDataDir)
			}
			if recovered.Deployment.UsesRetainedBlob() {
				portableDirs = append(portableDirs, hostdirs.HABlobStorageDataDir)
			}
		}
		backupVerified = true
	}
	if cutoverID != "" && !backupVerified {
		return finish(result, "failed", 1, "factory-reset: planned reset requires the verified fenced recovery set", nil)
	}
	standaloneDiscard := false
	if clustered && !fullRecovery {
		dirs, eligible := standaloneDiscardDirs(installed, staged)
		if !eligible || !opts.forceDataLoss || opts.confirm != "clean-reinstall-discard-data" || opts.recoverySetPath != "" {
			return finish(result, "failed", 1, "factory-reset: clustered infrastructure requires coordinated recovery and volume retirement using a verified portable recovery set", nil)
		}
		for _, dir := range dirs {
			if err := validateDiscardDirectory(dir); err != nil {
				return finish(result, "failed", 1, err.Error(), nil)
			}
			portableDirs = append(portableDirs, dir.Path)
		}
		standaloneDiscard = true
	}
	if opts.backupID != "" {
		if usesPostgresControlPlane(installed, opts.nodeName) {
			return finish(result, "failed", 1, "factory-reset: supplied legacy backup cannot protect PostgreSQL data; supply --recovery-set or --force-data-loss", nil)
		}
		backupDir := filepath.Join(backupRootDir(opts.stateDir), opts.backupID)
		if _, err := backup.Verify(backupDir); err != nil {
			logger.Error("supplied backup failed verification", "error", err, "backupId", opts.backupID)
			return finish(result, "failed", 1, "factory-reset: supplied backup failed verification: "+err.Error(), nil)
		}
		backupVerified = true
	}
	if !backupVerified && !opts.forceDataLoss {
		return finish(result, "failed", 1, "factory-reset: requires --backup-id <verified backup>, --recovery-set <verified directory>, or --force-data-loss", nil)
	}

	if opts.dryRun {
		if cutoverID != "" {
			if err := recoveryset.VerifyApplicationFence(ctx, cli.Exec, defaultKubeconfigPath); err != nil {
				return finish(result, "failed", 1, "factory-reset: "+err.Error(), nil)
			}
		}
		result.Confirmation = &confirmation{Mode: "non-interactive", AcknowledgedDataLoss: true, Token: opts.confirm}
		data, _ := json.Marshal(map[string]any{"dataLossAcknowledged": true, "backupVerified": backupVerified})
		return finish(result, "succeeded", 0, "factory-reset: recovery inputs verified (dry run)", data)
	}
	ops := k3s.DefaultOps()
	databaseDir := hostdirs.ControlPlaneDatabaseDataDir
	if (installed != nil && installed.Deployment.UsesCNPG()) || (staged != nil && staged.CNPGStorageSize != "") {
		databaseDir = hostdirs.CNPGDatabaseDataDir
		if standaloneDiscard {
			// The retained CNPG directory is emptied with the other volume paths,
			// preserving its root (which may be a separate mount).
			databaseDir = ""
		}
	}
	checks, err := teardown.FactoryReset(ctx, ops, defaultK3sUnitName, opts.stateDir, defaultK3sBinaryDestPath, defaultK3sConfigPath, defaultK3sRegistriesPath, defaultK3sUnitPath, defaultKubectlSymlinkPath, defaultK3sCNINetworkDir, append([]string(nil), defaultK3sCNIInterfaces...), defaultK3sDataDir, databaseDir, hostdirs.MetadataBundlesDir, hostdirs.InferenceModelsDir, defaultZonctlRealPath, defaultZonctlLauncherPath, backupVerified, opts.forceDataLoss, portableDirs...)

	reportID := "evidence-" + time.Now().UTC().Format("20060102T150405Z0700")
	if report, buildErr := evidence.BuildReport("factory-reset", version, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			}
		}
	} else {
		logger.Warn("failed to build factory-reset evidence report", "error", buildErr)
	}

	if err != nil {
		logger.Error("factory-reset failed", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}
	if err := hostagent.EnsureDay2FeaturesDisabled(ctx, defaultHostAgentSocketPath); err != nil {
		logger.Warn("factory-reset: disable/clear day-2 host features", "error", err)
	}
	if err := hostagent.Uninstall(hostagent.InstallSpec{
		BinaryDestPath: defaultHostAgentBinaryPath,
		UnitPath:       defaultHostAgentUnitPath,
		UnitName:       defaultHostAgentUnitName,
	}); err != nil {
		logger.Error("factory-reset failed removing host agent", "error", err)
		return finish(result, "failed", 1, fmt.Sprintf("factory-reset complete but failed removing host agent: %v", err), nil)
	}
	if err := cloudflared.Uninstall(cloudflared.InstallSpec{
		BinaryDestPath: defaultCloudflaredBinaryPath,
		UnitPath:       defaultCloudflaredUnitPath,
		UnitName:       defaultCloudflaredUnitName,
		TokenDestPath:  defaultCloudflaredTokenPath,
	}); err != nil {
		logger.Error("factory-reset failed removing Cloudflare Tunnel connector", "error", err)
		return finish(result, "failed", 1, fmt.Sprintf("factory-reset complete but failed removing Cloudflare Tunnel connector: %v", err), nil)
	}

	logger.Info("factory-reset complete", "backupVerified", backupVerified)
	data, _ := json.Marshal(map[string]any{"dataLossAcknowledged": true, "backupVerified": backupVerified})
	result.Confirmation = &confirmation{Mode: "non-interactive", AcknowledgedDataLoss: true, Token: opts.confirm}
	message := "factory-reset complete; platform database, control data, and inference models removed"
	message += embeddedEtcdFactoryResetScope(opts, installed)
	return finish(result, "succeeded", 0, message, data)
}
