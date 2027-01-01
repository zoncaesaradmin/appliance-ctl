package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/diagnostics"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/redact"
	"github.com/zoncaesaradmin/appliance-ctl/internal/repair"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/support"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

func installedStatePath(stateDir string) string {
	return filepath.Join(stateDir, "installed-state.json")
}

// dependencySignals loads installed-state and the K3s service signal, then
// (only when something is actually installed and K3s is active) checks
// the Helm release's status and whether an IngressRoute exists, so
// status/verify stop falsely reporting "healthy" when the chart or
// ingress layer is broken even though K3s itself is fine. It never fails
// outright: every one of these is a legitimate, reportable finding for
// status/verify, not a command error — except a k3s detection error,
// which signals something more fundamentally wrong with the host.
func dependencySignals(ctx context.Context, run cli.Runner, stateDir, nodeName, unitName, kubeconfig, releaseName, namespace string) (diagnostics.Signals, error) {
	installed, stateErr := state.Load(installedStatePath(stateDir))
	signal, err := k3s.DetectService(unitName)
	if err != nil {
		return diagnostics.Signals{}, fmt.Errorf("detect k3s service: %w", err)
	}

	health := k3s.HealthStatus{Healthy: signal.Active}
	if !signal.Active {
		health.Reasons = []string{"k3s service is not active"}
	}

	sig := diagnostics.Signals{InstalledState: installed, InstalledStateErr: stateErr, K3sHealth: health}
	if installed == nil && stateErr == nil {
		staged, stageErr := clustertopology.LoadBootstrapState(filepath.Join(stateDir, "cluster-bootstrap-state.json"))
		sig.EmbeddedEtcdStage = staged
		sig.EmbeddedEtcdStageErr = stageErr
	}

	// Local provider storage remains inspectable even when K3s is down or
	// this server has only an enrollment receipt.
	if installed != nil {
		config := installed.Deployment
		sig.InfrastructureStorage = retainedProviderChecks(hostdirs.RetainedProviderDirs(config.UsesCNPG(), config.UsesRetainedMessaging(), config.UsesRetainedBlob()), os.Lstat)
	} else if staged := sig.EmbeddedEtcdStage; staged != nil {
		sig.InfrastructureStorage = retainedProviderChecks(hostdirs.RetainedProviderDirs(staged.CNPGStorageSize != "", strings.Contains(staged.InfrastructurePolicy, "nats:"), strings.Contains(staged.InfrastructurePolicy, "blob:")), os.Lstat)
	}
	if signal.Active && ((installed != nil && installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 && len(installed.Cluster.Nodes) > 1) || sig.EmbeddedEtcdStage != nil) {
		_, record, fenceErr := (backupFenceStore{run: run, kubeconfig: kubeconfig}).read(ctx)
		sig.BackupFence = diagnostics.ChartHealth{Checked: true, Healthy: fenceErr == nil && (record == nil || record.Phase == "released"), Message: "no interrupted cluster backup writer fence"}
		if fenceErr != nil {
			sig.BackupFence.Message = "cluster backup writer fence could not be inspected"
		} else if record != nil && record.Phase != "released" {
			sig.BackupFence.Message = fmt.Sprintf("backup writer fence owner %s (%s), phase %s", record.OwnerID, record.OwnerNode, record.Phase)
		}
	}
	if installed == nil || !signal.Active {
		return sig, nil
	}
	// Workers have no local control-plane chart, ingress, registry, or DNS
	// release. Their receipt records the control-plane node explicitly, so do
	// not misreport those control-plane-only checks as worker failures.
	if installed.Cluster != nil && installed.Cluster.ControlPlaneNode != "" && installed.Cluster.ControlPlaneNode != nodeName && installed.Cluster.DeploymentTopology != state.DeploymentTopologyEmbeddedEtcdV1 {
		return sig, nil
	}
	if installed.Cluster == nil || installed.Cluster.ControlPlaneNode == nodeName || installed.Deployment.UsesInventoryPlacement() {
		sig.ApplicationLogs = applicationLogChecks(ctx, run, kubeconfig, os.Stat)
		sig.GeoSnapshots = geoSnapshotChecks(ctx, run, kubeconfig, os.Stat)
		sig.MiniApps = miniAppChecks(ctx, run, kubeconfig, installed.Components.MiniApps, installed.Deployment.DefaultApplicationReplicas(), os.Lstat)
	}
	if installed.Cluster != nil {
		inventory := cluster.ValidateInventory(ctx, run, kubeconfig, installed.Cluster.Nodes)
		sig.ClusterInventory = diagnostics.ClusterInventoryHealth{Checked: inventory.Checked, Healthy: inventory.Healthy, Message: inventory.Message}
	}

	if chartHealthy, chartMsg, chartErr := helm.CheckReleaseHealth(ctx, run, kubeconfig, releaseName, namespace); chartErr != nil {
		sig.ChartHealth = diagnostics.ChartHealth{Checked: true, Healthy: false, Message: chartErr.Error()}
	} else {
		sig.ChartHealth = diagnostics.ChartHealth{Checked: true, Healthy: chartHealthy, Message: chartMsg}
	}
	if installed.Components.ArtifactServerVersion != "" {
		if healthy, msg, registryErr := helm.CheckReleaseHealth(ctx, run, kubeconfig, "appliance-registry", "artifacts"); registryErr != nil {
			sig.RegistryHealth = diagnostics.ChartHealth{Checked: true, Healthy: false, Message: registryErr.Error()}
		} else {
			sig.RegistryHealth = diagnostics.ChartHealth{Checked: true, Healthy: healthy, Message: msg}
		}
		if healthy, msg, pvcErr := helm.CheckPVCBound(ctx, run, kubeconfig, "artifacts", "appliance-registry-data"); pvcErr != nil {
			sig.RegistryStorage = diagnostics.ChartHealth{Checked: true, Healthy: false, Message: pvcErr.Error()}
		} else {
			sig.RegistryStorage = diagnostics.ChartHealth{Checked: true, Healthy: healthy, Message: msg}
		}
	}
	if installed.Components.DNSVersion != "" {
		if healthy, msg, dnsErr := helm.CheckReleaseHealth(ctx, run, kubeconfig, "appliance-dns", "dns"); dnsErr != nil {
			sig.DNSHealth = diagnostics.ChartHealth{Checked: true, Healthy: false, Message: dnsErr.Error()}
		} else {
			sig.DNSHealth = diagnostics.ChartHealth{Checked: true, Healthy: healthy, Message: msg}
		}
	}

	if ingressPresent, ingressErr := k3s.IngressRouteExists(ctx, run, kubeconfig, namespace); ingressErr != nil {
		sig.IngressHealth = diagnostics.IngressHealth{Checked: true, Present: false, Message: ingressErr.Error()}
	} else {
		msg := fmt.Sprintf("ingress route present in namespace %s", namespace)
		if !ingressPresent {
			msg = fmt.Sprintf("no ingress route found in namespace %s", namespace)
		}
		sig.IngressHealth = diagnostics.IngressHealth{Checked: true, Present: ingressPresent, Message: msg}
	}

	return sig, nil
}

func retainedProviderChecks(dirs []hostdirs.OwnedDir, stat func(string) (os.FileInfo, error)) []evidence.Check {
	var checks []evidence.Check
	for _, dir := range dirs {
		info, err := stat(dir.Path)
		check := evidence.Check{ID: dir.CheckID, Category: "storage", Status: evidence.StatusPass, Message: dir.Path + " has the required provider ownership and access mode", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
		// Kubelet may add setgid and group access when applying fsGroup to a
		// retained volume. Both forms keep access restricted to its service.
		mounted := dir
		mounted.Mode = os.FileMode(0o770) | os.ModeSetgid
		if err != nil || (!matchesOwnedDir(info, dir) && !matchesOwnedDir(info, mounted)) {
			check.Status = evidence.StatusFail
			check.Message = fmt.Sprintf("%s must be an owned writable provider directory (%d:%d)", dir.Path, dir.UID, dir.GID)
		}
		checks = append(checks, check)
	}
	return checks
}

func runStatus(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	sig, err := dependencySignals(ctx, cli.Exec, opts.stateDir, opts.nodeName, defaultK3sUnitName, defaultKubeconfigPath, defaultChartReleaseName, defaultChartNamespace)
	if err != nil {
		logger.Error("failed to gather status signals", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}

	checks := diagnostics.Evaluate(sig)
	reportID := "evidence-" + time.Now().UTC().Format("20060102T150405Z0700")
	if report, buildErr := evidence.BuildReport("status", version, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			}
		}
	} else {
		logger.Warn("failed to build status evidence report", "error", buildErr)
	}

	installedVersion := ""
	deploymentProfile := ""
	databaseProvider := ""
	var deployment *deploymentconfig.Config
	metadataVersion := ""
	metadataDigest := ""
	if sig.InstalledState != nil {
		installedVersion = sig.InstalledState.InstalledVersion
		deploymentProfile = deploymentconfig.DefaultProfile
		databaseProvider = "local-postgres"
		deployment = sig.InstalledState.Deployment
		if deployment.UsesCNPG() {
			databaseProvider = "cloudnativepg"
		}
		if deployment != nil && deployment.Profile != "" {
			deploymentProfile = deployment.Profile
		}
		metadataVersion = sig.InstalledState.Components.MetadataVersion
		metadataDigest = sig.InstalledState.Components.MetadataDigest
	}
	var clusterState *state.Cluster
	if sig.InstalledState != nil && sig.InstalledState.Cluster != nil {
		copied := *sig.InstalledState.Cluster
		clusterState = &copied
	}
	var topologyStage any
	if sig.EmbeddedEtcdStage != nil {
		topologyStage = sig.EmbeddedEtcdStage
	}
	componentHealth := []map[string]any{{"name": "k3s", "healthy": sig.K3sHealth.Healthy}}
	if !sig.K3sHealth.Healthy {
		componentHealth[0]["detail"] = sig.K3sHealth.Reasons[0]
	}
	if sig.ChartHealth.Checked {
		entry := map[string]any{"name": "chart", "healthy": sig.ChartHealth.Healthy}
		if !sig.ChartHealth.Healthy {
			entry["detail"] = sig.ChartHealth.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.RegistryHealth.Checked {
		entry := map[string]any{"name": "registry", "healthy": sig.RegistryHealth.Healthy}
		if !sig.RegistryHealth.Healthy {
			entry["detail"] = sig.RegistryHealth.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.RegistryStorage.Checked {
		entry := map[string]any{"name": "registry-storage", "healthy": sig.RegistryStorage.Healthy}
		if !sig.RegistryStorage.Healthy {
			entry["detail"] = sig.RegistryStorage.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.DNSHealth.Checked {
		entry := map[string]any{"name": "dns", "healthy": sig.DNSHealth.Healthy}
		if !sig.DNSHealth.Healthy {
			entry["detail"] = sig.DNSHealth.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.IngressHealth.Checked {
		entry := map[string]any{"name": "ingress", "healthy": sig.IngressHealth.Present}
		if !sig.IngressHealth.Present {
			entry["detail"] = sig.IngressHealth.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.ClusterInventory.Checked {
		entry := map[string]any{"name": "cluster-inventory", "healthy": sig.ClusterInventory.Healthy}
		if !sig.ClusterInventory.Healthy {
			entry["detail"] = sig.ClusterInventory.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	if sig.BackupFence.Checked {
		entry := map[string]any{"name": "backup-writer-fence", "healthy": sig.BackupFence.Healthy}
		if !sig.BackupFence.Healthy {
			entry["detail"] = sig.BackupFence.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	for _, check := range sig.MiniApps {
		entry := map[string]any{"name": check.ID, "healthy": check.Status == evidence.StatusPass}
		if check.Status != evidence.StatusPass {
			entry["detail"] = check.Message
		}
		componentHealth = append(componentHealth, entry)
	}
	data, _ := json.Marshal(map[string]any{
		"installedVersion":  installedVersion,
		"deploymentProfile": deploymentProfile,
		"databaseProvider":  databaseProvider,
		"deployment":        deployment,
		"metadataVersion":   metadataVersion,
		"metadataDigest":    metadataDigest,
		"k3sHealthy":        sig.K3sHealth.Healthy,
		"componentHealth":   componentHealth,
		"cluster":           clusterState,
		"topologyStage":     topologyStage,
	})

	overall := evidence.OverallStatus(checks)
	exitCode := 0
	if overall != evidence.StatusPass {
		exitCode = 1
	}
	return finish(result, "succeeded", exitCode, fmt.Sprintf("status: %s", overall), data)
}

func runVerify(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	sig, err := dependencySignals(ctx, cli.Exec, opts.stateDir, opts.nodeName, defaultK3sUnitName, defaultKubeconfigPath, defaultChartReleaseName, defaultChartNamespace)
	if err != nil {
		logger.Error("failed to gather verify signals", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}

	checks := diagnostics.Evaluate(sig)
	reportID := "evidence-" + time.Now().UTC().Format("20060102T150405Z0700")
	if report, buildErr := evidence.BuildReport("verify", version, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			}
		}
	} else {
		logger.Warn("failed to build verify evidence report", "error", buildErr)
	}

	// This verifies the installed-state record's own schema/self-
	// consistency and current K3s health. Re-verifying every installed
	// artifact's digest against the original release manifest requires
	// retaining that manifest post-install, which is not yet wired up
	// (a gap worth closing in a future pass, not silently pretended away
	// here).
	manifestValid := sig.InstalledStateErr == nil && (sig.InstalledState != nil || (sig.EmbeddedEtcdStageErr == nil && sig.EmbeddedEtcdStage != nil))
	entriesVerified := 0
	entriesFailed := []string{}
	metadataVersion := ""
	metadataDigest := ""
	receiptKind := ""
	if manifestValid {
		entriesVerified = 1
		if sig.InstalledState != nil {
			receiptKind = "installed-state"
			metadataVersion = sig.InstalledState.Components.MetadataVersion
			metadataDigest = sig.InstalledState.Components.MetadataDigest
		} else {
			receiptKind = "embedded-etcd-stage"
		}
	} else {
		entriesFailed = append(entriesFailed, "installed-state.json")
	}
	data, _ := json.Marshal(map[string]any{
		"manifestValid":   manifestValid,
		"entriesVerified": entriesVerified,
		"entriesFailed":   entriesFailed,
		"metadataVersion": metadataVersion,
		"metadataDigest":  metadataDigest,
		"receiptKind":     receiptKind,
	})

	overall := evidence.OverallStatus(checks)
	exitCode := 0
	if overall != evidence.StatusPass {
		exitCode = 1
	}
	return finish(result, "succeeded", exitCode, fmt.Sprintf("verify: %s", overall), data)
}

func runRepair(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	installed, err := state.Load(installedStatePath(opts.stateDir))
	if err != nil {
		logger.Error("failed to load installed-state", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}
	if err := requireLegacySingleHostLifecycle(opts, installed, "repair"); err != nil {
		return finish(result, "failed", 1, err.Error(), nil)
	}

	ops := k3s.DefaultOps()
	checks, repairErr := repair.Repair(ctx, ops, installed, defaultK3sUnitName)

	reportID := "evidence-" + time.Now().UTC().Format("20060102T150405Z0700")
	if report, buildErr := evidence.BuildReport("repair", version, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			}
		}
	} else {
		logger.Warn("failed to build repair evidence report", "error", buildErr)
	}

	if repairErr != nil {
		logger.Error("repair failed", "error", repairErr)
		return finish(result, "failed", 1, repairErr.Error(), nil)
	}

	actions := make([]string, 0, len(checks))
	for _, c := range checks {
		actions = append(actions, c.Message)
	}
	data, _ := json.Marshal(map[string]any{"actionsPerformed": actions})
	return finish(result, "succeeded", 0, "repair complete", data)
}

func runSupportBundle(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	sig, err := dependencySignals(ctx, cli.Exec, opts.stateDir, opts.nodeName, defaultK3sUnitName, defaultKubeconfigPath, defaultChartReleaseName, defaultChartNamespace)
	if err != nil {
		logger.Error("failed to gather support-bundle diagnostics", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}
	checks := diagnostics.Evaluate(sig)

	var sources []support.Source
	if installedStateBytes, err := os.ReadFile(installedStatePath(opts.stateDir)); err == nil {
		sources = append(sources, support.Source{Name: "installed-state.json", Content: installedStateBytes})
	}

	if entries, err := os.ReadDir(hostdirs.MetadataBundlesDir); err == nil {
		listing := map[string]any{"path": hostdirs.MetadataBundlesDir, "entries": []string{}}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		listing["entries"] = names
		if raw, marshalErr := json.MarshalIndent(listing, "", "  "); marshalErr == nil {
			sources = append(sources, support.Source{Name: "metadata-bundles-listing.json", Content: raw})
		}
	}

	diagnosticsReport, err := evidence.BuildReport("support-bundle", version, "diagnostics", checks, time.Now())
	if err == nil {
		sources = append(sources, support.Source{Name: "diagnostics.json", Content: diagnosticsReport})
	}

	evidenceDir := filepath.Join(opts.stateDir, "evidence")
	if entries, err := os.ReadDir(evidenceDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if data, err := os.ReadFile(filepath.Join(evidenceDir, e.Name())); err == nil {
				sources = append(sources, support.Source{Name: filepath.Join("evidence", e.Name()), Content: data})
			}
		}
	}

	if len(sources) == 0 {
		return finish(result, "failed", 1, "support-bundle: nothing to collect (host has no installed-state or evidence yet)", nil)
	}

	bundleDir := filepath.Join(opts.stateDir, "support-bundles")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		logger.Error("failed to prepare support-bundle directory", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}
	bundlePath := filepath.Join(bundleDir, "support-bundle-"+time.Now().UTC().Format("20060102T150405Z0700")+".tar.gz")

	// No secrets are known to this process today (nothing calls
	// redactor.Register yet), but every source still passes through the
	// redaction pipeline unconditionally, so wiring a secret-bearing
	// adapter in later never requires touching this call site.
	if err := support.Build(bundlePath, sources, redact.New()); err != nil {
		logger.Error("failed to build support bundle", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}

	digest, err := verify.Digest(bundlePath)
	if err != nil {
		logger.Error("failed to digest support bundle", "error", err)
		return finish(result, "failed", 1, err.Error(), nil)
	}

	data, _ := json.Marshal(map[string]any{
		"bundlePath":      bundlePath,
		"digest":          digest,
		"secretsRedacted": true,
	})
	return finish(result, "succeeded", 0, "support bundle created at "+bundlePath, data)
}
