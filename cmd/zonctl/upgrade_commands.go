package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/upgrade"
)

func runUpgrade(ctx context.Context, opts cliOptions, txn *lifecycle.Transaction, logger *slog.Logger, result commandResult) commandResult {
	installed, loadErr := state.Load(installedStatePath(opts.stateDir))
	if loadErr != nil {
		return finish(result, "failed", 1, "upgrade: "+loadErr.Error(), nil)
	}
	// Legacy upgrades keep their single-host lifecycle guard. Embedded-etcd
	// upgrades are admitted only with the signed, inventory-bound coordinator
	// input; the orchestrator then applies the unchanged-K3s safety gates.
	coordinatedEmbedded := installed != nil && installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1
	if !coordinatedEmbedded {
		if err := requireLegacySingleHostLifecycle(opts, installed, "upgrade"); err != nil {
			return finish(result, "failed", 1, err.Error(), nil)
		}
	} else if strings.TrimSpace(opts.clusterInventoryPath) == "" {
		return finish(result, "failed", 2, "upgrade: embedded-etcd upgrades require --cluster-inventory", nil)
	}
	currentProfile := ""
	if installed != nil {
		currentProfile = installed.ApplianceProfile
	}
	effectiveProfile := productconfig.SelectApplianceProfile(opts.applianceProfile, currentProfile)
	source, resolved, resolveChecks, err := resolveVerifiedInstallSource(ctx, opts, effectiveProfile)
	upgradeVersion := version
	if trimmed := strings.TrimSpace(resolved.BundleVersion); trimmed != "" {
		upgradeVersion = trimmed
	}
	result.ApplianceVersion = upgradeVersion
	if err != nil {
		logger.Error("failed to resolve upgrade source", "error", err)
		reportID := "evidence-" + txn.ID
		reportPath := ""
		if len(resolveChecks) > 0 {
			if report, buildErr := evidence.BuildReport("upgrade", upgradeVersion, reportID, resolveChecks, time.Now()); buildErr == nil {
				if !opts.dryRun {
					if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
						logger.Warn("failed to persist evidence report", "error", persistErr)
					} else {
						reportPath = evidenceReportPath(opts.stateDir, reportID)
					}
				}
			}
		}
		return finish(result, "failed", 1, withFailureDiagnostics("upgrade: "+err.Error(), resolveChecks, reportPath), nil)
	}
	resolvedEmbedded := strings.TrimSpace(resolved.Compatibility.DeploymentTopology) == state.DeploymentTopologyEmbeddedEtcdV1
	if coordinatedEmbedded != resolvedEmbedded {
		return finish(result, "failed", 1, "upgrade: signed bundle topology does not match the installed appliance topology; refusing a cross-topology upgrade", nil)
	}
	if installed != nil && installed.Cluster != nil && installed.Cluster.Topology == state.TopologyServerWorkers {
		readiness := cluster.ValidateWorkerUpgradeReadiness(ctx, cli.Exec, defaultKubeconfigPath, installed.Cluster.Nodes, resolved.Compatibility.K3sVersion)
		if !readiness.Healthy {
			return finish(result, "failed", 1, "upgrade: cluster worker readiness gate: "+readiness.Message, nil)
		}
	}

	// Preserve installed identity when flags are omitted so TLS SANs include
	// the derived FQDN before upgrade runs (same source as Helm values/realm).
	applianceName := strings.TrimSpace(opts.applianceName)
	dnsZone := strings.TrimSpace(opts.dnsZone)
	if installed != nil {
		if applianceName == "" {
			applianceName = strings.TrimSpace(installed.ApplianceName)
		}
		if dnsZone == "" {
			dnsZone = strings.TrimSpace(installed.DNSZone)
		}
	}
	tlsOpts := opts
	tlsOpts.applianceName = applianceName
	tlsOpts.dnsZone = dnsZone

	upgradeOpts := upgrade.Options{
		TargetApplianceVersion:        version,
		InstalledStatePath:            installedStatePath(opts.stateDir),
		K3sConfigPath:                 defaultK3sConfigPath,
		K3sRegistriesPath:             defaultK3sRegistriesPath,
		K3sUnitPath:                   defaultK3sUnitPath,
		K3sBinaryDestPath:             defaultK3sBinaryDestPath,
		K3sUnitName:                   defaultK3sUnitName,
		K3sDataDir:                    defaultK3sDataDir,
		KubeconfigPath:                defaultKubeconfigPath,
		HostAgentBinaryDestPath:       defaultHostAgentBinaryPath,
		HostAgentUnitPath:             defaultHostAgentUnitPath,
		HostAgentUnitName:             defaultHostAgentUnitName,
		HostAgentSocketPath:           defaultHostAgentSocketPath,
		HostAgentLogPath:              defaultHostAgentLogPath,
		CloudflaredTunnelTokenPath:    opts.cloudflareTunnelTokenFile,
		CloudflaredBinaryDestPath:     defaultCloudflaredBinaryPath,
		CloudflaredUnitPath:           defaultCloudflaredUnitPath,
		CloudflaredUnitName:           defaultCloudflaredUnitName,
		CloudflaredTokenDestPath:      defaultCloudflaredTokenPath,
		ApplianceProfile:              opts.applianceProfile,
		PublicOrigin:                  opts.publicOrigin,
		ProviderOrigin:                opts.providerOrigin,
		OperatorOrigin:                opts.operatorOrigin,
		ChannelIntegrationOrigin:      opts.channelIntegrationOrigin,
		TLSTermination:                opts.tlsTermination,
		TLSCertificatePath:            opts.tlsCertificateFile,
		TLSKeyPath:                    opts.tlsKeyFile,
		TLSSecretName:                 opts.tlsSecretName,
		ChannelIntegrationRuntimePath: opts.channelIntegrationRuntimeFile,
		GeoSnapshot:                   geoSnapshotConfig(opts),
		GeoSnapshotCredentialsPath:    opts.geoSnapshotCredentialsFile,
		AuthServiceOTPDeliveryMode:    opts.authServiceOTPDeliveryMode,
		Deployment:                    opts.deploymentConfig,
		MetadataBundlesDir:            hostdirs.MetadataBundlesDir,
		NodeName:                      opts.nodeName,
		ApplianceName:                 applianceName,
		DNSZone:                       dnsZone,
		TLSSANs:                       installTLSSANs(tlsOpts),
		PreserveFailedState:           opts.preserveFailedState,
		ApplicationOnly:               opts.applicationOnly,
		ZonctlRealDestPath:            defaultZonctlRealPath,
		ZonctlLauncherDestPath:        defaultZonctlLauncherPath,
		ChartReleaseName:              defaultChartReleaseName,
		ChartNamespace:                defaultChartNamespace,
		BackupRoot:                    backupRootDir(opts.stateDir),
		TransactionID:                 txn.ID,
		CoordinatedEmbeddedEtcd:       coordinatedEmbedded,
		ClusterInventoryPath:          opts.clusterInventoryPath,
	}
	imagePullRegistry, regErr := resolveImagePullRegistry(opts, nil)
	if regErr != nil {
		return finish(result, "failed", 1, "upgrade: "+regErr.Error(), nil)
	}
	upgradeOpts.ImagePullRegistry = imagePullRegistry

	orch := upgrade.NewOrchestrator()
	updated, checks, err := orch.Upgrade(ctx, source, upgradeOpts)

	reportID := "evidence-" + txn.ID
	reportPath := ""
	if report, buildErr := evidence.BuildReport("upgrade", upgradeVersion, reportID, checks, time.Now()); buildErr == nil {
		if !opts.dryRun {
			if persistErr := persistEvidence(opts.stateDir, reportID, report); persistErr != nil {
				logger.Warn("failed to persist evidence report", "error", persistErr)
			} else {
				reportPath = evidenceReportPath(opts.stateDir, reportID)
			}
		}
	} else {
		logger.Warn("failed to build upgrade evidence report", "error", buildErr)
	}

	if err != nil {
		logger.Error("upgrade failed", "error", err, "transactionId", txn.ID)
		status := "failed"
		if strings.Contains(err.Error(), "rolled back") {
			status = "rolled-back"
		}
		return finish(result, status, 1, withFailureDiagnostics(err.Error(), checks, reportPath), nil)
	}

	logger.Info("upgrade complete", "transactionId", txn.ID, "sourceVersion", updated.LastOperation.SourceVersion, "targetVersion", updated.LastOperation.TargetVersion)
	data, _ := json.Marshal(map[string]any{
		"sourceVersion":     updated.LastOperation.SourceVersion,
		"targetVersion":     updated.LastOperation.TargetVersion,
		"applianceProfile":  updated.ApplianceProfile,
		"metadataVersion":   updated.Components.MetadataVersion,
		"metadataDigest":    updated.Components.MetadataDigest,
		"rollbackPerformed": false,
	})
	return finish(result, "succeeded", 0, fmt.Sprintf("upgraded to %s with appliance profile %s; Metadata bundle: %s", updated.InstalledVersion, updated.ApplianceProfile, updated.Components.MetadataVersion), data)
}
