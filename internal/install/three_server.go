package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cloudflared"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/host"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostpackages"
	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/preflight"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

const minEmbeddedEtcdCPUCount = 2

// EmbeddedEtcdStageOptions adds protected server enrollment inputs to the
// ordinary host paths. The bootstrap server has no enrollment artifact;
// joining servers require a signed, inventory-bound v2 artifact.
type EmbeddedEtcdStageOptions struct {
	Options
	EnrollmentPath      string
	SignerFingerprint   string
	ServerTokenFilePath string
}

// StageEmbeddedEtcd installs only K3s and preloads the verified release on a
// server. It never deploys product charts or writes InstalledState. Its
// separate bootstrap receipt makes interrupted staging rerunnable without
// treating the appliance as complete.
func (o *Orchestrator) StageEmbeddedEtcd(ctx context.Context, source Source, opts EmbeddedEtcdStageOptions) (*clustertopology.BootstrapState, []evidence.Check, error) {
	base := opts.Options
	resolved, checks, err := source.Resolve(ctx, base.ApplianceProfile)
	if err != nil {
		return nil, checks, err
	}
	if resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 {
		return nil, checks, errors.New("cluster server stage: signed bundle does not require embedded etcd")
	}
	installed, err := state.Load(base.InstalledStatePath)
	if err != nil {
		return nil, checks, err
	}
	if installed == nil {
		base.Deployment = FreshDeployment(resolved, base.Deployment)
	} else {
		base.Deployment = DeploymentForReceipt(resolved, base.Deployment, installed.Deployment)
	}
	if base.Deployment.Replicas("auth-service") > 1 && strings.EqualFold(strings.TrimSpace(base.AuthServiceOTPDeliveryMode), "local") {
		return nil, checks, errors.New("cluster server stage: multiple auth-service replicas require event OTP delivery")
	}
	if _, err := productconfig.DeploymentValues(base.Deployment, resolved.EffectiveProfile, resolved.ProfileCatalog, resolved.Modules); err != nil {
		return nil, checks, err
	}
	if err := productconfig.RequireDeploymentChartSupport(resolved.ChartPath, base.Deployment, productconfig.DeploymentChartFeatures{AutomationSharedState: resolved.AutomationsEnabled && resolved.PostgresImageReference != "", InventoryHostAgents: resolved.HostEnabled && base.ClusterInventoryPath != ""}); err != nil {
		return nil, checks, err
	}
	identity, err := productconfig.ResolveApplianceIdentity(base.ApplianceName, base.DNSZone)
	if err != nil {
		return nil, checks, err
	}
	inventory, err := clustertopology.Load(base.ClusterInventoryPath)
	if err != nil {
		return nil, checks, err
	}
	if err := base.Deployment.ValidateReplicaCapacity(len(inventory.Nodes)); err != nil {
		return nil, checks, err
	}
	if err := validateReplicatedTunnel(resolved, base, inventory); err != nil {
		return nil, checks, err
	}
	localAddresses := o.LocalAddresses
	if localAddresses == nil {
		localAddresses = clustertopology.LocalAddresses
	}
	addresses, err := localAddresses()
	if err != nil {
		return nil, checks, err
	}
	if err := inventory.ValidateLocalAddress(base.NodeName, addresses); err != nil {
		return nil, checks, err
	}
	if err := SelectLANIngress(ctx, &resolved, base.Deployment, inventory, base.NodeName); err != nil {
		return nil, checks, err
	}
	cnpg, err := SelectCNPG(&resolved, base.Deployment, base.ClusterInventoryPath)
	if err != nil {
		return nil, checks, err
	}

	if base.ForceAdopt || base.ClusterInit {
		return nil, checks, errors.New("cluster server stage: force adoption and manual cluster-init are not supported")
	}
	for _, path := range []string{base.InstalledStatePath, base.K3sConfigPath, base.K3sUnitPath, base.K3sBinaryDestPath, base.K3sDataDir, base.KubeconfigPath} {
		if !filepath.IsAbs(path) {
			return nil, checks, errors.New("cluster server stage: all host paths must be absolute")
		}
	}
	stagePath := filepath.Join(filepath.Dir(base.InstalledStatePath), "cluster-bootstrap-state.json")
	staged, err := clustertopology.LoadBootstrapState(stagePath)
	if err != nil {
		return nil, checks, err
	}
	if staged != nil && staged.InfrastructurePolicy != base.Deployment.InfrastructurePolicy() {
		merged, mergeErr := deploymentconfig.MergePreparedInfrastructurePolicy(staged.InfrastructurePolicy, base.Deployment.InfrastructurePolicy())
		if mergeErr != nil || merged != staged.InfrastructurePolicy || (staged.Phase != clustertopology.PhaseJoined && staged.Phase != clustertopology.PhaseFinalized) {
			return nil, checks, errors.New("cluster server stage: infrastructure policy differs from staged storage policy")
		}
	}
	if staged != nil && staged.CNPGStorageSize != cnpg.StorageSizeOrEmpty() {
		return nil, checks, errors.New("cluster server stage: CNPG deployment differs from staged storage policy")
	}

	// A finalized receipt is the appliance this coordinator already deployed.
	// Rebuilt bundles of the same version mint a new release ID, so that ID
	// alone is not a migration. Every other installed receipt stays on the
	// qualified migration path and must not be restaged.
	if installed != nil && !resumeFinalizedEmbeddedEtcdStage(installed, staged, inventory, resolved.Compatibility.K3sVersion, base.NodeName, identity.Name, resolved.EffectiveProfile, identity.Zone, resolved.BundleVersion) {
		return nil, checks, errors.New("cluster server stage: an installed appliance receipt exists; use the qualified migration path")
	}
	bootstrap := base.NodeName == inventory.BootstrapNode
	var enrollment cluster.Enrollment
	if bootstrap {
		if strings.TrimSpace(opts.EnrollmentPath) != "" {
			return nil, checks, errors.New("cluster server stage: bootstrap node must not consume an enrollment artifact")
		}
	} else {
		if strings.TrimSpace(opts.EnrollmentPath) == "" || !filepath.IsAbs(opts.ServerTokenFilePath) {
			return nil, checks, errors.New("cluster server stage: joining server requires an enrollment artifact and absolute protected token-file path")
		}
		enrollment, err = cluster.ReadEnrollment(opts.EnrollmentPath)
		if err != nil {
			return nil, checks, err
		}
		if err := enrollment.Validate(time.Now().UTC(), opts.SignerFingerprint); err != nil {
			return nil, checks, err
		}
		fingerprint, err := inventory.Fingerprint()
		if err != nil {
			return nil, checks, err
		}
		releaseMatches := enrollment.ReleaseID == resolved.ReleaseID && enrollment.ReleaseVersion == resolved.BundleVersion
		// A finalized cluster keeps the release ID that deployed it. A later
		// same-version bundle mints a new ID, and the bootstrap signs
		// enrollments with the recorded one. An already joined peer accepts
		// that enrollment. A different bundle version still has to match.
		if staged != nil && (staged.Phase == clustertopology.PhaseJoined || staged.Phase == clustertopology.PhaseFinalized) && enrollment.ReleaseID == staged.ReleaseID && enrollment.ReleaseVersion == staged.BundleVersion && staged.BundleVersion == resolved.BundleVersion {
			releaseMatches = true
		}
		if enrollment.Version != cluster.EmbeddedEtcdEnrollmentVersion || enrollment.DeploymentTopology != clustertopology.EmbeddedEtcdV1 || enrollment.InventoryFingerprint != fingerprint || enrollment.ExpectedNodeName != base.NodeName || enrollment.ControlPlaneNode != inventory.BootstrapNode || enrollment.ControlEndpoint != inventory.BootstrapAPIEndpoint() || !releaseMatches || enrollment.ApplianceProfile != resolved.EffectiveProfile || enrollment.ApplianceName != identity.Name || enrollment.DNSZone != identity.Zone {
			return nil, checks, errors.New("cluster server stage: signed enrollment does not match release, inventory, or target node")
		}
	}
	renewRelease := false
	if staged != nil {
		if err := staged.MatchesSubstrate(inventory, resolved.Compatibility.K3sVersion, base.NodeName, identity.Name, resolved.EffectiveProfile, identity.Zone); err != nil {
			return nil, checks, err
		}
		renewRelease = staged.ReleaseID != resolved.ReleaseID || staged.BundleVersion != resolved.BundleVersion
		if !bootstrap && (staged.ClusterID != enrollment.ClusterID || staged.EnrollmentSignerFingerprint != opts.SignerFingerprint) {
			return nil, checks, errors.New("cluster server stage: enrollment differs from the staged cluster")
		}
	}
	signal, err := o.K3s.DetectService(base.K3sUnitName)
	if err != nil {
		return nil, checks, err
	}
	if staged == nil && signal.Detected {
		if signal.Active {
			return nil, checks, errors.New("cluster server stage: existing K3s service has no matching bootstrap receipt")
		}
		// No receipt and the service never became active. An empty data
		// directory is a start that died before it recorded membership. A
		// release-owned unit in the same state is a previous install whose
		// receipt is gone and whose etcd can no longer form a cluster; its
		// data directory is removed so this stage can start clean. An active
		// service, or any unit this release did not write, stays put.
		occupied, err := nonEmptyDirectory(base.K3sDataDir)
		if err != nil {
			return nil, checks, err
		}
		if occupied {
			owned, err := releaseOwnedK3sUnit(base.K3sUnitPath)
			if err != nil {
				return nil, checks, err
			}
			if !owned {
				return nil, checks, errors.New("cluster server stage: K3s data directory is not empty; preserve it for explicit recovery")
			}
		}
		if o.K3s.Stop == nil {
			return nil, checks, errors.New("cluster server stage: existing K3s service has no matching bootstrap receipt")
		}
		if err := o.K3s.Stop(base.K3sUnitName); err != nil {
			return nil, checks, err
		}
		if occupied {
			if err := os.RemoveAll(base.K3sDataDir); err != nil {
				return nil, checks, err
			}
		}
	}
	if staged != nil && signal.Detected {
		if currentVersion, err := o.K3s.Version(base.K3sBinaryDestPath); err != nil || currentVersion != resolved.Compatibility.K3sVersion {
			return nil, checks, errors.New("cluster server stage: existing K3s binary differs from signed release")
		}
	}
	if staged == nil {
		cnpgOccupied, err := nonEmptyDirectory(hostdirs.CNPGDatabaseDataDir)
		if err != nil {
			return nil, checks, err
		}
		if cnpgOccupied {
			return nil, checks, errors.New("cluster server stage: retained CNPG local data requires explicit recovery")
		}
		occupied, err := nonEmptyDirectory(base.K3sDataDir)
		if err != nil {
			return nil, checks, err
		}
		if occupied {
			return nil, checks, errors.New("cluster server stage: K3s data directory is not empty; preserve it for explicit recovery")
		}
		if databaseDir := strings.TrimSpace(base.ControlPlaneDatabaseDataDir); databaseDir != "" {
			occupied, err := nonEmptyDirectory(databaseDir)
			if err != nil {
				return nil, checks, err
			}
			if occupied {
				return nil, checks, errors.New("cluster server stage: control-plane database directory is not empty; preserve it for explicit recovery")
			}
		}
		if !bootstrap {
			// K3s is not running and its data directory is empty, so a token
			// file here is not a live member. Factory reset removes the
			// bootstrap receipt and K3s data but not this /etc file. Replace
			// a regular leftover; refuse anything that is not a file.
			info, err := os.Lstat(opts.ServerTokenFilePath)
			switch {
			case err == nil && info.Mode().IsRegular():
				if err := os.Remove(opts.ServerTokenFilePath); err != nil {
					return nil, checks, err
				}
			case err == nil:
				return nil, checks, errors.New("cluster server stage: protected token path already exists without a bootstrap receipt")
			case !os.IsNotExist(err):
				return nil, checks, err
			}
		}
	}
	config, err := k3s.EmbeddedEtcdConfig(inventory, base.NodeName, base.K3sDataDir, opts.ServerTokenFilePath)
	if err != nil {
		return nil, checks, err
	}
	if staged != nil {
		if current, err := os.ReadFile(base.K3sConfigPath); err == nil && string(current) != config.Render() {
			return nil, checks, errors.New("cluster server stage: existing K3s config differs from the inventory-bound configuration")
		} else if err != nil && (signal.Detected || !os.IsNotExist(err)) {
			return nil, checks, err
		}
	}
	// A server-ready/joined receipt is the durable result of host preflight,
	// K3s installation, and image preload. On a retry, re-running host
	// preflight against an already-active K3s process can report transient
	// operator-action findings (for example while DNS or time services settle)
	// even though the staged substrate is healthy and immutable. Validate the
	// receipt, active service, signed K3s version, and (for peers) CA above,
	// then resume without re-gating the completed stage.
	if staged != nil && (staged.Phase == clustertopology.PhaseServerReady || staged.Phase == clustertopology.PhaseJoined || staged.Phase == clustertopology.PhaseFinalized) {
		if !signal.Active {
			return nil, checks, errors.New("cluster server stage: recorded server is not active; run cluster repair")
		}
		if currentVersion, err := o.K3s.Version(base.K3sBinaryDestPath); err != nil || currentVersion != resolved.Compatibility.K3sVersion {
			return nil, checks, errors.New("cluster server stage: running K3s version differs from signed release")
		}
		if !bootstrap {
			if err := verifyJoinedServerCA(base.K3sDataDir, enrollment.ClusterCAHash); err != nil {
				return nil, checks, err
			}
		}
		// An interrupted first deployment may resume with a rebuilt signed
		// candidate. Prove its exact image pins on every already-staged
		// server before any receipt can advance to the new release.
		if renewRelease && staged.Phase != clustertopology.PhaseFinalized {
			importer := &images.Importer{Run: o.ImagesRun, Namespace: "k8s.io"}
			if err := importer.WaitReady(ctx, containerdReadyTimeout, containerdReadyPollInterval); err != nil {
				return nil, checks, err
			}
			preloaded, err := importer.PreloadAll(ctx, append(append([]images.Image{}, resolved.K3sImages...), resolved.FilterOCIImages(resolved.OCIImages)...))
			checks = append(checks, preloaded.Checks...)
			if err != nil {
				return nil, checks, err
			}
		}
		// When a signed fresh-stage retry introduces stricter mount
		// evidence, every already enrolled server must record it as well.
		// Do not restart the substrate or modify any retained data.
		if base.Deployment.UsesDistributedBlob() && staged.Phase != clustertopology.PhaseFinalized {
			nodeUID, err := waitForEmbeddedEtcdNodeUID(ctx, o.HelmRun, base.KubeconfigPath, base.NodeName)
			if err != nil {
				return nil, checks, err
			}
			if staged.NodeUID != "" && staged.NodeUID != nodeUID {
				return nil, checks, errors.New("cluster server stage: enrolled Kubernetes node identity changed")
			}
			if err := RecordBlobFilesystemIdentity(ctx, cli.Exec, o.HelmRun, base.KubeconfigPath, base.K3sUnitPath, base.NodeName, nodeUID); err != nil {
				return nil, checks, err
			}
		}
		connectorChecks, err := o.reconcilePeerTunnel(resolved, base, inventory)
		checks = append(checks, connectorChecks...)
		if err != nil {
			return nil, checks, err
		}
		if err := o.prepareReplicaMetadata(base, resolved); err != nil {
			return nil, checks, err
		}
		logChecks, err := o.prepareReplicaLogDirs(base.Deployment, resolved)
		checks = append(checks, logChecks...)
		if err != nil {
			return nil, checks, err
		}
		if err := o.reconcilePeerHostAgent(resolved, base, inventory); err != nil {
			return nil, checks, err
		}
		if renewRelease && staged.Phase != clustertopology.PhaseFinalized && staged.Phase != clustertopology.PhaseJoined {
			staged.ReleaseID = resolved.ReleaseID
			staged.BundleVersion = resolved.BundleVersion
			staged.UpdatedAt = time.Now().UTC()
			if err := clustertopology.SaveBootstrapState(stagePath, *staged); err != nil {
				return nil, checks, err
			}
		}
		return staged, checks, nil
	}
	detectHost := o.DetectHost
	if detectHost == nil {
		detectHost = host.Detect
	}
	requiredPorts := append(append([]int(nil), preflight.RequiredPorts...), 2379, 2380)
	facts, err := detectHost(host.Options{DataDir: base.K3sDataDir, RequiredPorts: requiredPorts})
	if err != nil {
		return nil, checks, err
	}
	if staged != nil && signal.Active {
		for _, port := range requiredPorts {
			delete(facts.PortsInUse, port)
		}
	}
	preflightChecks := preflight.Run(facts)
	checks = append(checks, toEvidenceChecks(preflightChecks)...)
	if overall := preflight.OverallStatus(preflightChecks); overall == preflight.StatusOperatorAction || overall == preflight.StatusUnsupported {
		findings := make([]string, 0, len(preflightChecks))
		for _, check := range preflightChecks {
			if check.Status != overall {
				continue
			}
			findings = append(findings, fmt.Sprintf("%s: %s (remediation: %s)", check.ID, check.Message, check.Remediation))
		}
		return nil, checks, fmt.Errorf("cluster server stage: host preflight blocked with status %q: %s", overall, strings.Join(findings, "; "))
	}
	baseline := CheckBundleHostBaseline(facts, resolved.HostBaseline)
	checks = append(checks, baseline)
	if baseline.Status != evidence.StatusPass {
		return nil, checks, errors.New("cluster server stage: host does not match signed bundle baseline")
	}
	if facts.CPUCount < minEmbeddedEtcdCPUCount {
		return nil, checks, errors.New("cluster server stage: each active etcd/server node needs at least 2 CPUs before profile capacity is evaluated")
	}
	if err := o.prepareInfrastructureHostDirectories(ctx, base.Deployment, base.K3sUnitPath); err != nil {
		return nil, checks, err
	}
	for _, volume := range []struct {
		enabled    bool
		path, size string
	}{
		{base.Deployment.UsesRetainedMessaging(), hostdirs.HAMessagingDataDir, base.Deployment.MessagingStorageSize()},
		{base.Deployment.UsesRetainedBlob(), hostdirs.HABlobStorageDataDir, base.Deployment.BlobStorageSize()},
	} {
		if !volume.enabled {
			continue
		}
		if staged == nil {
			entries, err := os.ReadDir(volume.path)
			if err != nil {
				return nil, checks, err
			}
			if len(entries) > 0 {
				return nil, checks, fmt.Errorf("cluster server stage: retained HA data at %s requires explicit recovery before fresh enrollment", volume.path)
			}
			facts, err := detectHost(host.Options{DataDir: volume.path})
			sizeGi, sizeErr := strconv.ParseUint(strings.TrimSuffix(volume.size, "Gi"), 10, 64)
			if err != nil || sizeErr != nil || facts.DataDirFreeBytes < sizeGi*(1<<30) {
				return nil, checks, fmt.Errorf("cluster server stage: %s requires at least %s free capacity", volume.path, volume.size)
			}
		}
		checks = append(checks, evidence.Check{ID: "ha-volume-" + filepath.Base(volume.path), Category: "storage", Status: evidence.StatusPass, Message: "prepared retained local volume " + volume.path, Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	if cnpg != nil {
		if err := o.prepareCNPGHostDirectory(); err != nil {
			return nil, checks, fmt.Errorf("cluster server stage: prepare CNPG local volume: %w", err)
		}
		if staged == nil {
			volumeFacts, err := detectHost(host.Options{DataDir: hostdirs.CNPGDatabaseDataDir})
			sizeGi, sizeErr := strconv.ParseUint(strings.TrimSuffix(cnpg.StorageSize, "Gi"), 10, 64)
			if err != nil || sizeErr != nil || volumeFacts.DataDirFreeBytes < sizeGi*(1<<30) {
				return nil, checks, fmt.Errorf("cluster server stage: CNPG local data filesystem requires at least %s free capacity", cnpg.StorageSize)
			}
		}
		checks = append(checks, evidence.Check{ID: "cnpg-local-volume-owned", Category: "host", Status: evidence.StatusPass, Message: "CNPG local volume directory prepared with database ownership", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	if staged == nil {
		fingerprint, _ := inventory.Fingerprint()
		clusterID := newApplianceInstanceID()
		if !bootstrap {
			clusterID = enrollment.ClusterID
		}
		now := time.Now().UTC()
		staged = &clustertopology.BootstrapState{SchemaVersion: clustertopology.BootstrapStateVersion, Topology: clustertopology.EmbeddedEtcdV1, InventoryFingerprint: fingerprint, ClusterID: clusterID, ApplianceName: identity.Name, ApplianceProfile: resolved.EffectiveProfile, DNSZone: identity.Zone, ReleaseID: resolved.ReleaseID, BundleVersion: resolved.BundleVersion, K3sVersion: resolved.Compatibility.K3sVersion, LocalNode: base.NodeName, CNPGStorageSize: cnpg.StorageSizeOrEmpty(), InfrastructurePolicy: base.Deployment.InfrastructurePolicy(), Phase: clustertopology.PhasePrepared, CreatedAt: now, UpdatedAt: now}
		if !bootstrap {
			staged.EnrollmentSignerFingerprint = opts.SignerFingerprint
		}
		if err := clustertopology.SaveBootstrapState(stagePath, *staged); err != nil {
			return nil, checks, err
		}
	}
	// A joined or finalized member records the release that deployed it.
	// A same-version coordinator rerun may carry a new release ID; rewriting
	// the receipt would claim that release is installed. A server-ready
	// bootstrap still adopts the new ID so the first finalization can match it.
	if renewRelease && staged.Phase != clustertopology.PhaseFinalized && staged.Phase != clustertopology.PhaseJoined {
		staged.ReleaseID = resolved.ReleaseID
		staged.BundleVersion = resolved.BundleVersion
		staged.UpdatedAt = time.Now().UTC()
		if err := clustertopology.SaveBootstrapState(stagePath, *staged); err != nil {
			return nil, checks, err
		}
	}
	if !bootstrap {
		if err := writeJoinToken(opts.ServerTokenFilePath, enrollment.K3sToken); err != nil {
			return nil, checks, err
		}
	}
	if err := o.K3s.WriteConfig(base.K3sConfigPath, config); err != nil {
		return nil, checks, err
	}
	if err := writeImagePullRegistries(o, base, &checks); err != nil {
		return nil, checks, err
	}
	if err := o.K3s.WriteUnit(base.K3sUnitPath, k3s.UnitConfig{BinaryPath: base.K3sBinaryDestPath, ConfigPath: base.K3sConfigPath, Mode: k3s.NodeModeServer}); err != nil {
		return nil, checks, err
	}
	if err := k3s.WriteRecoveryPolicy(base.K3sConfigPath, base.K3sUnitPath, base.K3sDataDir, base.Deployment.UsesHAAvailability()); err != nil {
		return nil, checks, err
	}
	if err := o.K3s.InstallBinary(resolved.K3sBinaryPath, base.K3sBinaryDestPath); err != nil {
		return nil, checks, err
	}
	if err := o.K3s.EnsureKubectlSymlink(base.K3sBinaryDestPath, base.KubectlSymlinkPath); err != nil {
		return nil, checks, err
	}
	if err := o.K3s.EnableAndStart(base.K3sUnitName); err != nil {
		return nil, checks, err
	}
	if !bootstrap {
		if err := verifyJoinedServerCA(base.K3sDataDir, enrollment.ClusterCAHash); err != nil {
			return nil, checks, err
		}
	}
	if err := o.prepareReplicaMetadata(base, resolved); err != nil {
		return nil, checks, err
	}
	if err := o.reconcilePeerHostAgent(resolved, base, inventory); err != nil {
		return nil, checks, err
	}
	logChecks, err := o.prepareReplicaLogDirs(base.Deployment, resolved)
	checks = append(checks, logChecks...)
	if err != nil {
		return nil, checks, err
	}
	importer := &images.Importer{Run: o.ImagesRun, Namespace: "k8s.io"}
	if err := importer.WaitReady(ctx, containerdReadyTimeout, containerdReadyPollInterval); err != nil {
		return nil, checks, err
	}
	preloaded, err := importer.PreloadAll(ctx, append(append([]images.Image{}, resolved.K3sImages...), resolved.FilterOCIImages(resolved.OCIImages)...))
	checks = append(checks, preloaded.Checks...)
	if err != nil {
		return nil, checks, err
	}
	if bootstrap {
		signerPath := filepath.Join(filepath.Dir(base.InstalledStatePath), "cluster-enrollment-ed25519.key")
		_, signerFingerprint, err := cluster.LoadOrCreateSigner(signerPath)
		if err != nil {
			return nil, checks, err
		}
		staged.EnrollmentSignerFingerprint = signerFingerprint
		staged.Phase = clustertopology.PhaseServerReady
	} else {
		// A peer is not merely a process that was started: record its immutable
		// Kubernetes UID only after the joining server has actually registered.
		// This lets diagnostics distinguish an operational member from the
		// bootstrap server that still awaits the other two stages/finalization.
		nodeUID, err := waitForEmbeddedEtcdNodeUID(ctx, o.HelmRun, base.KubeconfigPath, base.NodeName)
		if err != nil {
			return nil, checks, err
		}
		staged.NodeUID = nodeUID
		staged.Phase = clustertopology.PhaseJoined
	}
	if base.Deployment.UsesDistributedBlob() {
		nodeUID := staged.NodeUID
		if nodeUID == "" {
			nodeUID, err = waitForEmbeddedEtcdNodeUID(ctx, o.HelmRun, base.KubeconfigPath, base.NodeName)
			if err != nil {
				return nil, checks, err
			}
		}
		if err := RecordBlobFilesystemIdentity(ctx, cli.Exec, o.HelmRun, base.KubeconfigPath, base.K3sUnitPath, base.NodeName, nodeUID); err != nil {
			return nil, checks, err
		}
	}
	staged.UpdatedAt = time.Now().UTC()
	if err := clustertopology.SaveBootstrapState(stagePath, *staged); err != nil {
		return nil, checks, err
	}
	connectorChecks, err := o.reconcilePeerTunnel(resolved, base, inventory)
	checks = append(checks, connectorChecks...)
	if err != nil {
		return nil, checks, err
	}
	return staged, checks, nil
}

func releaseOwnedK3sUnit(path string) (bool, error) {
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return strings.Contains(string(body), "Description="+k3s.ReleaseOwnedUnitDescription), nil
}

// PreloadEmbeddedEtcdApplications prepares an enrolled server for a verified
// application rollout. It does not change K3s, enrollment, Helm or the installed
// release receipt. Every eligible server must complete this before bootstrap
// applies a multi-replica rollout.
func (o *Orchestrator) PreloadEmbeddedEtcdApplications(ctx context.Context, source Source, base Options) ([]evidence.Check, error) {
	resolved, checks, err := source.Resolve(ctx, base.ApplianceProfile)
	if err != nil {
		return checks, err
	}
	if resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 {
		return checks, errors.New("application preload: signed bundle must use embedded etcd")
	}
	if base.Deployment != nil {
		receipt, err := clustertopology.LoadBootstrapState(filepath.Join(filepath.Dir(base.InstalledStatePath), "cluster-bootstrap-state.json"))
		if err != nil {
			return checks, err
		}
		if receipt != nil && strings.Contains(receipt.InfrastructurePolicy, "nats:") && strings.Contains(receipt.InfrastructurePolicy, "blob:") {
			base.Deployment = FreshDeployment(resolved, base.Deployment)
		}
	}
	if base.Deployment.Replicas("auth-service") > 1 && strings.EqualFold(strings.TrimSpace(base.AuthServiceOTPDeliveryMode), "local") {
		return checks, errors.New("application preload: multiple auth-service replicas require event OTP delivery")
	}
	if _, err := productconfig.DeploymentValues(base.Deployment, resolved.EffectiveProfile, resolved.ProfileCatalog, resolved.Modules); err != nil {
		return checks, err
	}
	if err := productconfig.RequireDeploymentChartSupport(resolved.ChartPath, base.Deployment, productconfig.DeploymentChartFeatures{AutomationSharedState: resolved.AutomationsEnabled && resolved.PostgresImageReference != "", InventoryHostAgents: resolved.HostEnabled && base.ClusterInventoryPath != ""}); err != nil {
		return checks, err
	}
	inventory, err := clustertopology.Load(base.ClusterInventoryPath)
	if err != nil {
		return checks, err
	}
	if err := base.Deployment.ValidateReplicaCapacity(len(inventory.Nodes)); err != nil {
		return checks, err
	}
	if err := validateReplicatedTunnel(resolved, base, inventory); err != nil {
		return checks, err
	}
	localAddresses := o.LocalAddresses
	if localAddresses == nil {
		localAddresses = clustertopology.LocalAddresses
	}
	addresses, err := localAddresses()
	if err != nil {
		return checks, err
	}
	if err := inventory.ValidateLocalAddress(base.NodeName, addresses); err != nil {
		return checks, err
	}
	if err := SelectLANIngress(ctx, &resolved, base.Deployment, inventory, base.NodeName); err != nil {
		return checks, err
	}
	identity, err := productconfig.ResolveApplianceIdentity(base.ApplianceName, base.DNSZone)
	if err != nil {
		return checks, err
	}
	staged, err := clustertopology.LoadBootstrapState(filepath.Join(filepath.Dir(base.InstalledStatePath), "cluster-bootstrap-state.json"))
	if err != nil {
		return checks, err
	}
	if staged == nil || (staged.Phase != clustertopology.PhaseJoined && staged.Phase != clustertopology.PhaseFinalized) || staged.NodeUID == "" {
		return checks, errors.New("application preload: server has no completed enrollment receipt")
	}
	// The bootstrap upgrade owns any allowed capability-profile transition.
	// Peer enrollment identity stays bound to the original substrate profile.
	if err := staged.MatchesSubstrate(inventory, resolved.Compatibility.K3sVersion, base.NodeName, identity.Name, staged.ApplianceProfile, identity.Zone); err != nil {
		return checks, err
	}
	if _, err := deploymentconfig.MergePreparedInfrastructurePolicy(staged.InfrastructurePolicy, base.Deployment.InfrastructurePolicy()); err != nil {
		return checks, err
	}
	cnpg, err := SelectCNPG(&resolved, base.Deployment, base.ClusterInventoryPath)
	if err != nil {
		return checks, err
	}
	if staged.CNPGStorageSize != cnpg.StorageSizeOrEmpty() {
		return checks, errors.New("application preload: deployment differs from enrolled PostgreSQL storage policy")
	}
	service, err := o.K3s.DetectService(base.K3sUnitName)
	if err != nil {
		return checks, err
	}
	if !service.Active {
		return checks, errors.New("application preload: local K3s service is not active")
	}
	if version, err := o.K3s.Version(base.K3sBinaryDestPath); err != nil || version != resolved.Compatibility.K3sVersion {
		return checks, errors.New("application preload: local K3s binary differs from signed release")
	}
	nodeUID, err := waitForEmbeddedEtcdNodeUID(ctx, o.HelmRun, base.KubeconfigPath, base.NodeName)
	if err != nil {
		return checks, err
	}
	if nodeUID != staged.NodeUID {
		return checks, errors.New("application preload: Kubernetes node identity changed")
	}
	if base.Deployment.UsesDistributedBlob() && strings.Contains(staged.InfrastructurePolicy, "blob:") {
		if err := k3s.EnsureBlobMountGuard(ctx, cli.Exec, base.K3sUnitPath, hostdirs.HABlobStorageDataDir); err != nil {
			return checks, err
		}
		if err := o.K3s.DaemonReload(); err != nil {
			return checks, err
		}
	}
	expectedBlobReplicas := 0
	if strings.Contains(staged.InfrastructurePolicy, "blob:") {
		expectedBlobReplicas = base.Deployment.BlobReplicas(len(inventory.Nodes))
	}
	if err := ReconcileNodeRecoveryPolicy(ctx, o.K3s, o.HelmRun, inventory, resolved.Compatibility.K3sVersion, base.NodeName, base.KubeconfigPath, base.K3sConfigPath, base.K3sUnitPath, base.K3sDataDir, base.K3sUnitName, base.Deployment.UsesHAAvailability(), expectedBlobReplicas); err != nil {
		return checks, err
	}
	if err := o.PrepareInfrastructureUpgradeNode(ctx, base.Deployment, filepath.Join(filepath.Dir(base.InstalledStatePath), "cluster-bootstrap-state.json"), base.K3sUnitPath); err != nil {
		return checks, err
	}
	if base.Deployment.UsesDistributedBlob() {
		if err := RecordBlobFilesystemIdentity(ctx, cli.Exec, o.HelmRun, base.KubeconfigPath, base.K3sUnitPath, base.NodeName, nodeUID); err != nil {
			return checks, err
		}
	}
	if err := o.prepareReplicaMetadata(base, resolved); err != nil {
		return checks, err
	}
	if err := o.reconcilePeerHostAgent(resolved, base, inventory); err != nil {
		return checks, err
	}
	logChecks, err := o.prepareReplicaLogDirs(base.Deployment, resolved)
	checks = append(checks, logChecks...)
	if err != nil {
		return checks, err
	}
	importer := &images.Importer{Run: o.ImagesRun, Namespace: "k8s.io"}
	if err := importer.WaitReady(ctx, containerdReadyTimeout, containerdReadyPollInterval); err != nil {
		return checks, err
	}
	selected := resolved.FilterOCIImages(resolved.OCIImages)
	applicationImages := resolved.FilterApplicationOCIImages(selected)
	for _, image := range selected {
		if (base.Deployment.UsesRetainedMessaging() && image.Name == resolved.MessageBrokerImageReference) ||
			(base.Deployment.UsesRetainedBlob() && image.Name == resolved.BlobStorageImageReference) {
			applicationImages = append(applicationImages, image)
		}
	}
	preloaded, err := importer.PreloadAll(ctx, applicationImages)
	checks = append(checks, preloaded.Checks...)
	if err != nil {
		return checks, err
	}
	connectorChecks, err := o.reconcilePeerTunnel(resolved, base, inventory)
	return append(checks, connectorChecks...), err
}

// Tunnel configuration follows the ingress policy and verified inventory, not
// the bootstrap role. The existing signed binary and protected token are used
// on every selected host; stages defer the connected check until finalization.
func validateReplicatedTunnel(resolved Resolved, base Options, inventory clustertopology.Inventory) error {
	if base.Deployment.IngressReplicas(len(inventory.Nodes)) <= 1 || !strings.EqualFold(strings.TrimSpace(base.TLSTermination), "cloudflare") {
		return nil
	}
	if strings.TrimSpace(base.CloudflaredTunnelTokenPath) == "" {
		return errors.New("replicated Cloudflare ingress requires the protected tunnel token")
	}
	if strings.TrimSpace(resolved.CloudflaredBinaryPath) == "" {
		return errors.New("replicated Cloudflare ingress requires the signed connector binary")
	}
	if !resolved.ChannelIntegrationsEnabled && !resolved.ApplicationIdentityEnabled && !resolved.ApplicationAuthEnabled {
		return errors.New("replicated Cloudflare ingress requires an application-facing capability")
	}
	return nil
}

func (o *Orchestrator) reconcilePeerTunnel(resolved Resolved, base Options, inventory clustertopology.Inventory) ([]evidence.Check, error) {
	if base.NodeName == inventory.BootstrapNode {
		return nil, nil
	}
	replicated := base.Deployment.IngressReplicas(len(inventory.Nodes)) > 1 && strings.EqualFold(strings.TrimSpace(base.TLSTermination), "cloudflare")
	if !replicated {
		// Retire only the installer-owned peer connector when the operator
		// explicitly selects another TLS mode or a singleton ingress policy.
		if base.CloudflaredUnitPath == "" || (base.TLSTermination == "" && base.Deployment == nil) {
			return nil, nil
		}
		if _, err := os.Stat(base.CloudflaredUnitPath); os.IsNotExist(err) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		if err := cloudflared.Uninstall(cloudflared.InstallSpec{
			UnitName: base.CloudflaredUnitName, UnitPath: base.CloudflaredUnitPath,
			BinaryDestPath: base.CloudflaredBinaryDestPath, TokenDestPath: base.CloudflaredTokenDestPath,
		}); err != nil {
			return nil, err
		}
		return []evidence.Check{{ID: "cloudflared-peer-retired", Category: "host", Status: evidence.StatusPass, Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true, Message: "peer connector retired according to ingress policy"}}, nil
	}
	check := evidence.Check{ID: "cloudflared-peer-prepared", Category: "host", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	install := o.InstallCloudflared
	if install == nil {
		install = cloudflared.InstallOrUpdate
	}
	_, err := install(cloudflared.InstallSpec{
		NodeName: base.NodeName, SourceBinaryPath: resolved.CloudflaredBinaryPath,
		BinaryDestPath: base.CloudflaredBinaryDestPath, UnitName: base.CloudflaredUnitName,
		UnitPath: base.CloudflaredUnitPath, TokenSourcePath: base.CloudflaredTunnelTokenPath,
		TokenDestPath: base.CloudflaredTokenDestPath, DeferReadiness: true,
	})
	if err != nil {
		check.Status, check.Message = evidence.StatusFail, "peer connector preparation failed"
		return []evidence.Check{check}, err
	}
	check.Status, check.Message = evidence.StatusPass, "protected connector prepared on enrolled server; final readiness follows ingress deployment"
	return []evidence.Check{check}, nil
}

func (o *Orchestrator) prepareReplicaMetadata(opts Options, resolved Resolved) error {
	if !opts.Deployment.UsesRetainedBlob() && !resolved.AutomationsEnabled {
		return nil
	}
	metadataDir := strings.TrimSpace(opts.MetadataBundlesDir)
	if metadataDir == "" {
		metadataDir = hostdirs.MetadataBundlesDir
	}
	if err := o.EnsureOwnedDir(metadataDir, hostdirs.AutomationRuntimeDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.SharedWritableDirMode); err != nil {
		return err
	}
	_, _, err := StageMetadataBundle(resolved.MetadataBundleArchivePath, filepath.Join(filepath.Dir(opts.InstalledStatePath), "metadata-bundles"), metadataDir, resolved.EffectiveProfile)
	return err
}

func (o *Orchestrator) prepareReplicaLogDirs(config *deploymentconfig.Config, resolved Resolved) ([]evidence.Check, error) {
	var dirs []hostdirs.OwnedDir
	for _, app := range resolved.MiniApps.Apps {
		if config.UsesInventoryPlacement() || config.DefaultApplicationReplicas() > 1 {
			dirs = append(dirs, hostdirs.MiniAppLogDir(app.ID, app.RunAsUser))
		}
	}
	if resolved.AutomationsEnabled {
		for _, dir := range hostdirs.ServiceLogDirs(false, false, false, false, false, true) {
			if dir.Path == hostdirs.AutomationRuntimeLogDir {
				dirs = append(dirs, dir)
			}
		}
	}
	if config.UsesInventoryPlacement() || config.Replicas("ui-server") > 1 || config.UsesDistributedBlob() {
		for _, dir := range hostdirs.ServiceLogDirs(false, false, false, false, false, false) {
			if (dir.Path == hostdirs.UILogDir && (config.UsesInventoryPlacement() || config.Replicas("ui-server") > 1)) || (dir.Path == hostdirs.APIServerLogDir && config.UsesRetainedBlob()) {
				dirs = append(dirs, dir)
			}
		}
	}
	dirs = append(dirs, hostdirs.ApplicationLogDirs(resolved.OfferingEnabled() && (config.UsesInventoryPlacement() || config.Replicas("offering-svc") > 1), resolved.ProviderManagementEnabled && (config.UsesInventoryPlacement() || config.Replicas("provider-svc") > 1))...)
	if resolved.GeoEnabled {
		for _, dir := range hostdirs.ServiceLogDirs(false, false, false, false, false, false, true) {
			if dir.Path == hostdirs.GeoDataAPILogDir {
				dirs = append(dirs, dir)
			}
		}
		// Retain an inventory-local directory on all enrolled hosts so a
		// migration can read historical local snapshots from any prior host.
		dirs = append(dirs, hostdirs.GeoSnapshotDirs(true)...)
	}
	var checks []evidence.Check
	for _, dir := range dirs {
		check := evidence.Check{ID: dir.CheckID, Category: "storage", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
		if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
			check.Status, check.Message = evidence.StatusFail, err.Error()
			return append(checks, check), fmt.Errorf("prepare application replica log directory %s: %w", dir.Path, err)
		}
		check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("prepared service log directory %s", dir.Path)
		checks = append(checks, check)
	}
	return checks, nil
}

func waitForEmbeddedEtcdNodeUID(ctx context.Context, run func(context.Context, string, ...string) (string, error), kubeconfig, nodeName string) (string, error) {
	const timeout = 2 * time.Minute
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		uid, err := cluster.NodeUID(ctx, run, kubeconfig, nodeName)
		if err == nil {
			return uid, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("cluster server stage: wait for joining Kubernetes node: %w", ctx.Err())
		case <-deadline.C:
			return "", fmt.Errorf("cluster server stage: joining Kubernetes node %q did not register within %s: %w", nodeName, timeout, err)
		case <-time.After(time.Second):
		}
	}
}

func verifyJoinedServerCA(dataDir, expectedHash string) error {
	ca, err := os.ReadFile(filepath.Join(dataDir, "server", "tls", "server-ca.crt"))
	if err != nil {
		return fmt.Errorf("cluster server stage: read joined K3s CA: %w", err)
	}
	digest := sha256.Sum256(ca)
	if "sha256:"+hex.EncodeToString(digest[:]) != expectedHash {
		return errors.New("cluster server stage: joined K3s CA differs from signed enrollment")
	}
	return nil
}

// Each enrolled host owns its own privileged daemon. Never turn on the
// bootstrap's appliance mDNS alias or reset an existing peer's Wi-Fi state.
func (o *Orchestrator) reconcilePeerHostAgent(resolved Resolved, opts Options, inventory clustertopology.Inventory) error {
	if opts.NodeName == inventory.BootstrapNode || !resolved.HostEnabled {
		return nil
	}
	if o.InstallHostAgent == nil {
		return fmt.Errorf("peer host agent installer unavailable")
	}
	for _, dir := range hostdirs.ServiceLogDirs(false, false, false, false, true, false) {
		if dir.Path == hostdirs.HostAgentLogDir {
			if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
				return err
			}
		}
	}
	for _, file := range hostdirs.ServiceLogFiles(false, false, false, false, true) {
		if file.Path == hostdirs.HostAgentDaemonLog && o.EnsureOwnedFile != nil {
			if err := o.EnsureOwnedFile(file.Path, file.UID, file.GID, file.Mode); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(opts.HostAgentUnitPath); os.IsNotExist(err) {
		if o.InstallHostPackages == nil || o.DetectHost == nil {
			return fmt.Errorf("peer host package installer unavailable")
		}
		facts, err := o.DetectHost(host.Options{DataDir: opts.K3sDataDir})
		if err != nil {
			return err
		}
		if _, err := o.InstallHostPackages(hostpackages.InstallSpec{RootDir: resolved.HostPackagesRootDir, OS: facts.OS, OSVersion: facts.OSVersion, Arch: facts.Arch}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, err := o.InstallHostAgent(hostagent.InstallSpec{SourceBinaryPath: resolved.HostAgentBinaryPath, BinaryDestPath: opts.HostAgentBinaryDestPath, UnitPath: opts.HostAgentUnitPath, UnitName: opts.HostAgentUnitName, SocketPath: opts.HostAgentSocketPath, LogPath: opts.HostAgentLogPath})
	return err
}
