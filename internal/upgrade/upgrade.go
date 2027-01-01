package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/backup"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cloudflared"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/host"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdns"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostpackages"
	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/nvidia"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/rolloutsets"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/zonctlhost"
)

// Options fully parameterizes an upgrade. Every path is explicit, as in
// internal/install, so tests can redirect every mutating operation.
// Target release artifact resolution is the caller's install.Source, not
// part of Options.
type Options struct {
	TargetApplianceVersion string
	// ApplicationOnly refreshes all application-owned releases and Deployments
	// in ace-control, ace-core, ace-apps, ace-apps-mini, and enabled ace-app-geo without
	// reconciling infrastructure Helm releases or routine host infrastructure.
	// The inventory-bound recovery policy is reconciled separately by the
	// coordinated server stages, only when its drop-ins actually change. It
	// is deliberately restricted to a same-version coordinated refresh.
	ApplicationOnly bool

	InstalledStatePath            string
	K3sConfigPath                 string
	K3sUnitPath                   string
	K3sBinaryDestPath             string
	K3sUnitName                   string
	K3sDataDir                    string
	KubeconfigPath                string
	HostAgentBinaryDestPath       string
	HostAgentUnitPath             string
	HostAgentUnitName             string
	HostAgentSocketPath           string
	HostAgentLogPath              string
	CloudflaredTunnelTokenPath    string
	CloudflaredBinaryDestPath     string
	CloudflaredUnitPath           string
	CloudflaredUnitName           string
	CloudflaredTokenDestPath      string
	ApplianceProfile              string
	PublicOrigin                  string
	ProviderOrigin                string
	OperatorOrigin                string
	ChannelIntegrationOrigin      string
	TLSTermination                string
	TLSCertificatePath            string
	TLSKeyPath                    string
	TLSSecretName                 string
	ChannelIntegrationRuntimePath string
	// GeoSnapshot contains target-specific S3 settings. Its credentials are
	// supplied through a protected JSON descriptor and never stored in values.
	GeoSnapshot                productconfig.GeoSnapshotConfig
	GeoSnapshotCredentialsPath string
	// AuthServiceOTPDeliveryMode overrides the production-default event
	// delivery mode for development/test upgrades. Empty selects event.
	AuthServiceOTPDeliveryMode string
	Deployment                 *deploymentconfig.Config
	// MetadataBundlesDir is the host directory for extracted metadata bundles.
	// Empty defaults to hostdirs.MetadataBundlesDir.
	MetadataBundlesDir string
	NodeName           string
	ApplianceName      string
	DNSZone            string
	// Host packages from the super-set bundle are staged when present so day-2
	// host APIs can enable mDNS / client Wi-Fi / Wi-Fi AP. Services are not enabled here.
	TLSSANs                []string
	ZonctlRealDestPath     string
	ZonctlLauncherDestPath string

	ChartReleaseName string
	ChartNamespace   string

	// K3sRegistriesPath / ImagePullRegistry mirror install.Options: optional
	// private registry for containerd pulls (see k3s.RegistriesConfig).
	K3sRegistriesPath string
	ImagePullRegistry k3s.RegistriesConfig

	BackupRoot    string
	TransactionID string

	// CoordinatedEmbeddedEtcd enables the narrow, same-K3s embedded-etcd
	// workload upgrade. It never replaces or stops K3s and requires the signed
	// inventory to be healthy on the bootstrap node.
	CoordinatedEmbeddedEtcd bool
	ClusterInventoryPath    string

	// PreserveFailedState disables rollback-to-backup on failure so the
	// partially upgraded host can be inspected in place for debugging.
	// The default remains rollback for normal operator use.
	PreserveFailedState bool
}

const (
	registryReleaseName      = "appliance-registry"
	messageBrokerReleaseName = "message-broker"
	messageBrokerNamespace   = productconfig.InfrastructureNamespace
	registryNamespace        = "artifacts"
	dnsReleaseName           = "appliance-dns"
	dnsNamespace             = "dns"
	inferenceReleaseName     = "appliance-inference"
	inferenceNamespace       = "inference"
)

// Orchestrator holds the injectable adapters Upgrade drives.
type Orchestrator struct {
	K3s       k3s.Ops
	ImagesRun cli.Runner
	HelmRun   cli.Runner
	// EnsureOwnedDir prepares a host directory backing a static hostPath
	// PersistentVolume with the correct owner; see internal/hostdirs.
	EnsureOwnedDir func(path string, uid, gid int, perm os.FileMode) error
	// EnsureOwnedFile reseeds operator-facing log files to a host-readable mode.
	EnsureOwnedFile     func(path string, uid, gid int, perm os.FileMode) error
	PrepareHostDNS      func(hostdns.PrepareConfig) (hostdns.PrepareResult, error)
	RestoreHostDNS      func() error
	DetectHost          func(host.Options) (host.Facts, error)
	InstallHostAgent    func(hostagent.InstallSpec) (func() error, error)
	InstallCloudflared  func(cloudflared.InstallSpec) (func() error, error)
	InstallHostPackages func(hostpackages.InstallSpec) (func() error, error)
	// EnsureMDNSEnabled and EnsureMDNSDisabled converge host mDNS with the
	// target profile's lan-discovery capability after the host agent refresh.
	EnsureMDNSEnabled  func(context.Context, string, string) error
	EnsureMDNSDisabled func(context.Context, string) error
}

// NewOrchestrator wires an Orchestrator to the real adapters.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{
		K3s: k3s.DefaultOps(), ImagesRun: cli.Exec, HelmRun: cli.Exec,
		EnsureOwnedDir: func(path string, uid, gid int, perm os.FileMode) error {
			return hostdirs.EnsureOwnedDir(path, uid, gid, perm, os.Chown)
		},
		EnsureOwnedFile: func(path string, uid, gid int, perm os.FileMode) error {
			return hostdirs.EnsureOwnedFile(path, uid, gid, perm, os.Chown)
		},
		PrepareHostDNS:      hostdns.Prepare,
		RestoreHostDNS:      hostdns.Restore,
		DetectHost:          host.Detect,
		InstallHostAgent:    hostagent.InstallOrUpdate,
		InstallCloudflared:  cloudflared.InstallOrUpdate,
		InstallHostPackages: hostpackages.InstallRequiredPackages,
		EnsureMDNSEnabled:   hostagent.EnsureMDNSEnabled,
		EnsureMDNSDisabled:  hostagent.EnsureMDNSDisabled,
	}
}

// Upgrade runs the N-1 upgrade sequence: verify the target bundle is a
// supported upgrade from what's installed, take and verify a mandatory
// pre-upgrade backup, stage new images, swap the K3s binary only if its
// version actually changed (preserving the prior binary/config/unit for
// rollback), apply the new chart, then persist the new
// installed-state. Any failure after the backup is taken triggers a
// restore-based rollback: the K3s binary/config/unit (if changed) are put
// back and the data directory is restored from the pre-upgrade backup.
//
// Coordinating product migration hooks
// (Upgrade Sequence steps 3 and 7's "supported hooks") depend on
// appliance-code capabilities not yet integrated here; this is a known
// gap, not a silent omission.
func (o *Orchestrator) Upgrade(ctx context.Context, source install.Source, opts Options) (*state.InstalledState, []evidence.Check, error) {
	var checks []evidence.Check

	installed, err := state.Load(opts.InstalledStatePath)
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	if installed == nil {
		return nil, checks, fmt.Errorf("upgrade: nothing is installed; run install first")
	}
	for _, name := range []string{"ha-restore.json", "ha-backup.json"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(opts.InstalledStatePath), name)); err == nil {
			return nil, checks, fmt.Errorf("upgrade: resume pending recovery operation %s", name)
		} else if !os.IsNotExist(err) {
			return nil, checks, err
		}
	}
	if !installed.K3sOwnership.Owned {
		return nil, checks, fmt.Errorf("upgrade: installed-state does not record appliance ownership")
	}

	requestedProfile := strings.TrimSpace(opts.ApplianceProfile)
	if requestedProfile == "" {
		requestedProfile = strings.TrimSpace(installed.ApplianceProfile)
	}
	resolved, resolveChecks, err := source.Resolve(ctx, requestedProfile)
	checks = append(checks, resolveChecks...)
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	opts.Deployment = install.DeploymentForReceipt(resolved, opts.Deployment, installed.Deployment)
	// Adding or removing a managed database changes the infrastructure chart
	// (the per-app connection Secret and database network policy).
	previousDatabases := recoveryset.MiniAppDatabases(installed.Components.MiniApps)
	selectedDatabases := recoveryset.MiniAppDatabases(resolved.MiniAppComponents())
	slices.Sort(previousDatabases)
	slices.Sort(selectedDatabases)
	if !slices.Equal(previousDatabases, selectedDatabases) {
		opts.ApplicationOnly = false
	}
	if err := productconfig.RequireDeploymentChartSupport(resolved.ChartPath, opts.Deployment, productconfig.DeploymentChartFeatures{AutomationSharedState: resolved.AutomationsEnabled && resolved.PostgresImageReference != "", InventoryHostAgents: resolved.HostEnabled && opts.ClusterInventoryPath != ""}); err != nil {
		return nil, checks, err
	}
	if err := deploymentconfig.ValidateInfrastructureTransition(installed.Deployment, opts.Deployment); err != nil {
		return nil, checks, err
	}
	migration, err := loadMigration(opts, installed)
	if err != nil {
		return nil, checks, err
	}
	needsMigration := installed.Deployment.InfrastructurePolicy() != opts.Deployment.InfrastructurePolicy()
	if needsMigration {
		// A requested additive storage transition promotes a same-version
		// application refresh to the existing coordinated infrastructure upgrade.
		opts.ApplicationOnly = false
		if requestedProfile != installed.ApplianceProfile {
			return nil, checks, fmt.Errorf("HA migration requires retaining the installed appliance profile")
		}
	}
	if installed.Deployment.UsesCNPG() != opts.Deployment.UsesCNPG() {
		return nil, checks, fmt.Errorf("upgrade: changing PostgreSQL providers requires an explicit verified recovery migration")
	}
	cnpg, err := install.SelectCNPG(&resolved, opts.Deployment, opts.ClusterInventoryPath)
	if err != nil {
		return nil, checks, err
	}
	if cnpg != nil && installed.Deployment.DatabaseStorageSize() != cnpg.StorageSize {
		return nil, checks, fmt.Errorf("upgrade: CNPG volume resizing requires a separately qualified storage migration")
	}
	if cnpg != nil && (installed.Components.CNPGPostgresImageReference != cnpg.PostgresReference() ||
		installed.Components.CNPGOperatorImageReference != cnpg.OperatorReference()) {
		return nil, checks, fmt.Errorf("upgrade: changing CNPG operator or operand pins requires a separately qualified rolling upgrade")
	}

	var embeddedInventory clustertopology.Inventory
	coordinatedEmbedded := resolved.Compatibility.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1
	if coordinatedEmbedded && !opts.CoordinatedEmbeddedEtcd {
		return nil, checks, fmt.Errorf("upgrade: signed embedded-etcd-v1 release requires the coordinated upgrade operation")
	}
	if coordinatedEmbedded {
		if installed.Cluster == nil || installed.Cluster.DeploymentTopology != state.DeploymentTopologyEmbeddedEtcdV1 {
			return nil, checks, fmt.Errorf("upgrade: installed appliance is not an owned embedded-etcd installation")
		}
		if strings.TrimSpace(opts.ClusterInventoryPath) == "" {
			return nil, checks, fmt.Errorf("upgrade: coordinated embedded-etcd upgrades require --cluster-inventory")
		}
		if strings.TrimSpace(opts.BackupRoot) == "" {
			return nil, checks, fmt.Errorf("upgrade: coordinated embedded-etcd upgrades require a protected backup root")
		}
		if strings.TrimSpace(installed.Components.K3sVersion) == "" || strings.TrimSpace(resolved.Compatibility.K3sVersion) != strings.TrimSpace(installed.Components.K3sVersion) {
			return nil, checks, fmt.Errorf("upgrade: coordinated embedded-etcd upgrades require the signed K3s version to remain unchanged (installed %q, target %q)", installed.Components.K3sVersion, resolved.Compatibility.K3sVersion)
		}
		inventory, inventoryErr := clustertopology.Load(opts.ClusterInventoryPath)
		if inventoryErr != nil {
			return nil, checks, fmt.Errorf("upgrade: load embedded-etcd inventory: %w", inventoryErr)
		}
		embeddedInventory = inventory
		if err := opts.Deployment.ValidateReplicaCapacity(len(inventory.Nodes)); err != nil {
			return nil, checks, err
		}
		if installed.Deployment.IngressReplicas(len(inventory.Nodes)) != opts.Deployment.IngressReplicas(len(inventory.Nodes)) || installed.Deployment.LANIngressVIP() != opts.Deployment.LANIngressVIP() || installed.Deployment.LANIngressInterface() != opts.Deployment.LANIngressInterface() {
			opts.ApplicationOnly = false
		}
		if !inventory.HasNode(opts.NodeName) || inventory.BootstrapNode != opts.NodeName {
			return nil, checks, fmt.Errorf("upgrade: coordinated embedded-etcd upgrade must run on bootstrap node %q (got %q)", inventory.BootstrapNode, opts.NodeName)
		}
		localAddresses, localErr := clustertopology.LocalAddresses()
		if localErr != nil {
			return nil, checks, fmt.Errorf("upgrade: inspect local addresses for embedded-etcd inventory: %w", localErr)
		}
		if localErr := inventory.ValidateLocalAddress(opts.NodeName, localAddresses); localErr != nil {
			return nil, checks, fmt.Errorf("upgrade: embedded-etcd inventory is not local to this bootstrap node: %w", localErr)
		}
		recordedUIDs := make(map[string]string, len(installed.Cluster.Nodes))
		for _, node := range installed.Cluster.Nodes {
			recordedUIDs[node.Name] = node.NodeUID
		}
		nodeHealth := cluster.ValidateEmbeddedEtcdNodeReadiness(ctx, o.HelmRun, opts.KubeconfigPath, inventory, resolved.Compatibility.K3sVersion, recordedUIDs)
		if !nodeHealth.Healthy {
			return nil, checks, fmt.Errorf("upgrade: embedded-etcd node readiness gate: %s", nodeHealth.Message)
		}
		apiHealth := cluster.ValidateEmbeddedEtcdAPIEndpoints(ctx, o.HelmRun, opts.KubeconfigPath, inventory)
		if !apiHealth.Healthy {
			return nil, checks, fmt.Errorf("upgrade: embedded-etcd API endpoint gate: %s", apiHealth.Message)
		}
		checks = append(checks,
			evidence.Check{ID: "upgrade-embedded-etcd-nodes-ready", Category: "k3s", Status: evidence.StatusPass, Message: nodeHealth.Message, Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true},
			evidence.Check{ID: "upgrade-embedded-etcd-api-ready", Category: "k3s", Status: evidence.StatusPass, Message: apiHealth.Message, Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true},
		)
		if strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
			return nil, checks, fmt.Errorf("upgrade: coordinated embedded-etcd upgrades do not change the K3s image-pull registry; keep the existing registry configuration unchanged")
		}
		if installed.Deployment.UsesDistributedBlob() {
			if err := k3s.EnsureBlobMountGuard(ctx, cli.Exec, opts.K3sUnitPath, hostdirs.HABlobStorageDataDir); err != nil {
				return nil, checks, err
			}
			if err := o.K3s.DaemonReload(); err != nil {
				return nil, checks, err
			}
		}
		if installed.Deployment.UsesDistributedBlob() {
			if err := install.RecordBlobFilesystemIdentity(ctx, cli.Exec, o.HelmRun, opts.KubeconfigPath, opts.K3sUnitPath, opts.NodeName, recordedUIDs[opts.NodeName]); err != nil {
				return nil, checks, err
			}
		}
		expectedBlobReplicas := 0
		if installed.Deployment.UsesRetainedBlob() {
			expectedBlobReplicas = installed.Deployment.BlobReplicas(len(inventory.Nodes))
		}
		if err := install.ReconcileNodeRecoveryPolicy(ctx, o.K3s, o.HelmRun, inventory, resolved.Compatibility.K3sVersion, opts.NodeName, opts.KubeconfigPath, opts.K3sConfigPath, opts.K3sUnitPath, opts.K3sDataDir, opts.K3sUnitName, opts.Deployment.UsesHAAvailability(), expectedBlobReplicas); err != nil {
			return nil, checks, err
		}
	}
	if len(embeddedInventory.Nodes) == 0 {
		if err := opts.Deployment.ValidateReplicaCapacity(1); err != nil {
			return nil, checks, err
		}
	}
	if err := install.SelectLANIngress(ctx, &resolved, opts.Deployment, embeddedInventory, opts.NodeName); err != nil {
		return nil, checks, err
	}
	var liveGeo liveGeoSnapshot
	geoCutover := false
	geoSwitchAttempted := false
	geoReturnLocal := false
	var previousGeoSnapshot productconfig.GeoSnapshotConfig
	if resolved.GeoEnabled {
		liveGeo, err = inspectGeoSnapshot(ctx, o.HelmRun, opts.KubeconfigPath)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: inspect Geo snapshot target: %w", err)
		}
		if !opts.GeoSnapshot.Enabled && opts.GeoSnapshot.Endpoint == "" && opts.GeoSnapshot.Bucket == "" && strings.TrimSpace(opts.GeoSnapshotCredentialsPath) == "" {
			if liveGeo.Policy.Enabled {
				opts.GeoSnapshot = liveGeo.Policy
			} else if installed.GeoSnapshot != nil {
				opts.GeoSnapshot = *installed.GeoSnapshot
			}
			nodes := len(embeddedInventory.Nodes)
			if productconfig.CanRecoverLocalGeoSnapshots(opts.GeoSnapshot, opts.Deployment, nodes) &&
				(installed.GeoSnapshot == nil || productconfig.CanRecoverLocalGeoSnapshots(*installed.GeoSnapshot, opts.Deployment, nodes)) &&
				(!liveGeo.Policy.Enabled || productconfig.CanRecoverLocalGeoSnapshots(liveGeo.Policy, opts.Deployment, nodes)) {
				provider := recoveryset.KubernetesInfrastructure{Kubeconfig: opts.KubeconfigPath}
				empty, err := provider.ManagedGeoSnapshotsEmpty(ctx, opts.GeoSnapshot)
				if err != nil {
					return nil, checks, fmt.Errorf("upgrade: verify previous managed Geo snapshot history: %w", err)
				}
				if empty {
					previousGeoSnapshot = opts.GeoSnapshot
					opts.GeoSnapshot = productconfig.GeoSnapshotConfig{}
					geoReturnLocal = true
					geoSwitchAttempted = liveGeo.Exists && !liveGeo.Policy.Enabled
				}
			}
		}
	}
	opts.GeoSnapshot, err = productconfig.ResolveGeoSnapshotPolicy(opts.GeoSnapshot, opts.Deployment, resolved.GeoEnabled, len(embeddedInventory.Nodes))
	if err != nil {
		return nil, checks, err
	}
	if resolved.GeoEnabled && installed.GeoSnapshot != nil && !geoReturnLocal && !productconfig.SameGeoSnapshotLocation(*installed.GeoSnapshot, opts.GeoSnapshot) {
		return nil, checks, fmt.Errorf("upgrade: changing the recorded shared Geo snapshot destination requires a verified storage migration")
	}
	if resolved.GeoEnabled && liveGeo.Policy.Enabled {
		if !geoReturnLocal && !productconfig.SameGeoSnapshotLocation(liveGeo.Policy, opts.GeoSnapshot) {
			return nil, checks, fmt.Errorf("upgrade: changing an existing shared Geo snapshot destination requires a verified storage migration")
		}
		// A previously interrupted cutover may have started writing to the
		// shared store before the final installed receipt was saved.
		if !geoReturnLocal {
			geoSwitchAttempted = installed.GeoSnapshot == nil || !productconfig.SameGeoSnapshotLocation(*installed.GeoSnapshot, liveGeo.Policy)
		}
	}
	geoCutover = resolved.GeoEnabled && opts.GeoSnapshot.Enabled && !opts.GeoSnapshot.Consumer && !liveGeo.Policy.Enabled &&
		(liveGeo.Exists || installed.GeoSnapshot == nil)
	if geoCutover || geoReturnLocal || (opts.GeoSnapshot.Managed && (installed.GeoSnapshot == nil || !installed.GeoSnapshot.Managed)) {
		// The foundation chart must grant Geo the selected blob route before
		// the local snapshots can be copied.
		opts.ApplicationOnly = false
	}
	channelCutover := false
	channelSwitchAttempted := false
	if resolved.ChannelIntegrationsEnabled {
		exists, journal, err := inspectChannelJournal(ctx, o.HelmRun, opts.KubeconfigPath)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: inspect channel delivery journal: %w", err)
		}
		channelCutover = exists && !journal
		channelSwitchAttempted = journal && !installed.ChannelDeliveryJournal
	}
	automationCutover := false
	automationSwitchAttempted := false
	if resolved.AutomationsEnabled && resolved.PostgresImageReference != "" {
		exists, shared, inspectErr := inspectAutomationRuntime(ctx, o.HelmRun, opts.KubeconfigPath)
		if inspectErr != nil {
			return nil, checks, inspectErr
		}
		automationCutover = exists && !shared
		automationSwitchAttempted = shared && !installed.AutomationSharedState
	}
	effectiveProfile := resolved.EffectiveProfile
	targetVersion := strings.TrimSpace(resolved.BundleVersion)
	if targetVersion == "" {
		targetVersion = strings.TrimSpace(opts.TargetApplianceVersion)
	}
	if targetVersion == "" {
		return nil, checks, fmt.Errorf("upgrade: resolved bundle version is empty")
	}
	sameVersionRefresh := strings.TrimSpace(installed.InstalledVersion) == targetVersion
	if opts.ApplicationOnly {
		if !coordinatedEmbedded {
			return nil, checks, fmt.Errorf("upgrade: application-only refresh requires coordinated embedded-etcd lifecycle")
		}
		if !sameVersionRefresh {
			return nil, checks, fmt.Errorf("upgrade: application-only refresh requires the installed and target platform versions to match (installed %q, target %q)", installed.InstalledVersion, targetVersion)
		}
		if prior := strings.TrimSpace(installed.ApplianceProfile); prior != "" && prior != effectiveProfile {
			return nil, checks, fmt.Errorf("upgrade: application-only refresh cannot change appliance profile from %q to %q; use a normal upgrade", prior, effectiveProfile)
		}
	}
	hadArtifactBefore := productconfig.HasCapabilityInCatalog(installed.ApplianceProfile, productconfig.CapabilityArtifact, resolved.ProfileCatalog)
	hadFilesBefore := productconfig.HasCapabilityInCatalog(installed.ApplianceProfile, productconfig.CapabilityFiles, resolved.ProfileCatalog)
	hadDNSBefore := productconfig.HasCapabilityInCatalog(installed.ApplianceProfile, productconfig.CapabilityDNS, resolved.ProfileCatalog)
	hadInferenceBefore := productconfig.HasCapabilityInCatalog(installed.ApplianceProfile, productconfig.CapabilityInference, resolved.ProfileCatalog)
	targetArtifact := resolved.ArtifactEnabled
	targetFiles := resolved.FilesEnabled
	targetDNS := resolved.DNSEnabled
	targetInference := resolved.InferenceEnabled
	if previous, ok := installed.Runtimes["inference"]; ok && targetInference && !runtimeconfig.Equal(previous, resolved.Runtimes["inference"]) {
		return nil, checks, fmt.Errorf("upgrade: inference package/engine changes require an explicit supported migration")
	}
	targetLANDiscovery := resolved.LANDiscoveryEnabled
	if hadArtifactBefore && !targetArtifact {
		return nil, checks, fmt.Errorf("upgrade: changing from artifact-capable profile %q to non-artifact profile %q is not supported in place; reinstall with the target profile instead", installed.ApplianceProfile, effectiveProfile)
	}
	if hadFilesBefore && !targetFiles {
		return nil, checks, fmt.Errorf("upgrade: changing from files-capable profile %q to non-files profile %q is not supported in place; reinstall with the target profile instead", installed.ApplianceProfile, effectiveProfile)
	}
	if hadDNSBefore && !targetDNS {
		return nil, checks, fmt.Errorf("upgrade: changing from dns-capable profile %q to non-dns profile %q is not supported in place; reinstall with the target profile instead", installed.ApplianceProfile, effectiveProfile)
	}
	if hadInferenceBefore && !targetInference {
		return nil, checks, fmt.Errorf("upgrade: changing from inference-capable profile %q to non-inference profile %q is not supported in place; reinstall with the target profile instead", installed.ApplianceProfile, effectiveProfile)
	}
	applianceName := strings.TrimSpace(opts.ApplianceName)
	if applianceName == "" {
		applianceName = strings.TrimSpace(installed.ApplianceName)
	}
	dnsZone := strings.TrimSpace(opts.DNSZone)
	if dnsZone == "" {
		dnsZone = strings.TrimSpace(installed.DNSZone)
	}
	identity, err := productconfig.ResolveApplianceIdentity(applianceName, dnsZone)
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	tlsTermination := strings.ToLower(strings.TrimSpace(opts.TLSTermination))
	if tlsTermination == "" {
		tlsTermination = "traefik"
	}
	if (strings.TrimSpace(opts.TLSCertificatePath) == "") != (strings.TrimSpace(opts.TLSKeyPath) == "") {
		return nil, checks, fmt.Errorf("upgrade: public TLS certificate and key must be supplied together")
	}
	if tlsTermination == "cloudflare" && (strings.TrimSpace(opts.TLSCertificatePath) != "" || strings.TrimSpace(opts.TLSKeyPath) != "") {
		return nil, checks, fmt.Errorf("upgrade: public TLS certificate/key are for direct Traefik TLS; omit them with cloudflare termination")
	}
	if resolved.ChannelIntegrationsEnabled || resolved.ApplicationIdentityEnabled || resolved.ApplicationAuthEnabled {
		if strings.TrimSpace(opts.PublicOrigin) == "" {
			return nil, checks, fmt.Errorf("upgrade: application-facing capabilities require --public-origin")
		}
		if tlsTermination != "cloudflare" && tlsTermination != "traefik" {
			return nil, checks, fmt.Errorf("upgrade: tls termination must be traefik or cloudflare")
		}
		if tlsTermination == "cloudflare" && strings.TrimSpace(opts.CloudflaredTunnelTokenPath) == "" {
			return nil, checks, fmt.Errorf("upgrade: cloudflare TLS termination requires --cloudflare-tunnel-token-file")
		}
		if tlsTermination == "traefik" && strings.TrimSpace(opts.CloudflaredTunnelTokenPath) != "" {
			return nil, checks, fmt.Errorf("upgrade: --cloudflare-tunnel-token-file requires --tls-termination cloudflare")
		}
	}
	detectHost := o.DetectHost
	if detectHost == nil {
		detectHost = host.Detect
	}
	facts, err := detectHost(host.Options{DataDir: opts.K3sDataDir})
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: detect host: %w", err)
	}
	baselineCheck := install.CheckBundleHostBaseline(facts, resolved.HostBaseline)
	checks = append(checks, baselineCheck)
	if baselineCheck.Status != evidence.StatusPass {
		return nil, checks, fmt.Errorf("upgrade: target host does not match the signed bundle baseline")
	}
	if selected, ok := resolved.Runtimes["inference"]; ok {
		if err := runtimeconfig.ValidateTargetArchitecture(selected, facts.Arch); err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "inference-runtime-architecture-match", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("inference package %s targets host architecture %s", selected.Package, facts.Arch),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	// Always include the derived FQDN even when the CLI computed TLSSANs before
	// installed-state identity was known (omitted --appliance-name/--dns-zone).
	tlsSANs := withApplianceFQDN(identity.FQDN, opts.TLSSANs...)
	nodeIPv4 := preferredUpgradeLocalIPv4(tlsSANs...)
	selectedInferenceRuntime := resolved.Runtimes["inference"]
	webUIEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityOpenWebUI, resolved.ProfileCatalog) &&
		resolved.OpenWebUIImageReference != "" && resolved.OpenWebUIGatewayImageReference != ""
	openWebUIImageReference := ""
	openWebUIGatewayImageReference := ""
	if webUIEnabled {
		openWebUIImageReference = resolved.OpenWebUIImageReference
		openWebUIGatewayImageReference = resolved.OpenWebUIGatewayImageReference
	}
	origins, err := productconfig.ResolveOrigins(productconfig.OriginConfig{
		PublicOrigin: opts.PublicOrigin, ProviderOrigin: opts.ProviderOrigin,
		OperatorOrigin: opts.OperatorOrigin, ChannelIntegrationOrigin: opts.ChannelIntegrationOrigin,
	}, identity)
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	preparedValuesPath, cleanupPreparedValues, err := productconfig.PrepareValuesFile(resolved.ConfigurationPath, productconfig.ValuesConfig{
		Profile:                    effectiveProfile,
		ProfileCatalog:             resolved.ProfileCatalog,
		Modules:                    resolved.Modules,
		ApplianceName:              identity.Name,
		DNSZone:                    identity.Zone,
		NodeIPv4:                   nodeIPv4,
		Runtime:                    &selectedInferenceRuntime,
		WebUIEnabled:               webUIEnabled,
		Origins:                    origins.OriginConfig,
		TLSTermination:             opts.TLSTermination,
		AuthServiceOTPDeliveryMode: opts.AuthServiceOTPDeliveryMode,
		Deployment:                 opts.Deployment,
		CNPG:                       cnpg.Values(),
		InventoryNodes:             embeddedInventory.NodeNames(),
		Images:                     resolved.ProductImageReferences(),
		MiniApps:                   resolved.MiniApps,
	})
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	defer cleanupPreparedValues()
	chartPath := resolved.ChartPath
	if err := productconfig.InjectTLSSecretName(preparedValuesPath, opts.TLSSecretName); err != nil {
		return nil, checks, fmt.Errorf("upgrade: configure TLS Secret name: %w", err)
	}
	if err := productconfig.InjectPlacementNodeName(preparedValuesPath, opts.NodeName); err != nil {
		return nil, checks, fmt.Errorf("upgrade: %w", err)
	}
	if err := productconfig.InjectGeoSnapshotConfig(preparedValuesPath, opts.GeoSnapshot); err != nil {
		return nil, checks, fmt.Errorf("upgrade: configure Geo snapshot: %w", err)
	}
	registryValuesPath := ""
	cleanupRegistryValues := func() {}
	if targetArtifact {
		registryValuesPath, cleanupRegistryValues, err = productconfig.PrepareRegistryValuesFile(filepath.Dir(resolved.ConfigurationPath), resolved.ArtifactServerImageReference, identity.FQDN)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
		defer cleanupRegistryValues()
		if err := productconfig.InjectRegistryTLSSecretName(registryValuesPath, opts.TLSSecretName); err != nil {
			return nil, checks, fmt.Errorf("upgrade: configure registry TLS Secret: %w", err)
		}
		if err := productconfig.InjectPlacementNodeName(registryValuesPath, opts.NodeName); err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
	}
	dnsValuesPath := ""
	cleanupDNSValues := func() {}
	if targetDNS {
		dnsValuesPath, cleanupDNSValues, err = productconfig.PrepareDNSValuesFile(filepath.Dir(resolved.ConfigurationPath), resolved.DNSImageReference, identity.Zone, nodeIPv4)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
		defer cleanupDNSValues()
		if err := productconfig.InjectPlacementNodeName(dnsValuesPath, opts.NodeName); err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
	}
	inferenceValuesPath := ""
	cleanupInferenceValues := func() {}
	if !opts.ApplicationOnly && targetInference {
		inferenceValuesPath, cleanupInferenceValues, err = productconfig.PrepareInferenceValuesFileForNode(filepath.Dir(resolved.ConfigurationPath), resolved.InferenceImageReference, resolved.InferenceManagerImageReference, openWebUIImageReference, openWebUIGatewayImageReference, resolved.Runtimes["inference"], opts.NodeName)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: %w", err)
		}
		defer cleanupInferenceValues()
	}
	aceSystemValuesPath, cleanupAceSystemValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceSystemOverlay())
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: prepare ace-control values: %w", err)
	}
	defer cleanupAceSystemValues()
	aceInfraValuesPath, cleanupAceInfraValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceInfraOverlay())
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: prepare ace-infra values: %w", err)
	}
	defer cleanupAceInfraValues()
	aceAppCoreValuesPath, cleanupAceAppCoreValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceAppCoreOverlay())
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: prepare ace-core values: %w", err)
	}
	defer cleanupAceAppCoreValues()
	aceAppsValuesPath, cleanupAceAppsValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceAppsOverlay(resolved.GeoEnabled))
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: prepare ace-apps values: %w", err)
	}
	defer cleanupAceAppsValues()
	dnsSupportValuesPath := ""
	cleanupDNSSupportValues := func() {}
	if !opts.ApplicationOnly && targetDNS {
		dnsSupportValuesPath, cleanupDNSSupportValues, err = productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.DNSSupportOverlay())
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: prepare dns-support values: %w", err)
		}
		defer cleanupDNSSupportValues()
	}
	aceSystemRelease := helm.ChartRelease{
		Name:       opts.ChartReleaseName,
		ChartPath:  chartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceSystemValuesPath,
		GeoEnabled: resolved.GeoEnabled,
	}
	aceInfraRelease := helm.ChartRelease{
		Name:       rolloutsets.AceInfraReleaseName,
		ChartPath:  chartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceInfraValuesPath,
	}
	aceAppCoreRelease := helm.ChartRelease{
		Name:       rolloutsets.AceAppCoreReleaseName,
		ChartPath:  chartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceAppCoreValuesPath,
	}
	aceAppsRelease := helm.ChartRelease{
		Name:       rolloutsets.AceAppsReleaseName,
		ChartPath:  chartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceAppsValuesPath,
		GeoEnabled: resolved.GeoEnabled,
	}
	dnsSupportRelease := helm.ChartRelease{
		Name:       rolloutsets.DNSSupportReleaseName,
		ChartPath:  chartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: dnsSupportValuesPath,
	}
	if !opts.ApplicationOnly && targetInference {
		if err := o.EnsureOwnedDir(hostdirs.InferenceModelsDir, hostdirs.InferenceDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.WorkspaceDirMode); err != nil {
			return nil, checks, fmt.Errorf("upgrade: prepare inference models directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "inference-models-directory-owned", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", hostdirs.InferenceModelsDir, hostdirs.InferenceDirOwnerUID, hostdirs.ApplianceSharedFSGID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	if !opts.ApplicationOnly {
		if err := o.EnsureOwnedDir(hostdirs.BlobStorageDir, hostdirs.BlobStorageDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.WorkspaceDirMode); err != nil {
			return nil, checks, fmt.Errorf("upgrade: prepare blob storage directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "blob-storage-directory-owned", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", hostdirs.BlobStorageDir, hostdirs.BlobStorageDirOwnerUID, hostdirs.ApplianceSharedFSGID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	metadataBundlesDir := strings.TrimSpace(opts.MetadataBundlesDir)
	if metadataBundlesDir == "" {
		metadataBundlesDir = hostdirs.MetadataBundlesDir
	}
	if err := o.EnsureOwnedDir(metadataBundlesDir, hostdirs.AutomationRuntimeDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.SharedWritableDirMode); err != nil {
		return nil, checks, fmt.Errorf("upgrade: prepare metadata-bundles directory: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "metadata-bundles-directory-owned", Category: "host", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("%s owned by %d:%d", metadataBundlesDir, hostdirs.AutomationRuntimeDirOwnerUID, hostdirs.ApplianceSharedFSGID),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	metadataVersion, metadataDigest, err := install.StageMetadataBundle(
		resolved.MetadataBundleArchivePath,
		filepath.Join(filepath.Dir(opts.InstalledStatePath), "metadata-bundles"),
		metadataBundlesDir,
		effectiveProfile,
	)
	if err != nil {
		return nil, checks, fmt.Errorf("upgrade: stage metadata bundle: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "metadata-bundle-staged", Category: "manifest", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("staged and extracted metadata bundle %s (profile %s validated)", metadataVersion, effectiveProfile),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	if !sameVersionRefresh && !isSupportedSource(installed.InstalledVersion, resolved.Compatibility.SupportedUpgradeSources) {
		return nil, checks, fmt.Errorf("upgrade: %s is not a supported upgrade source for target %s (supported: %v)", installed.InstalledVersion, targetVersion, resolved.Compatibility.SupportedUpgradeSources)
	}
	// The legacy upgrade rollback takes a K3s-directory snapshot. PostgreSQL
	// deliberately lives outside that directory, so proceeding would advertise
	// a rollback guarantee that cannot restore the control-plane database.
	if install.DatabaseEngine(resolved) == "postgres" && !coordinatedEmbedded {
		return nil, checks, fmt.Errorf("upgrade: PostgreSQL recovery-set backup is not yet implemented; refusing upgrade because legacy rollback would omit the control-plane database")
	}
	k3sBinarySrc := resolved.K3sBinaryPath

	// Legacy upgrades require a full K3s-directory recovery set. The
	// coordinated embedded-etcd path deliberately does not stop K3s or copy
	// its live data; it first creates and verifies a PostgreSQL logical
	// checkpoint, then relies on Helm rollback for workload changes.
	backupDir := ""
	if !coordinatedEmbedded {
		backupManifest, backupChecks, backupErr := backup.Create(ctx, o.K3s, opts.K3sUnitName, opts.K3sDataDir, opts.BackupRoot, installed.InstalledVersion, metadataBundlesDir, installed.Components.MetadataVersion, installed.Components.MetadataDigest)
		checks = append(checks, backupChecks...)
		if backupErr != nil {
			return nil, checks, fmt.Errorf("upgrade: pre-upgrade backup failed: %w", backupErr)
		}
		backupDir = filepath.Join(opts.BackupRoot, backupManifest.BackupID)
		verifyChecks, verifyErr := backup.Verify(backupDir)
		checks = append(checks, verifyChecks...)
		if verifyErr != nil {
			return nil, checks, fmt.Errorf("upgrade: pre-upgrade backup failed integrity verification: %w", verifyErr)
		}
	} else if install.DatabaseEngine(resolved) == "postgres" {
		checkpointDir := filepath.Join(opts.BackupRoot, "coordinated-upgrade", opts.TransactionID)
		if err := os.MkdirAll(checkpointDir, 0o700); err != nil {
			return nil, checks, fmt.Errorf("upgrade: create PostgreSQL checkpoint directory: %w", err)
		}
		dumpPath := filepath.Join(checkpointDir, "database.dump")
		exporter := recoveryset.KubernetesPostgresExporter{RequiredMiniAppDatabases: recoveryset.MiniAppDatabases(installed.Components.MiniApps), Kubeconfig: opts.KubeconfigPath, Namespace: "ace-infra", StatefulSet: "platform-postgres", CNPG: cnpg != nil, Image: resolved.PostgresImageReference}
		database, exportErr := exporter.Export(ctx, dumpPath)
		if exportErr != nil {
			return nil, checks, fmt.Errorf("upgrade: PostgreSQL checkpoint failed: %w", exportErr)
		}
		if verifyErr := exporter.VerifyRestore(ctx, database); verifyErr != nil {
			return nil, checks, fmt.Errorf("upgrade: PostgreSQL checkpoint failed restore verification: %w", verifyErr)
		}
		manifest := recoveryset.Manifest{Format: recoveryset.Format, ID: opts.TransactionID, CreatedAt: time.Now().UTC(), PlatformVersion: installed.InstalledVersion, Database: recoveryset.DatabaseArtifact{Engine: database.Engine, Format: database.Format, Path: "database.dump", SHA256: database.SHA256}}
		if err := recoveryset.Save(checkpointDir, manifest); err != nil {
			return nil, checks, fmt.Errorf("upgrade: save PostgreSQL checkpoint manifest: %w", err)
		}
		if err := recoveryset.VerifyFiles(checkpointDir, manifest); err != nil {
			return nil, checks, fmt.Errorf("upgrade: verify PostgreSQL checkpoint files: %w", err)
		}
		checks = append(checks, evidence.Check{ID: "upgrade-postgres-checkpoint", Category: "backup-restore", Status: evidence.StatusPass, Message: "verified PostgreSQL logical checkpoint created before coordinated workload upgrade", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	failUpgrade := func(primary error, cleanup func() []evidence.Check) ([]evidence.Check, error) {
		if migration != nil {
			return nil, fmt.Errorf("%w (HA migration journal preserved; rerun the same deployment policy to resume)", primary)
		}
		if geoSwitchAttempted || channelSwitchAttempted || automationSwitchAttempted {
			return nil, fmt.Errorf("%w (durable application cutover preserved; rerun the same deployment policy to resume)", primary)
		}
		if opts.PreserveFailedState {
			return nil, fmt.Errorf("%w (failed state preserved due to --preserve-failed-state)", primary)
		}
		if coordinatedEmbedded {
			return cleanup(), fmt.Errorf("%w (Helm rollback attempted; K3s and persistent data were not reset)", primary)
		}
		return cleanup(), fmt.Errorf("%w (rolled back to pre-upgrade backup)", primary)
	}

	binaryReverted := false
	restoreHostDNSOnRollback := false
	var hostPackagesRollback func() error
	var hostAgentRollback func() error
	var cloudflaredRollback func() error
	var channelRuntimeRollback func() error
	channelRuntimeChanged := false
	legacyMessageBrokerRemoved := false
	rollback := func() []evidence.Check {
		var rc []evidence.Check
		var rollbackErrs []error
		if binaryReverted {
			for _, path := range []string{opts.K3sBinaryDestPath, opts.K3sConfigPath, opts.K3sUnitPath} {
				if err := revertFile(path); err != nil {
					rollbackErrs = append(rollbackErrs, err)
				}
			}
		}
		if restoreHostDNSOnRollback && o.RestoreHostDNS != nil {
			if err := o.RestoreHostDNS(); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if hostPackagesRollback != nil {
			if err := hostPackagesRollback(); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if hostAgentRollback != nil {
			if err := hostAgentRollback(); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if cloudflaredRollback != nil {
			if err := cloudflaredRollback(); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if channelRuntimeRollback != nil {
			if err := channelRuntimeRollback(); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if !coordinatedEmbedded {
			restoreChecks, restoreErr := backup.Restore(ctx, o.K3s, opts.K3sUnitName, backupDir, opts.K3sDataDir, metadataBundlesDir)
			rc = append(rc, restoreChecks...)
			if restoreErr != nil {
				rollbackErrs = append(rollbackErrs, restoreErr)
			}
		}
		if len(rollbackErrs) > 0 {
			rc = append(rc, evidence.Check{
				ID: "upgrade-rollback", Category: "backup-restore", Status: evidence.StatusFail,
				Message: errors.Join(rollbackErrs...).Error(), Timestamp: time.Now().UTC(),
				Idempotent: true, SecretsRedacted: true,
			})
		}
		return rc
	}

	importer := &images.Importer{Run: o.ImagesRun, Namespace: "k8s.io"}
	imgs := resolved.FilterOCIImages(resolved.OCIImages)
	if opts.ApplicationOnly {
		imgs = resolved.FilterApplicationOCIImages(imgs)
	} else {
		imgs = append(append([]images.Image{}, resolved.K3sImages...), imgs...)
	}
	preloadResult, err := importer.PreloadAll(ctx, imgs)
	checks = append(checks, preloadResult.Checks...)
	if err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}

	if !opts.ApplicationOnly {
		k3sVersionChanged := resolved.Compatibility.K3sVersion != installed.Components.K3sVersion
		binaryCheck := evidence.Check{ID: "upgrade-k3s-binary", Category: "k3s", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
		if k3sVersionChanged {
			snapPaths := []string{opts.K3sBinaryDestPath, opts.K3sConfigPath, opts.K3sUnitPath}
			if p := strings.TrimSpace(opts.K3sRegistriesPath); p != "" {
				if _, err := os.Stat(p); err == nil {
					snapPaths = append(snapPaths, p)
				}
			}
			for _, path := range snapPaths {
				if err := snapshotFile(path); err != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: preserve current k3s files: %w", err), func() []evidence.Check {
						_ = importer.Rollback(ctx, preloadResult.NewlyImported)
						return rollback()
					})
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
			}
			binaryReverted = true

			steps := []struct {
				name string
				run  func() error
			}{
				{"stop", func() error { return o.K3s.Stop(opts.K3sUnitName) }},
				{"write config", func() error {
					return o.K3s.WriteConfig(opts.K3sConfigPath, k3s.Config{NodeName: opts.NodeName, DataDir: opts.K3sDataDir, TLSSANs: tlsSANs})
				}},
				{"write registries", func() error { return writeImagePullRegistries(o.K3s, opts) }},
				{"write unit", func() error {
					return o.K3s.WriteUnit(opts.K3sUnitPath, k3s.UnitConfig{BinaryPath: opts.K3sBinaryDestPath, ConfigPath: opts.K3sConfigPath})
				}},
				{"install binary", func() error { return o.K3s.InstallBinary(k3sBinarySrc, opts.K3sBinaryDestPath) }},
				{"start", func() error { return o.K3s.EnableAndStart(opts.K3sUnitName) }},
			}
			for _, step := range steps {
				if err := step.run(); err != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %s k3s: %w", step.name, err), func() []evidence.Check {
						_ = importer.Rollback(ctx, preloadResult.NewlyImported)
						return rollback()
					})
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
			}
			binaryCheck.Status = evidence.StatusPass
			binaryCheck.Message = fmt.Sprintf("k3s upgraded from %s to %s", installed.Components.K3sVersion, resolved.Compatibility.K3sVersion)
		} else {
			binaryCheck.Status = evidence.StatusPass
			binaryCheck.Message = "k3s version unchanged; binary not replaced"
			if err := writeImagePullRegistries(o.K3s, opts); err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
					_ = importer.Rollback(ctx, preloadResult.NewlyImported)
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			if strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
				if err := o.K3s.Restart(opts.K3sUnitName); err != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: restart k3s after registries.yaml: %w", err), func() []evidence.Check {
						_ = importer.Rollback(ctx, preloadResult.NewlyImported)
						return rollback()
					})
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
				checks = append(checks, evidence.Check{
					ID: "k3s-registries-restart", Category: "k3s", Status: evidence.StatusPass,
					Message: "k3s restarted to load image-pull registries.yaml", Timestamp: time.Now().UTC(),
					Idempotent: true, SecretsRedacted: true,
				})
			}
		}
		checks = append(checks, binaryCheck)
		{
			if resolved.HostPackagesRootDir == "" {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: foundation mDNS requires host-packages"), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			installHostPackages := o.InstallHostPackages
			if installHostPackages == nil {
				installHostPackages = func(hostpackages.InstallSpec) (func() error, error) {
					return func() error { return nil }, nil
				}
			}
			serviceName := ""
			if targetLANDiscovery {
				serviceName = hostpackages.MDNSServiceName
			}
			hostPackagesRollback, err = installHostPackages(hostpackages.InstallSpec{
				RootDir: resolved.HostPackagesRootDir, OS: facts.OS, OSVersion: facts.OSVersion, Arch: facts.Arch,
				ServiceName: serviceName,
			})
			if err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: install host packages: %w", err), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			checks = append(checks, evidence.Check{
				ID: "host-packages-installed", Category: "host", Status: evidence.StatusPass,
				Message:   fmt.Sprintf("installed offline host packages from %s for foundation mDNS; Wi-Fi services remain off until enabled via host APIs", resolved.HostPackagesRootDir),
				Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
		}
	} else {
		checks = append(checks, evidence.Check{
			ID: "upgrade-application-only", Category: "chart", Status: evidence.StatusPass,
			Message:   "application-only refresh includes application Deployments in ace-control, ace-core, ace-apps, and enabled ace-apps-mini and ace-app-geo",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	var preparedReleases []helm.PreparedRelease
	cleanupPrepared := func() error {
		var cleanupErrs []error
		for i := len(preparedReleases) - 1; i >= 0; i-- {
			if err := preparedReleases[i].Cleanup(); err != nil {
				cleanupErrs = append(cleanupErrs, err)
			}
		}
		return errors.Join(cleanupErrs...)
	}
	prepareRelease := func(rel helm.ChartRelease) error {
		prepared, prepareErr := helm.EnsureReleasePrereqs(ctx, o.HelmRun, opts.KubeconfigPath, rel)
		checks = append(checks, prepared.Checks...)
		if prepareErr != nil {
			return prepareErr
		}
		preparedReleases = append(preparedReleases, prepared)
		return nil
	}
	if opts.ApplicationOnly {
		if err := prepareRelease(aceAppCoreRelease); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	} else {
		for _, release := range []helm.ChartRelease{aceInfraRelease, aceSystemRelease, aceAppCoreRelease, aceAppsRelease} {
			if err := prepareRelease(release); err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare %s: %w", release.Name, err), func() []evidence.Check {
					_ = cleanupPrepared()
					_ = importer.Rollback(ctx, preloadResult.NewlyImported)
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
	}

	if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, nil); err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare apps namespace %s: %w", productconfig.ControlPlaneAppsNamespace, err), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}

	// Keep the shared application prerequisites namespace present before the
	// chart upgrade renders any application workloads. The fresh-install path
	// applies the dedicated ace-core release between ace-infra/ace-control
	// and ace-apps; upgrades preserve that namespace boundary.
	if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ApplicationCoreNamespace, helm.RestrictedNamespaceLabels()); err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare application-core namespace %s: %w", productconfig.ApplicationCoreNamespace, err), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	var keysReplica helm.PreparedRelease
	if resolved.AutomationsEnabled {
		var keysReplicaErr error
		keysReplica, keysReplicaErr = helm.EnsureKeysSecretReplica(ctx, o.HelmRun, opts.KubeconfigPath,
			opts.ChartNamespace, productconfig.ControlPlaneAppsNamespace, "appliance-keys")
		checks = append(checks, keysReplica.Checks...)
		if keysReplicaErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", keysReplicaErr), func() []evidence.Check {
				_ = keysReplica.Cleanup()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}

	if resolved.ApplicationIdentityEnabled {
		identitySecret, identityErr := helm.EnsureApplicationIdentitySecret(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "application-identity-secrets")
		checks = append(checks, identitySecret.Checks...)
		if identityErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", identityErr), func() []evidence.Check {
				_ = identitySecret.Cleanup()
				_ = keysReplica.Cleanup()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	if resolved.ApplicationAuthEnabled {
		var authSecret helm.PreparedRelease
		var authErr error
		if resolved.ApplicationIdentityEnabled {
			authSecret, authErr = helm.EnsureApplicationAuthSecretReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "application-identity-secrets", productconfig.ApplicationCoreNamespace, "auth-service-secrets")
		} else {
			authSecret, authErr = helm.EnsureApplicationIdentitySecret(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ApplicationCoreNamespace, "auth-service-secrets")
		}
		checks = append(checks, authSecret.Checks...)
		if authErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", authErr), func() []evidence.Check {
				_ = authSecret.Cleanup()
				return nil
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	if resolved.ChannelIntegrationsEnabled {
		var runtimeSecret helm.PreparedRelease
		var runtimeErr error
		if strings.TrimSpace(opts.ChannelIntegrationRuntimePath) != "" {
			runtimeSecret, runtimeErr = helm.EnsureSecretFromFile(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.ControlPlaneAppsNamespace, "channel-integration-runtime", "runtime.json", opts.ChannelIntegrationRuntimePath)
		} else {
			runtimeSecret, runtimeErr = helm.EnsureSecretPresent(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.ControlPlaneAppsNamespace, "channel-integration-runtime", "runtime.json")
		}
		checks = append(checks, runtimeSecret.Checks...)
		if runtimeErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: channel-integrations runtime Secret: %w", runtimeErr), func() []evidence.Check {
				_ = runtimeSecret.Cleanup()
				_ = keysReplica.Cleanup()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		channelRuntimeRollback = runtimeSecret.Cleanup
		channelRuntimeChanged = runtimeSecret.Changed
	}
	if !opts.ApplicationOnly && strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
		if err := productconfig.InjectImagePullSecrets(preparedValuesPath, productconfig.ImagePullSecretName); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: inject image-pull secrets into values: %w", err), func() []evidence.Check {
				_ = keysReplica.Cleanup()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		for _, valuesPath := range []string{aceInfraValuesPath, aceSystemValuesPath, aceAppCoreValuesPath, aceAppsValuesPath, dnsSupportValuesPath, registryValuesPath, dnsValuesPath, inferenceValuesPath} {
			if strings.TrimSpace(valuesPath) == "" {
				continue
			}
			if err := productconfig.InjectImagePullSecrets(valuesPath, productconfig.ImagePullSecretName); err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: inject image-pull secrets into %s: %w", valuesPath, err), func() []evidence.Check {
					_ = keysReplica.Cleanup()
					_ = importer.Rollback(ctx, preloadResult.NewlyImported)
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		imagePullSecrets, imagePullErr := helm.EnsureImagePullSecrets(ctx, o.HelmRun, opts.KubeconfigPath, opts.ImagePullRegistry,
			productconfig.ProductNamespacesForImagePullPreflight(opts.ChartNamespace)...)
		checks = append(checks, imagePullSecrets.Checks...)
		if imagePullErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", imagePullErr), func() []evidence.Check {
				_ = imagePullSecrets.Cleanup()
				_ = keysReplica.Cleanup()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}

	appsTLSNamespace := ""
	if resolved.ChannelIntegrationsEnabled || resolved.CommerceEnabled || resolved.ProviderManagementEnabled || resolved.ApplicationIdentityEnabled || resolved.ApplicationAuthEnabled {
		appsTLSNamespace = productconfig.ControlPlaneAppsNamespace
	}
	miniAppsTLSNamespace := ""
	if len(resolved.MiniApps.Apps) > 0 {
		miniAppsTLSNamespace = productconfig.MiniAppsNamespace
	}
	ingressTLSExtraSANs := append([]string(nil), tlsSANs...)
	if tlsTermination == "traefik" {
		ingressTLSExtraSANs = append(ingressTLSExtraSANs, origins.TLSHosts()...)
	}
	tlsPrepared, tlsErr := helm.EnsureApplianceTLSSecrets(ctx, o.HelmRun, opts.KubeconfigPath, helm.ApplianceTLSOptions{
		ControlNamespace:  opts.ChartNamespace,
		AppsNamespace:     appsTLSNamespace,
		MiniAppsNamespace: miniAppsTLSNamespace,
		ArtifactNamespace: registryNamespace,
		IncludeArtifacts:  targetArtifact,
		FQDN:              identity.FQDN,
		NodeIPv4:          nodeIPv4,
		ExtraSANs:         ingressTLSExtraSANs,
		TLSSecretName:     opts.TLSSecretName,
		CertificatePath:   opts.TLSCertificatePath,
		KeyPath:           opts.TLSKeyPath,
	})
	checks = append(checks, tlsPrepared.Checks...)
	if tlsErr != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", tlsErr), func() []evidence.Check {
			_ = tlsPrepared.Cleanup()
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}

	readinessChecks, err := helm.EnsureClusterBaseline(ctx, o.HelmRun, opts.KubeconfigPath, preparedValuesPath)
	checks = append(checks, readinessChecks...)
	if err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	if !opts.ApplicationOnly {
		dnsChecks, dnsErr := install.EnsureInventoryCoreDNS(ctx, o.HelmRun, opts.KubeconfigPath, embeddedInventory)
		checks = append(checks, dnsChecks...)
		if dnsErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", dnsErr), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	if !opts.ApplicationOnly && resolved.InferenceEnabled {
		if err := cluster.LabelInferenceNode(ctx, o.HelmRun, opts.KubeconfigPath, opts.NodeName); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	// Upgrade is also the migration point for receipts written before node UID
	// inventory existed. Refresh from the live API rather than carrying a node
	// name forward as durable cluster identity.
	controlPlaneNodeUID, err := cluster.NodeUID(ctx, o.HelmRun, opts.KubeconfigPath, opts.NodeName)
	if err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	if !opts.ApplicationOnly && resolved.InferenceEnabled && productconfig.HostNVIDIAAvailable() {
		if err := nvidia.EnsureK3sRuntime(ctx, o.HelmRun, opts.KubeconfigPath, nvidia.DefaultContainerdConfig, opts.K3sUnitName, o.K3s.Restart); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: configure NVIDIA runtime for K3s: %w", err), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		if err := importer.WaitReady(ctx, 60*time.Second, time.Second); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: containerd not ready after NVIDIA runtime configure: %w", err), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		checks = append(checks, evidence.Check{
			ID: "nvidia-k3s-runtime", Category: "inference", Status: evidence.StatusPass,
			Message:   "configured NVIDIA container runtime for K3s and applied RuntimeClass nvidia",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	if !opts.ApplicationOnly {
		traefikLBCheck, traefikLBErr := helm.EnsureTraefikManagementExternalIPs(ctx, o.HelmRun, opts.KubeconfigPath, hostdns.ManagementIngressIPv4s(opts.Deployment.LANIngressVIP(), opts.TLSSANs...)...)
		checks = append(checks, traefikLBCheck)
		if traefikLBErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", traefikLBErr), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}

	traefikTimeoutCheck, traefikTimeoutErr := helm.EnsureTraefikTransferTimeouts(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityPlaintextHTTP, resolved.ProfileCatalog), helm.TraefikPlacement{BootstrapNode: opts.NodeName, Nodes: embeddedInventory.NodeNames(), Replicas: opts.Deployment.IngressReplicas(len(embeddedInventory.Nodes)), VerifySingleton: len(embeddedInventory.Nodes) > 0 && (installed.Deployment.IngressReplicas(len(embeddedInventory.Nodes)) > 1 || (opts.Deployment != nil && opts.Deployment.Ingress != nil))})
	checks = append(checks, traefikTimeoutCheck)
	if traefikTimeoutErr != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", traefikTimeoutErr), func() []evidence.Check {
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	if len(embeddedInventory.Nodes) > 0 {
		if err := helm.EnsureTraefikServiceLB(ctx, o.HelmRun, opts.KubeconfigPath, embeddedInventory.NodeNames()); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		vipCheck, vipErr := helm.EnsureLANIngressVIP(ctx, o.HelmRun, opts.KubeconfigPath, helm.LANIngressVIP{
			Address: opts.Deployment.LANIngressVIP(), Interface: opts.Deployment.LANIngressInterface(), ImageReference: resolved.LANVIPImageReference, Nodes: embeddedInventory.NodeNames(),
		})
		checks = append(checks, vipCheck)
		if vipErr != nil {
			return nil, checks, vipErr
		}
	}
	geoPaused := false
	channelPaused := false
	// A failure before the new applications are applied may safely restore
	// the old workloads. After cutover begins, resume forward to avoid
	// accepting external side effects with a superseded storage contract.
	defer func() {
		if migration != nil {
			return
		}
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if geoPaused && !geoSwitchAttempted && liveGeo.Exists {
			_ = scaleGeoDeployment(recoveryCtx, o.HelmRun, opts.KubeconfigPath, installed.Deployment.Replicas("geo-data-api"))
		}
		if channelPaused && !channelSwitchAttempted {
			_ = scaleChannelDeployment(recoveryCtx, o.HelmRun, opts.KubeconfigPath, installed.Deployment.Replicas("channel-integration"))
		}
	}()
	if geoReturnLocal {
		if liveGeo.Exists && liveGeo.Policy.Enabled {
			geoPaused = true
			if err := scaleGeoDeployment(ctx, o.HelmRun, opts.KubeconfigPath, 0); err != nil {
				return nil, checks, err
			}
		}
		if !geoSwitchAttempted {
			if err := waitGeoQuiesced(ctx, o.HelmRun, opts.KubeconfigPath); err != nil {
				return nil, checks, err
			}
		}
		provider := recoveryset.KubernetesInfrastructure{Kubeconfig: opts.KubeconfigPath}
		empty, err := provider.ManagedGeoSnapshotsEmpty(ctx, previousGeoSnapshot)
		if err != nil {
			return nil, checks, fmt.Errorf("upgrade: verify quiesced managed Geo snapshot history: %w", err)
		}
		if !empty {
			return nil, checks, fmt.Errorf("upgrade: managed Geo snapshot history is no longer empty; retain the existing storage destination")
		}
		checks = append(checks, evidence.Check{ID: "geo-snapshots-local", Category: "storage", Status: evidence.StatusPass, Message: "verified previous managed Geo snapshot namespace is empty before restoring the local snapshot directory", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	applier := &helm.Applier{Run: o.HelmRun, Kubeconfig: opts.KubeconfigPath}
	coordinatedChart := func(rel helm.ChartRelease) helm.ChartRelease {
		if coordinatedEmbedded {
			rel.Atomic = migration == nil
			rel.Wait = true
			rel.Timeout = "15m"
		}
		if rel.Name == aceAppsRelease.Name && (geoCutover || geoReturnLocal || geoSwitchAttempted || channelCutover || automationCutover || automationSwitchAttempted) {
			// Stop pods using the new claims before rolling the chart back.
			rel.Atomic = false
		}
		return rel
	}
	applyRelease := func(rel helm.ChartRelease, label string) error {
		check, applyErr := applier.InstallOrUpgrade(ctx, coordinatedChart(rel))
		checks = append(checks, check)
		if applyErr != nil {
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, rel)...)
			return fmt.Errorf("upgrade: %s: %w", label, applyErr)
		}
		return nil
	}
	if opts.Deployment.InfrastructurePolicy() != "" {
		installer := install.NewOrchestrator()
		installer.EnsureOwnedDir = o.EnsureOwnedDir
		installer.DetectHost = o.DetectHost
		installer.K3s = o.K3s
		if err := installer.PrepareInfrastructureUpgradeNode(ctx, opts.Deployment, filepath.Join(filepath.Dir(opts.InstalledStatePath), "cluster-bootstrap-state.json"), opts.K3sUnitPath); err != nil {
			return nil, checks, err
		}
	}
	if needsMigration {
		if migration == nil {
			migration, err = beginHAMigration(ctx, o.HelmRun, opts, installed)
			if err != nil {
				return nil, checks, err
			}
		}
		if err := migration.prepareBackup(ctx, o.HelmRun, opts, installed, resolved, preparedValuesPath); err != nil {
			return nil, checks, fmt.Errorf("HA migration backup: %w", err)
		}
		checks = append(checks, evidence.Check{ID: "ha-migration-backup", Category: "backup-restore", Status: evidence.StatusPass, Message: "verified logical PostgreSQL, S3 and JetStream recovery set retained", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		if err := migration.removeLegacyBroker(ctx, o.HelmRun, opts.KubeconfigPath); err != nil {
			return nil, checks, err
		}
	}
	if !opts.ApplicationOnly {
		if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, helm.RestrictedNamespaceLabels()); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare infrastructure namespace: %w", err), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		if cnpg != nil {
			operatorRelease, cleanupOperatorValues, operatorErr := install.CNPGOperatorRelease(cnpg)
			if operatorErr != nil {
				rollbackChecks, failErr := failUpgrade(operatorErr, rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			defer cleanupOperatorValues()
			if err := applyRelease(operatorRelease, "CNPG operator"); err != nil {
				rollbackChecks, failErr := failUpgrade(err, rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			operatorChecks, operatorErr := install.WaitCNPGOperator(ctx, o.HelmRun, opts.KubeconfigPath, cnpg.Inventory)
			checks = append(checks, operatorChecks...)
			if operatorErr != nil {
				rollbackChecks, failErr := failUpgrade(operatorErr, rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if err := install.PrepareInfrastructureStorage(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory); err != nil {
			rollbackChecks, failErr := failUpgrade(err, rollback)
			return nil, append(checks, rollbackChecks...), failErr
		}
		if err := applyRelease(aceInfraRelease, "ace-infra release"); err != nil {
			rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
				_ = cleanupPrepared()
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		if resolved.MessageBrokerChartPath != "" {
			broker, cleanup, err := install.BrokerRelease(resolved, opts.Deployment, embeddedInventory, preparedValuesPath)
			if err != nil {
				rollbackChecks, failErr := failUpgrade(err, rollback)
				return nil, append(checks, rollbackChecks...), failErr
			}
			defer cleanup()
			if err := applyRelease(broker, "message broker"); err != nil {
				rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		ready, waitErr := install.WaitBlobProvider(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory)
		checks = append(checks, ready)
		if waitErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for blob storage: %w", waitErr), func() []evidence.Check {
				_ = cleanupPrepared()
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		if resolved.PostgresImageReference != "" {
			ready, waitErr = install.WaitPostgresProvider(ctx, o.HelmRun, opts.KubeconfigPath, resolved, cnpg)
			checks = append(checks, ready)
			if waitErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for PostgreSQL: %w", waitErr), func() []evidence.Check {
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			if replica, replicaErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.InfrastructureNamespace, opts.ChartNamespace, "controlplane-database-connection"); replicaErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", replicaErr), func() []evidence.Check {
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, replica.Checks...)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			} else {
				checks = append(checks, replica.Checks...)
			}
		}
		if resolved.MessageBrokerChartPath != "" {
			ready, waitErr = install.WaitBrokerProvider(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory)
			checks = append(checks, ready)
			if waitErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for message broker: %w", waitErr), func() []evidence.Check {
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if migration != nil {
			if err := migration.restoreProviders(ctx, opts.KubeconfigPath, opts.Deployment.MessagingReplicas(len(embeddedInventory.Nodes))); err != nil {
				return nil, checks, err
			}
			checks = append(checks, evidence.Check{ID: "ha-migration-restored", Category: "backup-restore", Status: evidence.StatusPass, Message: "clustered provider data restored and verified before application rollout", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		}
		blobReplica, blobReplicaErr := helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath,
			productconfig.InfrastructureNamespace, opts.ChartNamespace, "blob-storage-credentials")
		checks = append(checks, blobReplica.Checks...)
		if blobReplicaErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", blobReplicaErr), func() []evidence.Check {
				_ = cleanupPrepared()
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		// The remaining database connection replicas depend on the credentials
		// rendered by ace-infra. Keep them after the infrastructure release has
		// been applied and its PostgreSQL workload is ready, matching install's
		// dependency order and allowing upgrades to repair missing source Secrets.
		if resolved.PostgresImageReference != "" && (resolved.ApplicationAuthEnabled || resolved.ApplicationIdentityEnabled || resolved.CommerceEnabled || resolved.ProviderManagementEnabled) {
			databaseCoreReplica, databaseCoreErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.InfrastructureNamespace, productconfig.ApplicationCoreNamespace, "controlplane-database-connection")
			checks = append(checks, databaseCoreReplica.Checks...)
			if databaseCoreErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", databaseCoreErr), func() []evidence.Check {
					_ = databaseCoreReplica.Cleanup()
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if resolved.ProviderManagementEnabled {
			providerDatabaseReplica, providerDatabaseErr := helm.EnsureProviderDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "provider-database-connection")
			checks = append(checks, providerDatabaseReplica.Checks...)
			if providerDatabaseErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", providerDatabaseErr), func() []evidence.Check {
					_ = providerDatabaseReplica.Cleanup()
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if resolved.CommerceEnabled || resolved.ProviderManagementEnabled {
			offeringDatabaseReplica, offeringDatabaseErr := helm.EnsureOfferingDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "offering-database-connection")
			checks = append(checks, offeringDatabaseReplica.Checks...)
			if offeringDatabaseErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", offeringDatabaseErr), func() []evidence.Check {
					_ = offeringDatabaseReplica.Cleanup()
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if (resolved.CommerceEnabled || resolved.ProviderManagementEnabled || resolved.ApplicationIdentityEnabled || resolved.ApplicationAuthEnabled) && resolved.PostgresImageReference != "" {
			dbReplica, dbReplicaErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "controlplane-database-connection")
			checks = append(checks, dbReplica.Checks...)
			if dbReplicaErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", dbReplicaErr), func() []evidence.Check {
					_ = dbReplica.Cleanup()
					_ = cleanupPrepared()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
	}
	logIncludeArtifact, logIncludeFiles, logIncludeDNS, logIncludeInference, logIncludeHost := targetArtifact, targetFiles, targetDNS, targetInference, resolved.HostEnabled
	if opts.ApplicationOnly {
		logIncludeArtifact, logIncludeFiles, logIncludeDNS, logIncludeInference = false, false, false, false
	}
	ownedDirs := hostdirs.ServiceLogDirs(logIncludeArtifact, logIncludeFiles, logIncludeDNS, logIncludeInference, logIncludeHost, true, resolved.GeoEnabled)
	ownedDirs = append(ownedDirs, hostdirs.ApplicationLogDirs(resolved.OfferingEnabled(), resolved.ProviderManagementEnabled)...)
	ownedDirs = append(ownedDirs, hostdirs.GeoSnapshotDirs(resolved.GeoEnabled)...)
	ownedDirs = append(ownedDirs, resolved.MiniAppLogDirs()...)
	for _, dir := range ownedDirs {
		if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare owned directory %s: %w", dir.Path, err), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		checks = append(checks, evidence.Check{
			ID: dir.CheckID, Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", dir.Path, dir.UID, dir.GID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	fileIncludeArtifact, fileIncludeFiles, fileIncludeDNS, fileIncludeInference, fileIncludeHost := targetArtifact, targetFiles, targetDNS, targetInference, resolved.HostEnabled
	if opts.ApplicationOnly {
		fileIncludeArtifact, fileIncludeFiles, fileIncludeDNS, fileIncludeInference = false, false, false, false
	}
	for _, file := range hostdirs.ServiceLogFiles(fileIncludeArtifact, fileIncludeFiles, fileIncludeDNS, fileIncludeInference, fileIncludeHost) {
		if o.EnsureOwnedFile == nil {
			continue
		}
		if err := o.EnsureOwnedFile(file.Path, file.UID, file.GID, file.Mode); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare service log file %s: %w", file.Path, err), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		checks = append(checks, evidence.Check{
			ID: file.CheckID, Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d mode %04o", file.Path, file.UID, file.GID, file.Mode.Perm()),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	if !opts.ApplicationOnly || resolved.HostEnabled {
		{
			installHostAgent := o.InstallHostAgent
			if installHostAgent == nil {
				installHostAgent = func(hostagent.InstallSpec) (func() error, error) {
					return func() error { return nil }, nil
				}
			}
			hostAgentRollback, err = installHostAgent(hostagent.InstallSpec{
				SourceBinaryPath: resolved.HostAgentBinaryPath,
				BinaryDestPath:   opts.HostAgentBinaryDestPath,
				UnitPath:         opts.HostAgentUnitPath,
				UnitName:         opts.HostAgentUnitName,
				SocketPath:       opts.HostAgentSocketPath,
				LogPath:          opts.HostAgentLogPath,
			})
			if err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: install host agent: %w", err), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			checks = append(checks, evidence.Check{
				ID: "host-agent-installed", Category: "host", Status: evidence.StatusPass,
				Message:   fmt.Sprintf("host agent installed at %s and running via %s", opts.HostAgentBinaryDestPath, opts.HostAgentUnitName),
				Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
			if !opts.ApplicationOnly && targetLANDiscovery {
				enableMDNS := o.EnsureMDNSEnabled
				if enableMDNS == nil {
					enableMDNS = hostagent.EnsureMDNSEnabled
				}
				if err := enableMDNS(ctx, opts.HostAgentSocketPath, identity.Name); err != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: enable lan-discovery mDNS: %w", err), rollback)
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
				checks = append(checks, evidence.Check{
					ID: "host-mdns-enabled", Category: "host", Status: evidence.StatusPass,
					Message:   "lan-discovery mDNS enabled for appliance discovery",
					Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
				})
			} else if !opts.ApplicationOnly {
				disableMDNS := o.EnsureMDNSDisabled
				if disableMDNS == nil {
					disableMDNS = hostagent.EnsureMDNSDisabled
				}
				if err := disableMDNS(ctx, opts.HostAgentSocketPath); err != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: disable lan-discovery mDNS: %w", err), rollback)
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
				checks = append(checks, evidence.Check{
					ID: "host-mdns-disabled", Category: "host", Status: evidence.StatusPass,
					Message:   "lan-discovery capability is not enabled; host mDNS disabled",
					Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
				})
			}
			// Wi-Fi AP apply is deferred until after appliance-dns (when the landns
			// capability is on the profile) so CoreDNS owns host :53 first and the
			// AP bind-probe falls back to DHCP-only DNS mode for manage.ap.
		}
	}
	if !opts.ApplicationOnly || strings.TrimSpace(opts.CloudflaredTunnelTokenPath) != "" {
		if strings.TrimSpace(opts.CloudflaredTunnelTokenPath) != "" {
			if !resolved.ChannelIntegrationsEnabled && !resolved.ApplicationIdentityEnabled && !resolved.ApplicationAuthEnabled {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: Cloudflare Tunnel connector requires an application-facing capability"), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			if strings.TrimSpace(resolved.CloudflaredBinaryPath) == "" {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: local Cloudflare Tunnel requested but the signed bundle has no cloudflared binary"), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			installCloudflared := o.InstallCloudflared
			if installCloudflared == nil {
				installCloudflared = func(cloudflared.InstallSpec) (func() error, error) { return func() error { return nil }, nil }
			}
			ingressReplicas := opts.Deployment.IngressReplicas(len(embeddedInventory.Nodes))
			cloudflaredRollback, err = installCloudflared(cloudflared.InstallSpec{
				NodeName:         opts.NodeName,
				SourceBinaryPath: resolved.CloudflaredBinaryPath,
				BinaryDestPath:   opts.CloudflaredBinaryDestPath,
				UnitPath:         opts.CloudflaredUnitPath,
				UnitName:         opts.CloudflaredUnitName,
				TokenSourcePath:  opts.CloudflaredTunnelTokenPath,
				TokenDestPath:    opts.CloudflaredTokenDestPath,
				DeferReadiness:   ingressReplicas > 1 && ingressReplicas < len(embeddedInventory.Nodes),
			})
			if err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: install Cloudflare Tunnel connector: %w", err), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			checks = append(checks, evidence.Check{ID: "cloudflared-installed", Category: "host", Status: evidence.StatusPass, Message: "local Cloudflare Tunnel connector installed with a release-owned localhost origin redirect to a ready local Traefik endpoint; tunnel token remains redacted", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		}
	}
	if (opts.GeoSnapshot.Enabled || strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != "") && !resolved.GeoEnabled {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: Geo snapshot configuration requires the application-core Geo capabilities"), rollback)
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	if resolved.GeoEnabled {
		if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, helm.PrivilegedNamespaceLabels()); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare Geo namespace: %w", err), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		geoReplica, geoReplicaErr := helm.EnsureGeoDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.GeoNamespace, "geo-database-connection")
		checks = append(checks, geoReplica.Checks...)
		if geoReplicaErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", geoReplicaErr), func() []evidence.Check {
				_ = geoReplica.Cleanup()
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		if resolved.ApplicationIdentityEnabled {
			identitySyncReplica, identitySyncErr := helm.EnsureApplicationIdentitySyncKeyReplica(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.ControlPlaneAppsNamespace, "application-identity-secrets", productconfig.GeoNamespace, "application-identity-sync")
			checks = append(checks, identitySyncReplica.Checks...)
			if identitySyncErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", identitySyncErr), func() []evidence.Check {
					_ = identitySyncReplica.Cleanup()
					_ = geoReplica.Cleanup()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
	}
	if resolved.GeoEnabled || opts.GeoSnapshot.Enabled || strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != "" {
		if err := helm.EnsureHelmNamespaceOwnership(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, rolloutsets.AceAppsReleaseName, opts.ChartNamespace); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare Geo namespace ownership: %w", err), rollback)
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	if opts.GeoSnapshot.Enabled || strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != "" {
		var snapshotSecret helm.PreparedRelease
		var snapshotErr error
		if opts.GeoSnapshot.Managed {
			snapshotSecret, snapshotErr = helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.GeoNamespace, opts.GeoSnapshot.CredentialsSecret)
		} else if strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != "" {
			snapshotSecret, snapshotErr = helm.EnsureGeoSnapshotCredentialsFromFile(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, opts.GeoSnapshot.CredentialsSecret, opts.GeoSnapshotCredentialsPath)
		} else {
			snapshotSecret, snapshotErr = helm.EnsureSecretPresent(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, opts.GeoSnapshot.CredentialsSecret, "accessKey")
		}
		checks = append(checks, snapshotSecret.Checks...)
		if snapshotErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: Geo snapshot credentials: %w", snapshotErr), func() []evidence.Check {
				_ = snapshotSecret.Cleanup()
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		// The target Secret is required when a pod later restarts or moves.
		// Retain it after the successful upgrade and on a resumable cutover.
	}
	if resolved.AutomationsEnabled && resolved.PostgresImageReference != "" {
		for _, replica := range []func() (helm.PreparedRelease, error){
			func() (helm.PreparedRelease, error) {
				return helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "controlplane-database-connection")
			},
			func() (helm.PreparedRelease, error) {
				return helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "blob-storage-credentials")
			},
		} {
			result, err := replica()
			checks = append(checks, result.Checks...)
			if err != nil {
				return nil, checks, err
			}
		}
	}
	if automationCutover {
		// From quiescence onward a retry must resume with the new state.
		automationSwitchAttempted = true
		image, err := install.SignedControlPlaneImage(resolved, preparedValuesPath)
		if err != nil {
			return nil, checks, err
		}
		if err := migrateAutomationState(ctx, o.HelmRun, opts.KubeconfigPath, image); err != nil {
			return nil, checks, err
		}
		checks = append(checks, evidence.Check{ID: "automation-runtime-shared-state", Category: "storage", Status: evidence.StatusPass, Message: "legacy automation database and completed results preserved in shared storage", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	if geoCutover {
		if liveGeo.Exists {
			geoPaused = true
			if err := scaleGeoDeployment(ctx, o.HelmRun, opts.KubeconfigPath, 0); err != nil {
				return nil, checks, err
			}
		}
		if err := waitGeoQuiesced(ctx, o.HelmRun, opts.KubeconfigPath); err != nil {
			return nil, checks, err
		}
		image, err := install.SignedControlPlaneImage(resolved, preparedValuesPath)
		if err != nil {
			return nil, checks, err
		}
		nodes := embeddedInventory.NodeNames()
		if len(nodes) == 0 {
			nodes = []string{opts.NodeName}
		}
		if err := recoveryset.MigrateGeoSnapshots(ctx, o.HelmRun, opts.KubeconfigPath, image, nodes, opts.GeoSnapshot); err != nil {
			return nil, checks, err
		}
		checks = append(checks, evidence.Check{ID: "geo-snapshots-shared", Category: "storage", Status: evidence.StatusPass, Message: "verified local Geo snapshots copied to the configured shared provider", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	if channelCutover {
		channelPaused = true
		if err := scaleChannelDeployment(ctx, o.HelmRun, opts.KubeconfigPath, 0); err != nil {
			return nil, checks, err
		}
		if err := waitChannelQuiesced(ctx, o.HelmRun, opts.KubeconfigPath); err != nil {
			return nil, checks, err
		}
	}
	rollbackApplicationReleases := func() {
		// Once the legacy broker has been removed, rolling application releases
		// back to their old ace-control broker endpoint would create a second
		// outage. Leave the coordinated application topology in place; the next
		// idempotent run will reconcile any later failed optional step.
		if migration != nil || legacyMessageBrokerRemoved || geoSwitchAttempted || channelSwitchAttempted || automationSwitchAttempted {
			return
		}
		_ = applier.RollbackInNamespace(ctx, aceAppsRelease.Name, aceAppsRelease.Namespace, false)
		for _, release := range []helm.ChartRelease{aceAppCoreRelease, aceSystemRelease} {
			_ = applier.RollbackInNamespace(ctx, release.Name, release.Namespace, false)
		}
		if !opts.ApplicationOnly {
			_ = applier.RollbackInNamespace(ctx, messageBrokerReleaseName, messageBrokerNamespace, false)
			_ = applier.RollbackInNamespace(ctx, aceInfraRelease.Name, aceInfraRelease.Namespace, false)
		}
	}
	if err := install.ProvisionMiniAppDatabases(ctx, o.HelmRun, nil, opts.KubeconfigPath, resolved.MiniApps, cnpg != nil); err != nil {
		return nil, checks, err
	}
	applicationReleases := []struct {
		release helm.ChartRelease
		label   string
	}{
		{release: aceSystemRelease, label: "ace-control application release"},
		{release: aceAppCoreRelease, label: "application core"},
		{release: aceAppsRelease, label: "application workloads"},
	}
	for _, applicationRelease := range applicationReleases {
		if applicationRelease.release.Name == aceAppsRelease.Name {
			geoSwitchAttempted = geoSwitchAttempted || geoCutover || geoReturnLocal
			channelSwitchAttempted = channelSwitchAttempted || channelCutover
		}
		if err := applyRelease(applicationRelease.release, applicationRelease.label); err != nil {
			rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
				_ = cleanupPrepared()
				rollbackApplicationReleases()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	// Explicitly reconcile the replica targets after quiescing the old
	// Deployments. A retry can encounter a new pod template with a retained
	// zero replica count from an interrupted cutover.
	if resolved.GeoEnabled && geoSwitchAttempted {
		if err := scaleGeoDeployment(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment.Replicas("geo-data-api")); err != nil {
			return nil, checks, fmt.Errorf("upgrade: resume Geo workload after shared storage cutover: %w", err)
		}
	}
	if resolved.ChannelIntegrationsEnabled && channelSwitchAttempted {
		if err := scaleChannelDeployment(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment.Replicas("channel-integration")); err != nil {
			return nil, checks, fmt.Errorf("upgrade: resume channel workload after durable journal cutover: %w", err)
		}
	}
	// Secret volumes update asynchronously, but channel-integration reads its
	// protected runtime descriptor only during process startup. A full upgrade
	// must therefore restart it when the authoritative operator file changed;
	// application-only refreshes already restart every application Deployment.
	if !opts.ApplicationOnly && channelRuntimeChanged {
		restartCheck, restartErr := helm.RestartDeployment(ctx, o.HelmRun, opts.KubeconfigPath,
			productconfig.ControlPlaneAppsNamespace, "channel-integration", "upgrade-channel-integration-runtime-restart")
		checks = append(checks, restartCheck)
		if restartErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: restart channel-integration after runtime Secret update: %w", restartErr), func() []evidence.Check {
				_ = cleanupPrepared()
				rollbackApplicationReleases()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}
	// A new signed release can retain the platform version and therefore
	// the tag-based control-plane and UI image references. Helm may see
	// identical pod templates even after the verified images were imported.
	// Complete these two rollouts before recording the new release receipt.
	if !opts.ApplicationOnly && sameVersionRefresh && installed.InstalledReleaseID != resolved.ReleaseID {
		taggedDeployments := []struct {
			namespace  string
			deployment string
		}{
			{namespace: opts.ChartNamespace, deployment: "controlplane"},
			{namespace: productconfig.ControlPlaneAppsNamespace, deployment: "ui-server"},
		}
		for _, workload := range taggedDeployments {
			restartCheck, restartErr := helm.RestartDeployment(ctx, o.HelmRun, opts.KubeconfigPath,
				workload.namespace, workload.deployment, "upgrade-same-version-"+workload.deployment+"-restart")
			if restartErr == nil {
				_, restartErr = o.HelmRun(ctx, "kubectl", "--kubeconfig", opts.KubeconfigPath, "--namespace",
					workload.namespace, "rollout", "status", "deployment/"+workload.deployment, "--timeout=5m")
				if restartErr != nil {
					restartCheck.Status = evidence.StatusFail
					restartCheck.Message = restartErr.Error()
				}
			}
			checks = append(checks, restartCheck)
			if restartErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: refresh %s/%s: %w", workload.namespace, workload.deployment, restartErr), func() []evidence.Check {
					_ = cleanupPrepared()
					rollbackApplicationReleases()
					_ = importer.Rollback(ctx, preloadResult.NewlyImported)
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
	}
	if opts.ApplicationOnly {
		applicationNamespaces := []struct {
			namespace string
			checkID   string
		}{
			{namespace: opts.ChartNamespace, checkID: "upgrade-application-controlplane-deployments-restart"},
			{namespace: productconfig.ApplicationCoreNamespace, checkID: "upgrade-application-core-deployments-restart"},
			{namespace: productconfig.ControlPlaneAppsNamespace, checkID: "upgrade-application-apps-deployments-restart"},
		}
		if len(resolved.MiniApps.Apps) > 0 {
			applicationNamespaces = append(applicationNamespaces, struct {
				namespace string
				checkID   string
			}{namespace: productconfig.MiniAppsNamespace, checkID: "upgrade-application-mini-apps-deployments-restart"})
		}
		if resolved.GeoEnabled {
			applicationNamespaces = append(applicationNamespaces, struct {
				namespace string
				checkID   string
			}{namespace: productconfig.GeoNamespace, checkID: "upgrade-application-geo-deployments-restart"})
		}
		for _, applicationNamespace := range applicationNamespaces {
			restartCheck, restartErr := helm.RestartDeployments(ctx, o.HelmRun, opts.KubeconfigPath, applicationNamespace.namespace, applicationNamespace.checkID)
			checks = append(checks, restartCheck)
			if restartErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: restart application deployments in %s: %w", applicationNamespace.namespace, restartErr), func() []evidence.Check {
					_ = cleanupPrepared()
					rollbackApplicationReleases()
					_ = importer.Rollback(ctx, preloadResult.NewlyImported)
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
	}
	applicationWaits := []struct {
		deployment string
		checkID    string
		namespace  string
		release    helm.ChartRelease
	}{
		{deployment: "controlplane", checkID: "appliance-controlplane-ready", namespace: opts.ChartNamespace, release: aceSystemRelease},
		{deployment: "ui-server", checkID: "appliance-ui-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease},
	}
	if resolved.ApplicationAuthEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "auth-service", checkID: "application-auth-ready", namespace: productconfig.ApplicationCoreNamespace, release: aceAppCoreRelease})
	}
	if resolved.AutomationsEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "automation-runtime", checkID: "appliance-automation-runtime-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	if resolved.ChannelIntegrationsEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "channel-integration", checkID: "channel-integration-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	if resolved.OfferingEnabled() {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "offering-svc", checkID: "offering-svc-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	if resolved.ProviderManagementEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "provider-svc", checkID: "provider-svc-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	if resolved.ApplicationIdentityEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "identity", checkID: "identity-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	if resolved.GeoEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "geo-data-api", checkID: "geo-data-api-ready", namespace: productconfig.GeoNamespace, release: aceAppsRelease})
	}
	if resolved.HostEnabled {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: "host-agent", checkID: "appliance-host-agent-ready", namespace: productconfig.ControlPlaneAppsNamespace, release: aceAppsRelease})
	}
	for _, app := range resolved.MiniApps.Apps {
		applicationWaits = append(applicationWaits, struct {
			deployment string
			checkID    string
			namespace  string
			release    helm.ChartRelease
		}{deployment: app.ID, checkID: "mini-app-" + app.ID + "-ready", namespace: productconfig.MiniAppsNamespace, release: aceAppsRelease})
	}
	for _, wait := range applicationWaits {
		ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, wait.namespace, wait.deployment, wait.checkID)
		checks = append(checks, ready)
		if waitErr != nil {
			diagnosticRelease := wait.release
			diagnosticRelease.Namespace = wait.namespace
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, diagnosticRelease)...)
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for %s: %w", wait.deployment, waitErr), func() []evidence.Check {
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}

	replicaChecks, replicaErr := install.VerifyApplicationReplicaPlacement(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory, resolved)
	checks = append(checks, replicaChecks...)
	if replicaErr != nil {
		rollbackChecks, failErr := failUpgrade(replicaErr, rollback)
		return nil, append(checks, rollbackChecks...), failErr
	}

	// Optional releases follow the same application readiness gate as fresh
	// install. Keeping this phase after ace-control/ace-core/ace-apps prevents
	// artifact, DNS, or inference workloads from becoming the first visible
	// workload after an upgrade.
	if !opts.ApplicationOnly {
		if targetArtifact {
			registryKeys, keyErr := helm.EnsureRegistryPublicKeySecret(ctx, o.HelmRun, opts.KubeconfigPath,
				opts.ChartNamespace, "appliance-keys", registryNamespace, productconfig.DefaultRegistryPublicKeySecret)
			checks = append(checks, registryKeys.Checks...)
			if keyErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", keyErr), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			registryRelease := helm.ChartRelease{Name: registryReleaseName, ChartPath: resolved.RegistryChartPath, Namespace: registryNamespace, ValuesPath: registryValuesPath}
			if err := applyRelease(registryRelease, "artifact registry"); err != nil {
				registryWasFreshInstall := !hadArtifactBefore
				rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
					_ = registryKeys.Cleanup()
					if registryWasFreshInstall {
						_ = applier.Uninstall(ctx, registryReleaseName)
					} else {
						_ = applier.Rollback(ctx, registryReleaseName, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, registryNamespace, "artifact-server", "artifact-server-ready")
			checks = append(checks, ready)
			if waitErr != nil {
				registryWasFreshInstall := !hadArtifactBefore
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for artifact-server: %w", waitErr), func() []evidence.Check {
					_ = registryKeys.Cleanup()
					if registryWasFreshInstall {
						_ = applier.Uninstall(ctx, registryReleaseName)
					} else {
						_ = applier.Rollback(ctx, registryReleaseName, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if targetDNS {
			if err := applyRelease(dnsSupportRelease, "DNS support"); err != nil {
				dnsSupportWasFreshInstall := !hadDNSBefore
				rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
					if dnsSupportWasFreshInstall {
						_ = applier.Uninstall(ctx, dnsSupportRelease.Name)
					} else {
						_ = applier.Rollback(ctx, dnsSupportRelease.Name, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			if o.PrepareHostDNS != nil {
				hostname := strings.TrimSpace(opts.NodeName)
				if hostname == "" {
					if h, err := os.Hostname(); err == nil {
						hostname = strings.TrimSpace(h)
					}
				}
				prep, prepErr := o.PrepareHostDNS(hostdns.PrepareConfig{Hostname: hostname, IPv4: nodeIPv4, Aliases: append([]string(nil), tlsSANs...)})
				if prepErr != nil {
					rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: prepare host for LAN DNS on port 53: %w", prepErr), rollback)
					checks = append(checks, rollbackChecks...)
					return nil, checks, failErr
				}
				if prep.Changed && !hadDNSBefore {
					restoreHostDNSOnRollback = true
					checks = append(checks, evidence.Check{ID: "host-dns-stub-disabled", Category: "host", Status: evidence.StatusPass, Message: "prepared host for LAN DNS (systemd-resolved stub disabled and/or node hostname seeded in /etc/hosts)", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
				}
			}
			if err := hostpackages.QuiesceConflictingHostDaemons(); err != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: free port 53 from stock DNS packages: %w", err), rollback)
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			dnsRelease := helm.ChartRelease{Name: dnsReleaseName, ChartPath: resolved.DNSChartPath, Namespace: dnsNamespace, ValuesPath: dnsValuesPath, NamespaceLabels: helm.PrivilegedNamespaceLabels()}
			if err := applyRelease(dnsRelease, "LAN DNS"); err != nil {
				dnsWasFreshInstall := !hadDNSBefore
				rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
					if dnsWasFreshInstall {
						_ = applier.Uninstall(ctx, dnsReleaseName)
					} else {
						_ = applier.Rollback(ctx, dnsReleaseName, false)
					}
					if dnsWasFreshInstall {
						_ = applier.Uninstall(ctx, dnsSupportRelease.Name)
					} else {
						_ = applier.Rollback(ctx, dnsSupportRelease.Name, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, dnsNamespace, "dns-server", "appliance-dns-ready")
			checks = append(checks, ready)
			if waitErr != nil {
				dnsWasFreshInstall := !hadDNSBefore
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for dns-server: %w", waitErr), func() []evidence.Check {
					if dnsWasFreshInstall {
						_ = applier.Uninstall(ctx, dnsReleaseName)
					} else {
						_ = applier.Rollback(ctx, dnsReleaseName, false)
					}
					if dnsWasFreshInstall {
						_ = applier.Uninstall(ctx, dnsSupportRelease.Name)
					} else {
						_ = applier.Rollback(ctx, dnsSupportRelease.Name, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
		}
		if targetInference {
			inferenceRelease := helm.ChartRelease{Name: inferenceReleaseName, ChartPath: resolved.InferenceChartPath, Namespace: inferenceNamespace, ValuesPath: inferenceValuesPath, NamespaceLabels: helm.RestrictedNamespaceLabels()}
			if err := applyRelease(inferenceRelease, "inference"); err != nil {
				inferenceWasFreshInstall := !hadInferenceBefore
				rollbackChecks, failErr := failUpgrade(err, func() []evidence.Check {
					if inferenceWasFreshInstall {
						_ = applier.Uninstall(ctx, inferenceReleaseName)
					} else {
						_ = applier.Rollback(ctx, inferenceReleaseName, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			waitOptional := func(deployment, checkID string) error {
				ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, inferenceNamespace, deployment, checkID)
				checks = append(checks, ready)
				return waitErr
			}
			if waitErr := waitOptional("inference-gateway", "inference-gateway-ready"); waitErr != nil {
				rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for inference-gateway: %w", waitErr), func() []evidence.Check {
					if !hadInferenceBefore {
						_ = applier.Uninstall(ctx, inferenceReleaseName)
					} else {
						_ = applier.Rollback(ctx, inferenceReleaseName, false)
					}
					rollbackApplicationReleases()
					return rollback()
				})
				checks = append(checks, rollbackChecks...)
				return nil, checks, failErr
			}
			if webUIEnabled {
				for _, wait := range []struct{ deployment, checkID string }{
					{deployment: "inference-gateway-open-webui", checkID: "inference-open-webui-ready"},
					{deployment: "inference-gateway-open-webui-gateway", checkID: "inference-open-webui-gateway-ready"},
				} {
					if waitErr := waitOptional(wait.deployment, wait.checkID); waitErr != nil {
						rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: wait for %s: %w", wait.deployment, waitErr), rollback)
						checks = append(checks, rollbackChecks...)
						return nil, checks, failErr
					}
				}
			}
		}
	}

	// Re-attach image-pull secrets after charts may have created new SAs.
	if !opts.ApplicationOnly && strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
		reconcilePull, reconcileErr := helm.EnsureImagePullSecrets(ctx, o.HelmRun, opts.KubeconfigPath, opts.ImagePullRegistry,
			productconfig.ProductNamespaces(opts.ChartNamespace)...)
		checks = append(checks, reconcilePull.Checks...)
		if reconcileErr != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: reconcile image-pull secrets: %w", reconcileErr), func() []evidence.Check {
				_ = cleanupPrepared()
				rollbackApplicationReleases()
				_ = importer.Rollback(ctx, preloadResult.NewlyImported)
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
	}

	// Application-only refresh also changes the workloads the installed CLI
	// checks after the temporary bundle is removed.
	zonctlRollback, err := zonctlhost.Install(zonctlhost.InstallSpec{
		SourceBinaryPath:  resolved.ZonctlBinaryPath,
		RealDestPath:      opts.ZonctlRealDestPath,
		LauncherDestPath:  opts.ZonctlLauncherDestPath,
		HelperSourcePaths: resolved.HelperBinaryPaths,
	})
	if err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: install host zonctl: %w", err), func() []evidence.Check {
			_ = cleanupPrepared()
			rollbackApplicationReleases()
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}
	// Older releases installed message-broker in ace-control. The canonical
	// topology is ace-infra, and the new application release has already been
	// applied and made ready before this migration runs. Remove the legacy
	// release only at the end of the coordinated workflow so earlier failures
	// can still roll back to the old topology safely.
	if !opts.ApplicationOnly && resolved.MessageBrokerChartPath != "" {
		if err := applier.UninstallInNamespace(ctx, messageBrokerReleaseName, opts.ChartNamespace); err != nil {
			rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: remove legacy message broker from %s: %w", opts.ChartNamespace, err), func() []evidence.Check {
				return rollback()
			})
			checks = append(checks, rollbackChecks...)
			return nil, checks, failErr
		}
		legacyMessageBrokerRemoved = true
		checks = append(checks, evidence.Check{ID: "upgrade-legacy-message-broker-removed", Category: "chart", Status: evidence.StatusPass, Message: fmt.Sprintf("removed legacy message-broker release from %s after the ace-infra broker became ready", opts.ChartNamespace), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}

	now := time.Now().UTC()
	cluster := installed.Cluster
	if cluster == nil || cluster.ID == "" {
		// Receipts created before cluster identity was made explicit describe
		// the same single-server topology. Upgrade is the safe migration point
		// because it already owns the authoritative state rewrite.
		migrated := state.NewSingleServerCluster(installed.ApplianceInstanceID, opts.NodeName, k3s.DefaultClusterCIDR, k3s.DefaultServiceCIDR)
		cluster = &migrated
	}
	// Copy before changing the state prepared from the prior receipt. This
	// keeps a failed transaction's in-memory source receipt immutable.
	clusterCopy := *cluster
	clusterCopy.Nodes = append([]state.ClusterNode(nil), cluster.Nodes...)
	controlPlaneFound := false
	for i := range clusterCopy.Nodes {
		if clusterCopy.Nodes[i].Name == opts.NodeName && clusterCopy.Nodes[i].Role == state.NodeRoleControlPlane {
			clusterCopy.Nodes[i].NodeUID = controlPlaneNodeUID
			controlPlaneFound = true
			break
		}
	}
	if !controlPlaneFound {
		return nil, checks, fmt.Errorf("upgrade: cluster inventory has no control-plane node %q", opts.NodeName)
	}
	cluster = &clusterCopy
	components := state.Components{
		K3sVersion:                 resolved.Compatibility.K3sVersion,
		ChartVersion:               resolved.Compatibility.ChartVersion,
		DatabaseEngine:             install.DatabaseEngine(resolved),
		PostgresImageReference:     resolved.PostgresImageReference,
		CNPGPostgresImageReference: cnpg.PostgresReference(),
		CNPGOperatorImageReference: cnpg.OperatorReference(),
		ArtifactServerVersion:      resolved.ArtifactServerComponentVersion(resolved.Compatibility.ArtifactServerVersion),
		DNSVersion:                 resolved.DNSComponentVersion(resolved.Compatibility.DNSVersion),
		InferenceVersion:           resolved.InferenceComponentVersion(resolved.Compatibility.InferenceVersion),
		MetadataVersion:            metadataVersion,
		MetadataDigest:             metadataDigest,
	}
	runtimes := resolved.Runtimes
	if opts.ApplicationOnly {
		// The refresh intentionally does not reconcile infrastructure. Preserve
		// its receipt fields while recording the newly verified metadata.
		components = installed.Components
		components.MetadataVersion = metadataVersion
		components.MetadataDigest = metadataDigest
		runtimes = installed.Runtimes
	}
	components.MiniApps = resolved.MiniAppComponents()
	geoReceipt := productconfig.GeoSnapshotReceipt(opts.GeoSnapshot)
	if !resolved.GeoEnabled {
		geoReceipt = installed.GeoSnapshot
	}
	updated := &state.InstalledState{
		SchemaVersion:          1,
		ApplianceInstanceID:    installed.ApplianceInstanceID,
		InstalledVersion:       targetVersion,
		InstalledReleaseID:     resolved.ReleaseID,
		ApplianceProfile:       effectiveProfile,
		Deployment:             opts.Deployment,
		GeoSnapshot:            geoReceipt,
		AutomationSharedState:  resolved.AutomationsEnabled && resolved.PostgresImageReference != "",
		ChannelDeliveryJournal: resolved.ChannelIntegrationsEnabled,
		ApplianceName:          identity.Name,
		DNSZone:                identity.Zone,
		Cluster:                cluster,
		Runtimes:               runtimes,
		Components:             components,
		K3sOwnership:           state.K3sOwnership{Owned: true, OwnerApplianceVersion: targetVersion},
		LastOperation: state.Operation{
			Type:          "upgrade",
			Status:        "completed",
			TransactionID: opts.TransactionID,
			StartedAt:     now,
			CompletedAt:   &now,
			SourceVersion: installed.InstalledVersion,
			TargetVersion: targetVersion,
		},
		CreatedAt: installed.CreatedAt,
		UpdatedAt: now,
	}
	if err := state.Save(opts.InstalledStatePath, updated); err != nil {
		rollbackChecks, failErr := failUpgrade(fmt.Errorf("upgrade: %w", err), func() []evidence.Check {
			_ = zonctlRollback()
			_ = cleanupPrepared()
			rollbackApplicationReleases()
			_ = importer.Rollback(ctx, preloadResult.NewlyImported)
			return rollback()
		})
		checks = append(checks, rollbackChecks...)
		return nil, checks, failErr
	}

	if migration != nil {
		if err := os.Remove(migration.path); err != nil {
			return updated, checks, fmt.Errorf("HA migration committed but journal cleanup failed: %w", err)
		}
	}

	return updated, checks, nil
}

// preferredUpgradeLocalIPv4 mirrors internal/install's preferredLocalIPv4:
// the first candidate that parses as a literal IPv4 address seeds LAN
// DNS NS glue IPv4 on upgrade too, so re-running with the same
// host options keeps producing the same record.
// withApplianceFQDN puts the derived appliance FQDN first in the TLS SAN list
// and deduplicates subsequent entries.
func withApplianceFQDN(fqdn string, sans ...string) []string {
	fqdn = strings.TrimSpace(fqdn)
	out := make([]string, 0, len(sans)+1)
	seen := map[string]struct{}{}
	appendUnique := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	appendUnique(fqdn)
	for _, san := range sans {
		appendUnique(san)
	}
	return out
}

func preferredUpgradeLocalIPv4(candidates ...string) string {
	return hostdns.PreferredLocalIPv4(candidates...)
}

func firstUpgradeString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func writeImagePullRegistries(ops k3s.Ops, opts Options) error {
	if strings.TrimSpace(opts.ImagePullRegistry.Registry) == "" {
		return nil
	}
	path := strings.TrimSpace(opts.K3sRegistriesPath)
	if path == "" {
		return fmt.Errorf("upgrade: image pull registry configured but K3sRegistriesPath is empty")
	}
	cfg := opts.ImagePullRegistry
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("upgrade: image pull registry: %w", err)
	}
	if ops.WriteRegistries == nil {
		return fmt.Errorf("upgrade: WriteRegistries is not configured")
	}
	if err := ops.WriteRegistries(path, cfg); err != nil {
		return fmt.Errorf("upgrade: write k3s registries.yaml: %w", err)
	}
	return nil
}

// snapshotFile copies path to path+".previous", overwriting any prior
// snapshot, so a failed upgrade can restore exactly what was there
// before this attempt.
func snapshotFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("snapshot %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("snapshot %s: %w", path, err)
	}
	return os.WriteFile(path+".previous", data, info.Mode())
}

// revertFile restores path from its ".previous" snapshot written by
// snapshotFile.
func revertFile(path string) error {
	src, err := os.Open(path + ".previous")
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.Create(path)
	if err != nil {
		return err
	}
	defer dst.Close()

	_, err = io.Copy(dst, src)
	return err
}
