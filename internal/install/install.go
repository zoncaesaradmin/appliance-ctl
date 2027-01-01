package install

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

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
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/nvidia"
	"github.com/zoncaesaradmin/appliance-ctl/internal/preflight"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/rolloutsets"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/zonctlhost"
)

// containerdReadyTimeout/containerdReadyPollInterval bound how long
// Install waits for K3s's embedded containerd to accept connections
// after (re)starting the service, before giving up. K3s startup is
// normally a few seconds; this leaves generous headroom for a loaded or
// slow-disk host without hanging indefinitely on a truly dead service.
const (
	containerdReadyTimeout      = 60 * time.Second
	containerdReadyPollInterval = 1 * time.Second
	registryReleaseName         = "appliance-registry"
	messageBrokerReleaseName    = "message-broker"
	messageBrokerNamespace      = productconfig.InfrastructureNamespace
	registryNamespace           = "artifacts"
	dnsReleaseName              = "appliance-dns"
	dnsNamespace                = "dns"
	inferenceReleaseName        = "appliance-inference"
	inferenceNamespace          = "inference"
)

type freshReleaseResult struct {
	checks   []evidence.Check
	rollback func() error
	err      error
}

// EmbeddedEtcdFinalization is the observed cluster identity recorded only after
// the embedded-etcd substrate gate has passed. It prevents the legacy
// single-host installer from treating one staged server as a completed
// appliance.
type EmbeddedEtcdFinalization struct {
	ClusterID                   string
	ControlPlaneNode            string
	ControlEndpoint             string
	ControlEndpoints            []string
	ClusterCAHash               string
	EnrollmentSignerFingerprint string
	Nodes                       []state.ClusterNode
}

// Options fully parameterizes a fresh install. Every path is explicit
// (no hidden defaults inside this package) so tests can point every
// mutating operation at a temp directory; cmd/zonctl is responsible for
// filling in the real system paths. Artifact resolution is the caller's
// Source, not part of Options.
type Options struct {
	ApplianceVersion string
	// ClusterInventoryPath is an install-time, operator-owned topology file.
	// It is never copied into the signed release or persisted with secrets.
	ClusterInventoryPath string

	InstalledStatePath         string
	K3sConfigPath              string
	K3sUnitPath                string
	K3sBinaryDestPath          string
	K3sUnitName                string
	HostAgentBinaryDestPath    string
	HostAgentUnitPath          string
	HostAgentUnitName          string
	HostAgentSocketPath        string
	HostAgentLogPath           string
	CloudflaredTunnelTokenPath string
	CloudflaredBinaryDestPath  string
	CloudflaredUnitPath        string
	CloudflaredUnitName        string
	CloudflaredTokenDestPath   string
	// KubectlSymlinkPath is where a "kubectl" symlink to K3sBinaryDestPath
	// is created (K3s is a multicall binary, so this makes plain
	// `kubectl` work as a real, standalone command on the host).
	KubectlSymlinkPath string
	K3sCNINetworkDir   string
	K3sCNIInterfaces   []string
	// K3sDataDir is K3s's own data directory (e.g. /var/lib/rancher/k3s),
	// distinct from K3sConfigPath. It backs the "data-dir" config key,
	// the preflight disk-space check, and is what `zonctl backup`
	// snapshots.
	K3sDataDir       string
	KubeconfigPath   string
	ApplianceProfile string
	// PublicOrigin is the externally visible HTTPS origin for application
	// callbacks. It is independent from the appliance's internal LAN identity.
	PublicOrigin string
	// ProviderOrigin and OperatorOrigin override the derived audience origins.
	// Shared public hostnames keep explicit audience paths instead of root ingress.
	ProviderOrigin string
	OperatorOrigin string
	// ChannelIntegrationOrigin is the externally visible HTTPS origin for
	// channel webhooks. Empty uses PublicOrigin for compatibility.
	ChannelIntegrationOrigin string
	// TLSTermination selects the public edge for channel integrations:
	// traefik (default) or cloudflare.
	TLSTermination string
	// TLSCertificatePath and TLSKeyPath are optional operator-provided public
	// Traefik certificate/key files. TLSSecretName selects the Kubernetes Secret
	// referenced by the ingress routes; empty uses appliance-tls.
	TLSCertificatePath string
	TLSKeyPath         string
	TLSSecretName      string
	// ChannelIntegrationRuntimePath is an operator-provided protected JSON
	// descriptor mounted into the optional channel integration pod.
	ChannelIntegrationRuntimePath string
	// GeoSnapshot contains target-specific S3 settings. Its credentials are
	// supplied through a protected JSON descriptor and never stored in values.
	GeoSnapshot                productconfig.GeoSnapshotConfig
	GeoSnapshotCredentialsPath string
	// AuthServiceOTPDeliveryMode overrides the production-default event
	// delivery mode for development/test installs. Empty selects event.
	AuthServiceOTPDeliveryMode string
	Deployment                 *deploymentconfig.Config
	// MetadataBundlesDir is the host directory for extracted metadata bundles
	// mounted into the control plane. Empty defaults to
	// hostdirs.MetadataBundlesDir.
	MetadataBundlesDir string
	// ControlPlaneDatabaseDataDir is the appliance-local PostgreSQL hostPath.
	// It remains explicit for testability and so install can distinguish a new
	// empty database from pre-existing durable state before Helm mutation.
	ControlPlaneDatabaseDataDir string
	// BootstrapMode chooses how a fresh target is initialized. The named modes
	// prevent an ambiguous non-empty database from being treated as a new
	// installation and require their verified archive/recovery inputs.
	BootstrapMode BootstrapMode
	// BootstrapConfigurationPayload is decrypted locally from a portable
	// archive and mounted one time into the control plane for restore-config or
	// restore-recovery-set. It is never written to installed state or evidence.
	BootstrapConfigurationPayload   []byte
	BootstrapConfigurationArchiveID string
	// BootstrapDatabaseRestorePath is a previously checksum-verified,
	// custom-format PostgreSQL dump. It is copied directly to the database
	// pod after that pod is ready and before the control plane is deployed.
	// It is never persisted in installed state.
	BootstrapDatabaseRestorePath string
	// BootstrapBlobRestorePath is the checksum-verified blob-storage archive
	// from a system backup. It is restored before blob-storage is deployed.
	BootstrapBlobRestorePath string
	// BootstrapProviderRestoreRoot contains the verified logical S3 and JetStream artifacts.
	BootstrapProviderRestoreRoot string
	BootstrapRecoverySetID       string
	BootstrapRuntimeState        *recoveryset.RuntimeState
	BootstrapRuntimeRoot         string
	BootstrapRuntimeDigest       string
	NodeName                     string
	ApplianceName                string
	DNSZone                      string
	// Host packages from the super-set bundle are always staged when present so
	// day-2 host APIs can enable mDNS / client Wi-Fi / Wi-Fi AP. Services are not enabled here.
	TLSSANs                []string
	ZonctlRealDestPath     string
	ZonctlLauncherDestPath string
	ChartReleaseName       string
	ChartNamespace         string

	// K3sRegistriesPath is where optional image-pull registries.yaml is
	// written (default /etc/rancher/k3s/registries.yaml). Empty disables
	// writing even when ImagePullRegistry is set.
	K3sRegistriesPath string
	ClusterInit       bool
	// EmbeddedEtcdFinalization is internal coordinator input, never a user
	// topology switch or a replacement for the live cluster-health gates.
	EmbeddedEtcdFinalization *EmbeddedEtcdFinalization
	// ImagePullRegistry, when Registry is non-empty, configures K3s
	// containerd to pull from that private registry (auth + TLS). Offline
	// bundle preload remains the primary image source; this only enables
	// additional pulls (for example lab control-plane image updates).
	ImagePullRegistry k3s.RegistriesConfig

	// TransactionID is the lifecycle journal transaction this install
	// belongs to, recorded into the persisted installed-state.
	TransactionID string

	// PriorInstallAttempted should be true only when the transaction
	// journal shows an interrupted in-progress install on this host. It
	// disambiguates a leftover K3s service from a crashed install versus a
	// truly unrelated cluster; see
	// internal/k3s.DecideOwnership.
	PriorInstallAttempted bool

	// ForceAdopt overrides the safety gate on an existing, unrecorded K3s
	// cluster that isn't obviously safe to adopt (unhealthy and/or
	// carrying foreign workloads). See internal/k3s.DecideOwnership.
	ForceAdopt bool

	// PreserveFailedState disables install rollback on failure so the
	// partially installed host can be inspected in place for debugging.
	// The default remains fail-closed rollback for normal operator use.
	PreserveFailedState bool
}

type BootstrapMode string

const (
	BootstrapFresh              BootstrapMode = "fresh"
	BootstrapAdopt              BootstrapMode = "adopt"
	BootstrapRestoreConfig      BootstrapMode = "restore-config"
	BootstrapRestoreRecoverySet BootstrapMode = "restore-recovery-set"
)

func createBootstrapConfigurationSecret(ctx context.Context, run cli.Runner, kubeconfig, namespace, name string, payload []byte) (func() error, evidence.Check, error) {
	check := evidence.Check{ID: "configuration-bootstrap-staged", Category: "manifest", Timestamp: time.Now().UTC(), Idempotent: false, SecretsRedacted: true}
	if len(payload) == 0 {
		return nil, check, errors.New("bootstrap configuration payload is empty")
	}
	dir, err := os.MkdirTemp("", "zon-bootstrap-configuration-*")
	if err != nil {
		return nil, check, fmt.Errorf("create bootstrap configuration staging directory: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		return nil, check, fmt.Errorf("write bootstrap configuration payload: %w", err)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "create", "secret", "generic", name, "--from-file="+path); err != nil {
		return nil, check, fmt.Errorf("create bootstrap configuration secret: %w", err)
	}
	check.Status, check.Message = evidence.StatusPass, "staged verified configuration payload in temporary installer-managed Secret"
	return func() error {
		_, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "delete", "secret", name, "--ignore-not-found")
		return err
	}, check, nil
}

// restoreBootstrapPostgres runs before the ace-control release. The database
// StatefulSet is already ready, but no control-plane process has connected to
// it yet, so restoring a logical dump cannot race schema migration or normal
// configuration reconciliation.
func restoreBootstrapPostgresProvider(ctx context.Context, run cli.Runner, copy cli.FileInputRunner, kubeconfig, namespace, dumpPath string, cnpg bool, apps ...string) error {
	return recoveryset.RestorePostgresProvider(ctx, run, copy, kubeconfig, namespace, dumpPath, cnpg, apps...)
}

func restoreBootstrapPostgres(ctx context.Context, run cli.Runner, copy cli.FileInputRunner, kubeconfig, namespace, dumpPath string) error {
	return recoveryset.RestorePostgresProvider(ctx, run, copy, kubeconfig, namespace, dumpPath, false)
}

func restoreBootstrapBlobStorage(archivePath, destination string) error {
	in, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer in.Close()
	parent := filepath.Dir(destination)
	ownerUID, ownerGID, preserveOwner := 0, 0, false
	if info, statErr := os.Stat(destination); statErr == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			ownerUID, ownerGID, preserveOwner = int(stat.Uid), int(stat.Gid), true
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	staged, err := os.MkdirTemp(parent, ".blob-storage-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	if err := os.Chmod(staged, 0o770); err != nil {
		return err
	}
	r := tar.NewReader(in)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.IsAbs(h.Name) || strings.Contains(filepath.Clean(h.Name), "..") {
			return fmt.Errorf("unsafe blob backup path %q", h.Name)
		}
		path := filepath.Join(staged, filepath.FromSlash(h.Name))
		if h.FileInfo().IsDir() {
			if err := os.MkdirAll(path, h.FileInfo().Mode()); err != nil {
				return err
			}
			continue
		}
		if !h.FileInfo().Mode().IsRegular() {
			return fmt.Errorf("unsupported blob backup entry %q", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, h.FileInfo().Mode())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, r); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
	if preserveOwner {
		if err := chownTree(staged, ownerUID, ownerGID); err != nil {
			return fmt.Errorf("restore blob storage ownership: %w", err)
		}
	}

	// Recovery replaces this declared object domain. Stage the complete
	// archive first so an interrupted or invalid restore leaves the existing
	// blob store intact, then replace only the fixed appliance directory.
	previous, err := os.MkdirTemp(parent, ".blob-storage-previous-")
	if err != nil {
		return err
	}
	if err := os.Remove(previous); err != nil {
		return err
	}
	hadDestination := false
	if _, err := os.Lstat(destination); err == nil {
		hadDestination = true
		if err := os.Rename(destination, previous); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(staged, destination); err != nil {
		if hadDestination {
			if rollbackErr := os.Rename(previous, destination); rollbackErr != nil {
				return errors.Join(err, fmt.Errorf("original blob storage retained at %s: %w", previous, rollbackErr))
			}
		}
		return err
	}
	if hadDestination {
		if err := os.RemoveAll(previous); err != nil {
			return err
		}
	}
	return nil
}

func chownTree(root string, uid, gid int) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		return nil
	})
}

// Orchestrator holds the injectable adapters Install drives. Tests
// construct one with fakes; production code uses NewOrchestrator.
type Orchestrator struct {
	K3s        k3s.Ops
	ImagesRun  cli.Runner
	HelmRun    cli.Runner
	FileInput  cli.FileInputRunner
	ClusterRun cli.Runner // kubectl calls used to inspect an existing cluster before adopting it
	DetectHost func(host.Options) (host.Facts, error)
	// LocalAddresses is a read-only interface probe for the embedded-etcd
	// inventory. Tests inject addresses without depending on the CI host.
	LocalAddresses func() ([]netip.Addr, error)
	// EnsureOwnedDir prepares a host directory backing a static hostPath
	// PersistentVolume for the configured writable storage with the
	// correct owner before the chart mounts it — see internal/hostdirs
	// for why this can't just be left to Kubernetes' own fsGroup
	// handling.
	EnsureOwnedDir func(path string, uid, gid int, perm os.FileMode) error
	// EnsureOwnedFile reseeds operator-facing log files (for example artifact server
	// application.log) to a host-readable mode after upstream may have
	// created them as 0600.
	EnsureOwnedFile func(path string, uid, gid int, perm os.FileMode) error
	// PrepareHostDNS frees hostNetwork :53 (disables systemd-resolved stub)
	// and seeds /etc/hosts for the node name so preflight still passes after
	// the stub (and MagicDNS) is gone. Tests leave this nil as a no-op.
	PrepareHostDNS func(hostdns.PrepareConfig) (hostdns.PrepareResult, error)
	// RestoreHostDNS undoes PrepareHostDNS on rollback/uninstall.
	RestoreHostDNS      func() error
	InstallHostAgent    func(hostagent.InstallSpec) (func() error, error)
	InstallCloudflared  func(cloudflared.InstallSpec) (func() error, error)
	InstallHostPackages func(hostpackages.InstallSpec) (func() error, error)
	// EnsureDay2FeaturesDisabled resets client Wi-Fi/Wi-Fi AP (and clears any
	// stale mDNS state) after host-agent install. Nil uses
	// hostagent.EnsureDay2FeaturesDisabled.
	EnsureDay2FeaturesDisabled func(context.Context, string) error
	// EnsureMDNSEnabled enables mDNS when the selected appliance profile has
	// the lan-discovery capability. Wi-Fi modes remain disabled.
	EnsureMDNSEnabled func(context.Context, string, string) error
}

// NewOrchestrator wires an Orchestrator to the real K3s, ctr, helm/kubectl,
// and host-detection adapters.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{
		K3s: k3s.DefaultOps(), ImagesRun: cli.Exec, HelmRun: cli.Exec, FileInput: cli.ExecFileInput, ClusterRun: cli.Exec, DetectHost: host.Detect,
		EnsureOwnedDir: func(path string, uid, gid int, perm os.FileMode) error {
			return hostdirs.EnsureOwnedDir(path, uid, gid, perm, os.Chown)
		},
		EnsureOwnedFile: func(path string, uid, gid int, perm os.FileMode) error {
			return hostdirs.EnsureOwnedFile(path, uid, gid, perm, os.Chown)
		},
		LocalAddresses:      clustertopology.LocalAddresses,
		PrepareHostDNS:      hostdns.Prepare,
		RestoreHostDNS:      hostdns.Restore,
		InstallHostAgent:    hostagent.InstallOrUpdate,
		InstallCloudflared:  cloudflared.InstallOrUpdate,
		InstallHostPackages: hostpackages.InstallRequiredPackages,
	}
}

// Install runs the fresh-install sequence end to end against a verified
// release source. It returns the full evidence check set gathered along
// the way even on failure, and leaves no more installed than there was
// before it started: every mutating step past K3s startup registers a
// rollback that runs, in reverse order, on any later failure.
func (o *Orchestrator) Install(ctx context.Context, source Source, opts Options) (*state.InstalledState, []evidence.Check, error) {
	var checks []evidence.Check
	var rollbacks []func() error
	if opts.BootstrapRuntimeState != nil {
		opts.PreserveFailedState = true
	}
	runRollbacks := func() error {
		if opts.BootstrapRuntimeState != nil {
			return nil
		}
		var errs []error
		for i := len(rollbacks) - 1; i >= 0; i-- {
			if err := rollbacks[i](); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	runExtraRollbacks := func(extra []func() error) error {
		var errs []error
		for i := len(extra) - 1; i >= 0; i-- {
			if err := extra[i](); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	cleanupOnFailure := func(extra ...func() error) error {
		if opts.PreserveFailedState {
			return nil
		}
		return errors.Join(runExtraRollbacks(extra), runRollbacks())
	}
	failInstall := func(primary error, cleanup error) error {
		if opts.PreserveFailedState {
			if cleanup != nil {
				return errors.Join(primary, fmt.Errorf("install cleanup skipped because --preserve-failed-state was set"))
			}
			return fmt.Errorf("%w (failed state preserved due to --preserve-failed-state)", primary)
		}
		return joinCleanupError(primary, cleanup)
	}

	resolved, resolveChecks, err := source.Resolve(ctx, opts.ApplianceProfile)
	checks = append(checks, resolveChecks...)
	if err != nil {
		return nil, checks, err
	}
	var embeddedInventory clustertopology.Inventory
	if resolved.Compatibility.DeploymentTopology == clustertopology.EmbeddedEtcdV1 {
		inventory, err := clustertopology.Load(opts.ClusterInventoryPath)
		if err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		embeddedInventory = inventory
		if err := opts.Deployment.ValidateReplicaCapacity(len(inventory.Nodes)); err != nil {
			return nil, checks, err
		}
		if !inventory.HasNode(opts.NodeName) {
			return nil, checks, fmt.Errorf("install: node %q is not in the embedded-etcd inventory", opts.NodeName)
		}
		localAddresses := o.LocalAddresses
		if localAddresses == nil {
			localAddresses = clustertopology.LocalAddresses
		}
		addresses, err := localAddresses()
		if err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		if err := inventory.ValidateLocalAddress(opts.NodeName, addresses); err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		if opts.EmbeddedEtcdFinalization == nil {
			return nil, checks, fmt.Errorf("install: signed embedded-etcd-v1 release requires the staged embedded-etcd coordinator; this legacy installer cannot complete that topology")
		}
		finalization := opts.EmbeddedEtcdFinalization
		if opts.NodeName != inventory.BootstrapNode || finalization.ClusterID == "" || finalization.ControlPlaneNode != inventory.BootstrapNode || finalization.ControlEndpoint != inventory.BootstrapAPIEndpoint() || !sameStringSet(finalization.ControlEndpoints, inventory.APIEndpoints()) || len(finalization.Nodes) != len(inventory.Nodes) {
			return nil, checks, fmt.Errorf("install: embedded-etcd finalization does not match the verified inventory")
		}
	}
	if len(embeddedInventory.Nodes) == 0 {
		if err := opts.Deployment.ValidateReplicaCapacity(1); err != nil {
			return nil, checks, err
		}
	}
	embeddedFinalize := opts.EmbeddedEtcdFinalization != nil && resolved.Compatibility.DeploymentTopology == clustertopology.EmbeddedEtcdV1
	bootstrapMode := opts.BootstrapMode
	if bootstrapMode == "" {
		bootstrapMode = BootstrapFresh
	}
	switch bootstrapMode {
	case BootstrapFresh, BootstrapAdopt, BootstrapRestoreConfig, BootstrapRestoreRecoverySet:
	default:
		return nil, checks, fmt.Errorf("install: unsupported bootstrap mode %q", bootstrapMode)
	}
	// The non-fresh modes are named now so an operator cannot accidentally
	// overwrite existing durable data. Their archive/recovery coordinators are
	// intentionally required before the installer accepts them.
	if bootstrapMode == BootstrapAdopt {
		return nil, checks, fmt.Errorf("install: bootstrap mode %q requires the configuration/recovery archive implementation", bootstrapMode)
	}
	if bootstrapMode == BootstrapRestoreConfig && len(opts.BootstrapConfigurationPayload) == 0 {
		return nil, checks, fmt.Errorf("install: bootstrap mode %q requires a verified configuration archive payload", bootstrapMode)
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && opts.BootstrapRuntimeState == nil && (opts.Deployment.UsesDistributedBlob() || opts.Deployment.UsesClusteredMessaging()) {
		return nil, checks, fmt.Errorf("install: clustered infrastructure recovery migration requires a qualified logical restore")
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && strings.TrimSpace(opts.BootstrapDatabaseRestorePath) == "" {
		return nil, checks, fmt.Errorf("install: bootstrap mode %q requires a verified PostgreSQL logical artifact", bootstrapMode)
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && strings.TrimSpace(resolved.PostgresImageReference) == "" {
		return nil, checks, fmt.Errorf("install: bootstrap mode %q currently requires the appliance-local PostgreSQL deployment", bootstrapMode)
	}
	existing, err := state.Load(opts.InstalledStatePath)
	if err != nil {
		return nil, checks, fmt.Errorf("install: %w", err)
	}
	if opts.Deployment == nil && existing != nil {
		opts.Deployment = existing.Deployment
	}
	if err := SelectLANIngress(ctx, &resolved, opts.Deployment, embeddedInventory, opts.NodeName); err != nil {
		return nil, checks, err
	}
	if existing != nil && existing.Deployment.InfrastructurePolicy() != opts.Deployment.InfrastructurePolicy() {
		return nil, checks, fmt.Errorf("install: changing stateful infrastructure requires a qualified logical migration")
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && opts.BootstrapRuntimeState == nil && opts.Deployment.InfrastructurePolicy() != "" {
		return nil, checks, fmt.Errorf("install: clustered infrastructure recovery migration requires a qualified logical restore")
	}
	if err := productconfig.RequireDeploymentChartSupport(resolved.ChartPath, opts.Deployment, productconfig.DeploymentChartFeatures{AutomationSharedState: resolved.AutomationsEnabled && resolved.PostgresImageReference != "", InventoryHostAgents: resolved.HostEnabled && opts.ClusterInventoryPath != ""}); err != nil {
		return nil, checks, err
	}
	cnpg, err := SelectCNPG(&resolved, opts.Deployment, opts.ClusterInventoryPath)
	if err != nil {
		return nil, checks, err
	}
	portablePhase, err := beginPortableRecovery(opts, existing)
	if err != nil {
		return nil, checks, err
	}
	if existing != nil && existing.Deployment.UsesCNPG() != opts.Deployment.UsesCNPG() {
		return nil, checks, fmt.Errorf("install: changing PostgreSQL providers requires an explicit verified recovery migration")
	}
	if cnpg != nil {
		staged, err := clustertopology.LoadBootstrapState(filepath.Join(filepath.Dir(opts.InstalledStatePath), "cluster-bootstrap-state.json"))
		if err != nil || staged == nil || staged.CNPGStorageSize != cnpg.StorageSize || staged.InfrastructurePolicy != opts.Deployment.InfrastructurePolicy() {
			return nil, checks, fmt.Errorf("install: CNPG requires inventory-bound local volume preparation during server staging")
		}
	}

	explicitGeoSnapshot := opts.GeoSnapshot.Enabled || opts.GeoSnapshot.Endpoint != "" || opts.GeoSnapshot.Bucket != "" || strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != ""
	if existing != nil && existing.GeoSnapshot != nil && resolved.GeoEnabled && !explicitGeoSnapshot {
		opts.GeoSnapshot = *existing.GeoSnapshot
	}
	if opts.BootstrapRuntimeState != nil && resolved.GeoEnabled {
		source := opts.BootstrapRuntimeState.SourceGeoSnapshot
		if opts.GeoSnapshot.Enabled || opts.GeoSnapshot.Endpoint != "" {
			if source == nil || !productconfig.SameGeoSnapshotLocation(*source, opts.GeoSnapshot) {
				return nil, checks, fmt.Errorf("portable Geo recovery requires the source storage location or the managed migration policy")
			}
		}
		if source != nil && source.Enabled {
			opts.GeoSnapshot = *source
			if !explicitGeoSnapshot && existing == nil && opts.BootstrapProviderRestoreRoot != "" &&
				productconfig.CanRecoverLocalGeoSnapshots(*source, opts.Deployment, len(embeddedInventory.Nodes)) {
				empty, err := recoveryset.RecoveredGeoSnapshotsEmpty(opts.BootstrapProviderRestoreRoot, *source)
				if err != nil {
					return nil, checks, fmt.Errorf("install: verify previous managed Geo snapshot history: %w", err)
				}
				if empty {
					opts.GeoSnapshot = productconfig.GeoSnapshotConfig{}
				}
			}
		}
	}
	opts.GeoSnapshot, err = productconfig.ResolveGeoSnapshotPolicy(opts.GeoSnapshot, opts.Deployment, resolved.GeoEnabled, len(embeddedInventory.Nodes))
	if err != nil {
		return nil, checks, err
	}
	if existing != nil && existing.GeoSnapshot != nil && resolved.GeoEnabled && !productconfig.SameGeoSnapshotLocation(*existing.GeoSnapshot, opts.GeoSnapshot) {
		return nil, checks, fmt.Errorf("install: changing the recorded shared Geo snapshot destination requires a verified storage migration")
	}
	effectiveProfile := resolved.EffectiveProfile
	targetVersion := strings.TrimSpace(resolved.BundleVersion)
	if targetVersion == "" {
		targetVersion = strings.TrimSpace(opts.ApplianceVersion)
	}
	if targetVersion == "" {
		return nil, checks, fmt.Errorf("install: resolved bundle version is empty")
	}
	identity, err := productconfig.ResolveApplianceIdentity(opts.ApplianceName, opts.DNSZone)
	if err != nil {
		return nil, checks, fmt.Errorf("install: %w", err)
	}
	tlsTermination := strings.ToLower(strings.TrimSpace(opts.TLSTermination))
	if tlsTermination == "" {
		tlsTermination = "traefik"
	}
	if (strings.TrimSpace(opts.TLSCertificatePath) == "") != (strings.TrimSpace(opts.TLSKeyPath) == "") {
		return nil, checks, fmt.Errorf("install: public TLS certificate and key must be supplied together")
	}
	if tlsTermination == "cloudflare" && (strings.TrimSpace(opts.TLSCertificatePath) != "" || strings.TrimSpace(opts.TLSKeyPath) != "") {
		return nil, checks, fmt.Errorf("install: public TLS certificate/key are for direct Traefik TLS; omit them with cloudflare termination")
	}
	if resolved.ChannelIntegrationsEnabled || resolved.ApplicationIdentityEnabled || resolved.ApplicationAuthEnabled {
		if strings.TrimSpace(opts.PublicOrigin) == "" {
			return nil, checks, fmt.Errorf("install: application-facing capabilities require --public-origin")
		}
		if tlsTermination != "cloudflare" && tlsTermination != "traefik" {
			return nil, checks, fmt.Errorf("install: tls termination must be traefik or cloudflare")
		}
		if tlsTermination == "cloudflare" && strings.TrimSpace(opts.CloudflaredTunnelTokenPath) == "" {
			return nil, checks, fmt.Errorf("install: cloudflare TLS termination requires --cloudflare-tunnel-token-file")
		}
		if tlsTermination == "traefik" && strings.TrimSpace(opts.CloudflaredTunnelTokenPath) != "" {
			return nil, checks, fmt.Errorf("install: --cloudflare-tunnel-token-file requires --tls-termination cloudflare")
		}
	}
	nodeIPv4 := preferredLocalIPv4(opts.TLSSANs...)
	var selectedInferenceRuntime runtimeconfig.Selection
	if resolved.InferenceEnabled {
		selectedInferenceRuntime = resolved.Runtimes["inference"]
	}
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
		return nil, checks, fmt.Errorf("install: %w", err)
	}
	preparedValuesPath, cleanupPreparedValues, err := productconfig.PrepareValuesFile(resolved.ConfigurationPath, productconfig.ValuesConfig{
		Profile:                    effectiveProfile,
		ProfileCatalog:             resolved.ProfileCatalog,
		Modules:                    resolved.Modules,
		MiniApps:                   resolved.MiniApps,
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
	})
	if err != nil {
		return nil, checks, fmt.Errorf("install: %w", err)
	}
	defer cleanupPreparedValues()
	if err := productconfig.InjectTLSSecretName(preparedValuesPath, opts.TLSSecretName); err != nil {
		return nil, checks, fmt.Errorf("install: configure TLS Secret name: %w", err)
	}
	if err := productconfig.InjectPlacementNodeName(preparedValuesPath, opts.NodeName); err != nil {
		return nil, checks, fmt.Errorf("install: %w", err)
	}
	if err := productconfig.InjectGeoSnapshotConfig(preparedValuesPath, opts.GeoSnapshot); err != nil {
		return nil, checks, fmt.Errorf("install: configure Geo snapshot: %w", err)
	}
	registryValuesPath := ""
	cleanupRegistryValues := func() {}
	if resolved.ArtifactEnabled {
		registryValuesPath, cleanupRegistryValues, err = productconfig.PrepareRegistryValuesFile(filepath.Dir(resolved.ConfigurationPath), resolved.ArtifactServerImageReference, identity.FQDN)
		if err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		defer cleanupRegistryValues()
		if err := productconfig.InjectRegistryTLSSecretName(registryValuesPath, opts.TLSSecretName); err != nil {
			return nil, checks, fmt.Errorf("install: configure registry TLS Secret: %w", err)
		}
		if err := productconfig.InjectPlacementNodeName(registryValuesPath, opts.NodeName); err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
	}
	dnsValuesPath := ""
	cleanupDNSValues := func() {}
	if resolved.DNSEnabled {
		dnsValuesPath, cleanupDNSValues, err = productconfig.PrepareDNSValuesFile(filepath.Dir(resolved.ConfigurationPath), resolved.DNSImageReference, identity.Zone, nodeIPv4)
		if err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		defer cleanupDNSValues()
		if err := productconfig.InjectPlacementNodeName(dnsValuesPath, opts.NodeName); err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
	}
	inferenceValuesPath := ""
	cleanupInferenceValues := func() {}
	if resolved.InferenceEnabled {
		inferenceValuesPath, cleanupInferenceValues, err = productconfig.PrepareInferenceValuesFileForNode(filepath.Dir(resolved.ConfigurationPath), resolved.InferenceImageReference, resolved.InferenceManagerImageReference, openWebUIImageReference, openWebUIGatewayImageReference, resolved.Runtimes["inference"], opts.NodeName)
		if err != nil {
			return nil, checks, fmt.Errorf("install: %w", err)
		}
		defer cleanupInferenceValues()
	}
	if resolved.InferenceEnabled {
		if err := o.EnsureOwnedDir(hostdirs.InferenceModelsDir, hostdirs.InferenceDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.WorkspaceDirMode); err != nil {
			return nil, checks, fmt.Errorf("install: prepare inference models directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "inference-models-directory-owned", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", hostdirs.InferenceModelsDir, hostdirs.InferenceDirOwnerUID, hostdirs.ApplianceSharedFSGID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	if err := o.EnsureOwnedDir(hostdirs.BlobStorageDir, hostdirs.BlobStorageDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.WorkspaceDirMode); err != nil {
		return nil, checks, fmt.Errorf("install: prepare blob storage directory: %w", err)
	}
	// A local PostgreSQL dependency uses a static hostPath PV. Kubernetes does
	// not reliably apply fsGroup ownership to a pre-existing hostPath, and the
	// PostgreSQL container intentionally runs as its own non-root UID. Prepare
	// the private directory before Helm creates the PV rather than allowing a
	// CrashLoopBackOff with a permission error on first boot.
	if resolved.PostgresImageReference != "" && cnpg == nil {
		databaseDir := strings.TrimSpace(opts.ControlPlaneDatabaseDataDir)
		if databaseDir == "" {
			databaseDir = hostdirs.ControlPlaneDatabaseDataDir
		}
		if err := o.EnsureOwnedDir(databaseDir, hostdirs.ControlPlaneDatabaseDirOwnerUID, hostdirs.ControlPlaneDatabaseDirOwnerUID, hostdirs.PrivateServiceDirMode); err != nil {
			return nil, checks, fmt.Errorf("install: prepare control-plane database directory: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "controlplane-database-directory-owned", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", databaseDir, hostdirs.ControlPlaneDatabaseDirOwnerUID, hostdirs.ControlPlaneDatabaseDirOwnerUID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	checks = append(checks, evidence.Check{
		ID: "blob-storage-directory-owned", Category: "host", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("%s owned by %d:%d", hostdirs.BlobStorageDir, hostdirs.BlobStorageDirOwnerUID, hostdirs.ApplianceSharedFSGID),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	// Host-visible metadata-bundle tree: extract before Helm so Automation
	// Runtime mounts a real initial active policy (not only the embedded
	// fallback) and so the selected appliance profile is validated against
	// the policy catalog fail-closed.
	metadataBundlesDir := strings.TrimSpace(opts.MetadataBundlesDir)
	if metadataBundlesDir == "" {
		metadataBundlesDir = hostdirs.MetadataBundlesDir
	}
	if err := o.EnsureOwnedDir(metadataBundlesDir, hostdirs.AutomationRuntimeDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.SharedWritableDirMode); err != nil {
		return nil, checks, fmt.Errorf("install: prepare metadata-bundles directory: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "metadata-bundles-directory-owned", Category: "host", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("%s owned by %d:%d", metadataBundlesDir, hostdirs.AutomationRuntimeDirOwnerUID, hostdirs.ApplianceSharedFSGID),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	metadataVersion, metadataDigest, err := stageMetadataBundle(
		resolved.MetadataBundleArchivePath,
		filepath.Join(filepath.Dir(opts.InstalledStatePath), "metadata-bundles"),
		metadataBundlesDir,
		effectiveProfile,
	)
	if err != nil {
		return nil, checks, fmt.Errorf("install: stage metadata bundle: %w", err)
	}
	checks = append(checks, evidence.Check{
		ID: "metadata-bundle-staged", Category: "manifest", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("staged and extracted metadata bundle %s (profile %s validated)", metadataVersion, effectiveProfile),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})

	signal, err := o.K3s.DetectService(opts.K3sUnitName)
	if err != nil {
		return nil, checks, fmt.Errorf("install: detect k3s service: %w", err)
	}

	// Ownership gate before host DNS prep and other host mutations: a live
	// owned appliance holds product CoreDNS on :53. Refuse reuse/upgrade so
	// callers uninstall first and reinstall cleanly (in-place public upgrade
	// is not the supported reinstall path for now).
	if existing != nil && existing.K3sOwnership.Owned && !signal.Detected && k3sArtifactsAbsent(opts.K3sUnitPath, opts.K3sBinaryDestPath, opts.K3sConfigPath) {
		if err := os.Remove(opts.InstalledStatePath); err != nil && !os.IsNotExist(err) {
			return nil, checks, fmt.Errorf("install: remove stale installed-state: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "k3s-stale-ownership-cleared", Category: "k3s", Status: evidence.StatusPass,
			Message:   "installed-state recorded owned K3s, but the K3s service, unit, binary, and config are absent; stale ownership record removed before fresh install",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		existing = nil
	}
	// A stale installed-state receipt cannot authorize overwriting durable
	// PostgreSQL state. Check after the stale-receipt path has made its final
	// ownership decision; otherwise that receipt would suppress the fresh
	// install protection.
	if resolved.PostgresImageReference != "" && existing == nil {
		databaseDir := strings.TrimSpace(opts.ControlPlaneDatabaseDataDir)
		if databaseDir == "" {
			databaseDir = hostdirs.ControlPlaneDatabaseDataDir
		}
		// A failed finalize can leave PostgreSQL data without an installed-state
		// receipt. factory-reset is refused while the staging receipt exists, so
		// retry would be stuck. Drop only data created after the stage began.
		// Anything older predates this uncommitted install and stays put.
		if embeddedFinalize && bootstrapMode == BootstrapFresh {
			staged, err := clustertopology.LoadBootstrapState(filepath.Join(filepath.Dir(opts.InstalledStatePath), "cluster-bootstrap-state.json"))
			if err != nil {
				return nil, checks, fmt.Errorf("install: load embedded-etcd bootstrap receipt: %w", err)
			}
			discarded, err := discardUncommittedEmbeddedEtcdDatabase(databaseDir, staged)
			if err != nil {
				return nil, checks, fmt.Errorf("install: discard uncommitted control-plane database: %w", err)
			}
			if discarded {
				checks = append(checks, evidence.Check{
					ID: "controlplane-database-uncommitted-removed", Category: "backup-restore", Status: evidence.StatusPass,
					Message:   "removed control-plane database data left by a failed finalize that never wrote installed-state",
					Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
				})
				if err := o.EnsureOwnedDir(databaseDir, hostdirs.ControlPlaneDatabaseDirOwnerUID, hostdirs.ControlPlaneDatabaseDirOwnerUID, hostdirs.PrivateServiceDirMode); err != nil {
					return nil, checks, fmt.Errorf("install: prepare control-plane database directory: %w", err)
				}
			}
		}
		nonEmpty, err := nonEmptyDirectory(databaseDir)
		if err != nil {
			return nil, checks, fmt.Errorf("install: inspect control-plane database directory: %w", err)
		}
		// Recovery mode deliberately restores into the existing database
		// domain after PostgreSQL is brought up. The fresh-install guard must
		// not reject the very data that the verified recovery set is meant to
		// preserve.
		if nonEmpty && bootstrapMode != BootstrapRestoreRecoverySet {
			if embeddedFinalize {
				return nil, checks, fmt.Errorf("install: control-plane database directory %s already contains data from before this embedded-etcd stage; preserve it through --bootstrap-mode restore-recovery-set, or remove that directory explicitly before a fresh finalize. factory-reset is unavailable while the staging receipt exists", databaseDir)
			}
			return nil, checks, fmt.Errorf("install: control-plane database directory %s already contains data; preserve it only through --bootstrap-mode restore-recovery-set, or run factory-reset with an explicit data-loss acknowledgement before a fresh install", databaseDir)
		}
		if bootstrapMode == BootstrapFresh {
			dir := databaseDir
			rollbacks = append(rollbacks, func() error {
				return removeInstallOwnedDirectory(dir)
			})
		}
	}
	if existing == nil && signal.Detected && signal.Active {
		var stagedNamespaces []string
		if embeddedFinalize {
			// The coordinator verified the signed staging receipt and live nodes
			// before entering Install. A previous finalize can have deployed
			// the product's split release namespaces before writing installed-state.
			stagedNamespaces = productconfig.ProductNamespaces(opts.ChartNamespace)
			if cnpg != nil {
				stagedNamespaces = append(stagedNamespaces, CNPGNamespace)
			}
		}
		healthy, foreignNamespaces, inspectErr := k3s.InspectCluster(ctx, o.ClusterRun, opts.KubeconfigPath, opts.ChartNamespace, stagedNamespaces...)
		if inspectErr != nil {
			return nil, checks, fmt.Errorf("install: inspect existing cluster: %w", inspectErr)
		}
		signal.Healthy = healthy
		signal.ForeignNamespaces = foreignNamespaces
		if runningVersion, versionErr := o.K3s.Version(opts.K3sBinaryDestPath); versionErr == nil {
			signal.RunningVersion = runningVersion
		}
	}
	decision, reason := k3s.DecideOwnership(targetVersion, existing, signal, opts.PriorInstallAttempted, opts.ForceAdopt)
	if decision != k3s.DecisionFreshInstall && decision != k3s.DecisionAdoptExisting {
		return nil, checks, fmt.Errorf("install: refusing to install (%s): %s", decision, reason)
	}
	checks = append(checks, evidence.Check{
		ID: "k3s-ownership-decision", Category: "k3s", Status: evidence.StatusPass,
		Message: fmt.Sprintf("%s: %s", decision, reason), Timestamp: time.Now().UTC(),
		Idempotent: true, SecretsRedacted: true,
	})

	requiredPorts := append([]int{}, preflight.RequiredPorts...)
	if resolved.DNSEnabled {
		// Ubuntu's systemd-resolved stub owns 127.0.0.53:53 and blocks any
		// wildcard bind on :53. Free that before preflight so the port-53
		// check reflects the post-prep host, and so CoreDNS can start.
		// Also seed /etc/hosts: after the stub is gone, short names that only
		// resolved via MagicDNS/stub would fail internal-dns-resolvable.
		// NewOrchestrator wires PrepareHostDNS; tests leave it nil as a no-op.
		if o.PrepareHostDNS != nil {
			prep, prepErr := o.PrepareHostDNS(hostDNSPrepareConfig(opts))
			if prepErr != nil {
				return nil, checks, fmt.Errorf("install: prepare host for LAN DNS on port 53: %w", prepErr)
			}
			if prep.Changed {
				if o.RestoreHostDNS != nil {
					rollbacks = append(rollbacks, o.RestoreHostDNS)
				}
				msg := "prepared host for LAN DNS (systemd-resolved stub disabled and/or node hostname seeded in /etc/hosts)"
				checks = append(checks, evidence.Check{
					ID: "host-dns-stub-disabled", Category: "host", Status: evidence.StatusPass,
					Message:   msg,
					Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
				})
			}
		}
		requiredPorts = append(requiredPorts, 53)
	}
	facts, err := o.DetectHost(host.Options{DataDir: opts.K3sDataDir, RequiredPorts: requiredPorts})
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: detect host: %w", err), runRollbacks())
	}
	if signal.Detected && signal.Active {
		// K3s already owns the baseline API/CNI ports; clear those so
		// adopt/reinstall is not blocked. Port 53 is appliance DNS, not
		// K3s, so keep any remaining conflict visible.
		for _, port := range preflight.RequiredPorts {
			delete(facts.PortsInUse, port)
		}
	}
	preflightChecks := preflight.Run(facts)
	checks = append(checks, toEvidenceChecks(preflightChecks)...)
	if overall := preflight.OverallStatus(preflightChecks); (overall == preflight.StatusOperatorAction || overall == preflight.StatusUnsupported) && !(embeddedFinalize && signal.Active) {
		return nil, checks, failInstall(fmt.Errorf("install: preflight blocked with status %q; resolve reported findings before installing", overall), runRollbacks())
	}
	if embeddedFinalize && signal.Active {
		checks = append(checks, evidence.Check{
			ID: "embedded-etcd-stage-preflight-reused", Category: "k3s", Status: evidence.StatusPass,
			Message:   "reused the completed embedded-etcd stage preflight for active K3s finalization",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	baselineCheck := CheckBundleHostBaseline(facts, resolved.HostBaseline)
	checks = append(checks, baselineCheck)
	if baselineCheck.Status != evidence.StatusPass {
		return nil, checks, failInstall(fmt.Errorf("install: target host does not match the signed bundle baseline"), runRollbacks())
	}
	if selected, ok := resolved.Runtimes["inference"]; ok {
		if err := runtimeconfig.ValidateTargetArchitecture(selected, facts.Arch); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
		}
		checks = append(checks, evidence.Check{
			ID: "inference-runtime-architecture-match", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("inference package %s targets host architecture %s", selected.Package, facts.Arch),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	{
		// Foundation stages host packages that support mDNS. The lan-discovery
		// capability controls activation. Wi-Fi services remain disabled unless
		// their host APIs are enabled by a profile that includes host.
		if resolved.HostPackagesRootDir == "" {
			return nil, checks, failInstall(fmt.Errorf("install: foundation mDNS requires host-packages"), runRollbacks())
		}
		installHostPackages := o.InstallHostPackages
		if installHostPackages == nil {
			installHostPackages = func(hostpackages.InstallSpec) (func() error, error) {
				return func() error { return nil }, nil
			}
		}
		serviceName := ""
		if resolved.LANDiscoveryEnabled {
			serviceName = hostpackages.MDNSServiceName
		}
		hostPackagesRollback, err := installHostPackages(hostpackages.InstallSpec{
			RootDir: resolved.HostPackagesRootDir, OS: facts.OS, OSVersion: facts.OSVersion, Arch: facts.Arch,
			ServiceName: serviceName,
		})
		if err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: install host packages: %w", err), runRollbacks())
		}
		rollbacks = append(rollbacks, hostPackagesRollback)
		checks = append(checks, evidence.Check{
			ID: "host-packages-installed", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("installed offline host packages from %s for foundation mDNS; Wi-Fi services remain off until enabled via host APIs", resolved.HostPackagesRootDir),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	// A fresh install always installs K3s. Adopting an existing cluster
	// only touches K3s if the running version doesn't match the target's
	// pinned version; a matching version is left alone entirely, and we
	// never register a stop-on-rollback for a service we didn't start.
	needsK3sInstall := decision == k3s.DecisionFreshInstall || signal.RunningVersion != resolved.Compatibility.K3sVersion
	if needsK3sInstall {
		// KillMode=process leaves containerd-shim orphans across stop /
		// uninstall. Clear them (and stale CNI) before (re)starting so
		// the new process does not inherit a split-brain runtime that
		// breaks ClusterIP routing and PVC provisioning.
		if !signal.Active {
			if err := o.K3s.CleanupNodeNetwork(opts.K3sCNINetworkDir, opts.K3sCNIInterfaces); err != nil {
				return nil, checks, fmt.Errorf("install: clean leftover k3s runtime before start: %w", err)
			}
		}
		// Uninstall preserves /var/lib/rancher/k3s by design. A fresh
		// reinstall that pins cluster-cidr (10.44/16 so 10.42 is free for
		// WiFi AP) against leftover etcd/node PodCIDR 10.42.0.0/24 makes
		// flannel exit and containerd disappear mid image-preload. Wipe
		// the K3s data dir only for DecisionFreshInstall.
		if decision == k3s.DecisionFreshInstall {
			if err := wipeK3sDataDir(opts.K3sDataDir); err != nil {
				return nil, checks, failInstall(fmt.Errorf("install: reset k3s data dir for fresh install: %w", err), runRollbacks())
			}
			checks = append(checks, evidence.Check{
				ID: "k3s-data-dir-reset", Category: "k3s", Status: evidence.StatusPass,
				Message:   fmt.Sprintf("reset k3s data directory %s for fresh cluster network params", opts.K3sDataDir),
				Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
		}
		if err := o.K3s.WriteConfig(opts.K3sConfigPath, k3s.Config{
			NodeName:    opts.NodeName,
			DataDir:     opts.K3sDataDir,
			TLSSANs:     opts.TLSSANs,
			ClusterCIDR: k3s.DefaultClusterCIDR,
			ServiceCIDR: k3s.DefaultServiceCIDR,
			ClusterInit: opts.ClusterInit,
		}); err != nil {
			return nil, checks, fmt.Errorf("install: write k3s config: %w", err)
		}
		if err := writeImagePullRegistries(o, opts, &checks); err != nil {
			return nil, checks, err
		}
		if err := o.K3s.WriteUnit(opts.K3sUnitPath, k3s.UnitConfig{
			BinaryPath: opts.K3sBinaryDestPath,
			ConfigPath: opts.K3sConfigPath,
		}); err != nil {
			return nil, checks, fmt.Errorf("install: write k3s unit: %w", err)
		}
		if err := o.K3s.InstallBinary(resolved.K3sBinaryPath, opts.K3sBinaryDestPath); err != nil {
			return nil, checks, fmt.Errorf("install: install k3s binary: %w", err)
		}
		if err := o.K3s.EnsureKubectlSymlink(opts.K3sBinaryDestPath, opts.KubectlSymlinkPath); err != nil {
			return nil, checks, fmt.Errorf("install: create kubectl symlink: %w", err)
		}

		if err := o.K3s.EnableAndStart(opts.K3sUnitName); err != nil {
			return nil, checks, fmt.Errorf("install: start k3s: %w", err)
		}
		// A later failure must revert the host all the way back to "no
		// K3s detected," not just stopped: DetectService's presence
		// check reads systemd's unit-file cache, which stays populated
		// (and DecideOwnership keeps rejecting future install attempts
		// with requires-force-adopt) unless the unit file is actually
		// removed and the cache refreshed, exactly like teardown does.
		rollbacks = append(rollbacks, func() error {
			var errs []error
			if err := o.K3s.Stop(opts.K3sUnitName); err != nil {
				errs = append(errs, err)
			}
			if err := o.K3s.CleanupNodeNetwork(opts.K3sCNINetworkDir, opts.K3sCNIInterfaces); err != nil {
				errs = append(errs, err)
			}
			if err := o.K3s.RemoveKubectlSymlink(opts.K3sBinaryDestPath, opts.KubectlSymlinkPath); err != nil {
				errs = append(errs, err)
			}
			removePaths := []string{opts.K3sUnitPath, opts.K3sBinaryDestPath, opts.K3sConfigPath}
			if p := strings.TrimSpace(opts.K3sRegistriesPath); p != "" {
				removePaths = append(removePaths, p)
			}
			for _, path := range removePaths {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					errs = append(errs, err)
				}
			}
			if err := o.K3s.DaemonReload(); err != nil {
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		})
	} else if err := writeImagePullRegistries(o, opts, &checks); err != nil {
		return nil, checks, err
	} else if strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
		// registries.yaml is read at K3s start; restart so an adopted
		// cluster picks up a newly written pull-registry config.
		if err := o.K3s.Restart(opts.K3sUnitName); err != nil {
			return nil, checks, fmt.Errorf("install: restart k3s after registries.yaml: %w", err)
		}
		checks = append(checks, evidence.Check{
			ID: "k3s-registries-restart", Category: "k3s", Status: evidence.StatusPass,
			Message: "k3s restarted to load image-pull registries.yaml", Timestamp: time.Now().UTC(),
			Idempotent: true, SecretsRedacted: true,
		})
	}

	importer := &images.Importer{Run: o.ImagesRun, Namespace: "k8s.io"}

	// systemd reports the unit "started" as soon as the process launches,
	// well before K3s's embedded containerd actually accepts connections
	// on its socket; without this wait, PreloadAll below can hit a raw
	// "connection refused" on a freshly (re)started K3s.
	if err := importer.WaitReady(ctx, containerdReadyTimeout, containerdReadyPollInterval); err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
	}

	imgs := append(append([]images.Image{}, resolved.K3sImages...), resolved.FilterOCIImages(resolved.OCIImages)...)
	preloadResult, err := importer.PreloadAll(ctx, imgs)
	checks = append(checks, preloadResult.Checks...)
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
	}
	rollbacks = append(rollbacks, func() error { return importer.Rollback(ctx, preloadResult.NewlyImported) })

	readinessChecks, err := helm.EnsureClusterBaseline(ctx, o.HelmRun, opts.KubeconfigPath, preparedValuesPath)
	checks = append(checks, readinessChecks...)
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
	}
	dnsChecks, dnsErr := EnsureInventoryCoreDNS(ctx, o.HelmRun, opts.KubeconfigPath, embeddedInventory)
	checks = append(checks, dnsChecks...)
	if dnsErr != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", dnsErr), runRollbacks())
	}
	if resolved.InferenceEnabled {
		if err := cluster.LabelInferenceNode(ctx, o.HelmRun, opts.KubeconfigPath, opts.NodeName); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
		}
	}
	// The initial appliance is still a cluster. Record its immutable Kubernetes
	// node UID now that the API is live; node names remain placement-only.
	controlPlaneNodeUID, err := cluster.NodeUID(ctx, o.HelmRun, opts.KubeconfigPath, opts.NodeName)
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", err), runRollbacks())
	}

	// Accelerated inference (and GPU-enabled standard) needs the host NVIDIA
	// toolkit wired into K3s containerd before engine pods request RuntimeClass
	// nvidia. Host GPU presence was already gated in PrepareInferenceValuesFile.
	if resolved.InferenceEnabled && productconfig.HostNVIDIAAvailable() {
		if err := nvidia.EnsureK3sRuntime(ctx, o.HelmRun, opts.KubeconfigPath, nvidia.DefaultContainerdConfig, opts.K3sUnitName, o.K3s.Restart); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: configure NVIDIA runtime for K3s: %w", err), runRollbacks())
		}
		if err := importer.WaitReady(ctx, containerdReadyTimeout, containerdReadyPollInterval); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: containerd not ready after NVIDIA runtime configure: %w", err), runRollbacks())
		}
		checks = append(checks, evidence.Check{
			ID: "nvidia-k3s-runtime", Category: "inference", Status: evidence.StatusPass,
			Message:   "configured NVIDIA container runtime for K3s and applied RuntimeClass nvidia",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	// Publish https://10.42.0.1/ and every configured server LAN IPv4 as
	// Traefik externalIPs so kube-proxy forwards management traffic to the
	// Traefik pod. The embedded-etcd K3s configuration enables ServiceLB on every
	// topology server; this still is not an application-HA guarantee. Host-native
	// Cloudflare connectors use a scoped local Traefik endpoint redirect on 127.0.0.1; Kubernetes
	// rejects loopback values in Service.spec.externalIPs.
	traefikLBCheck, traefikLBErr := helm.EnsureTraefikManagementExternalIPs(ctx, o.HelmRun, opts.KubeconfigPath, hostdns.ManagementIngressIPv4s(opts.Deployment.LANIngressVIP(), opts.TLSSANs...)...)
	checks = append(checks, traefikLBCheck)
	if traefikLBErr != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", traefikLBErr), runRollbacks())
	}
	traefikTimeoutCheck, traefikTimeoutErr := helm.EnsureTraefikTransferTimeouts(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityPlaintextHTTP, resolved.ProfileCatalog), helm.TraefikPlacement{BootstrapNode: opts.NodeName, Nodes: embeddedInventory.NodeNames(), Replicas: opts.Deployment.IngressReplicas(len(embeddedInventory.Nodes))})
	checks = append(checks, traefikTimeoutCheck)
	if traefikTimeoutErr != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", traefikTimeoutErr), runRollbacks())
	}
	if len(embeddedInventory.Nodes) > 0 {
		if err := helm.EnsureTraefikServiceLB(ctx, o.HelmRun, opts.KubeconfigPath, embeddedInventory.NodeNames()); err != nil {
			return nil, checks, failInstall(err, runRollbacks())
		}
		vipCheck, vipErr := helm.EnsureLANIngressVIP(ctx, o.HelmRun, opts.KubeconfigPath, helm.LANIngressVIP{
			Address: opts.Deployment.LANIngressVIP(), Interface: opts.Deployment.LANIngressInterface(), ImageReference: resolved.LANVIPImageReference, Nodes: embeddedInventory.NodeNames(),
		})
		checks = append(checks, vipCheck)
		if vipErr != nil {
			return nil, checks, failInstall(vipErr, runRollbacks())
		}
	}
	applier := &helm.Applier{Run: o.HelmRun, Kubeconfig: opts.KubeconfigPath}

	// Private LAN registry credentials are namespaced. Mirror dockerconfig into
	// every product namespace (controlplane, apps, artifacts, dns,
	// inference — never kube-system) and wire chart imagePullSecrets.
	if strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
		if err := productconfig.InjectImagePullSecrets(preparedValuesPath, productconfig.ImagePullSecretName); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: inject image-pull secrets into values: %w", err), runRollbacks())
		}
		for _, valuesPath := range []string{registryValuesPath, dnsValuesPath, inferenceValuesPath} {
			if strings.TrimSpace(valuesPath) == "" {
				continue
			}
			if err := productconfig.InjectImagePullSecrets(valuesPath, productconfig.ImagePullSecretName); err != nil {
				return nil, checks, failInstall(fmt.Errorf("install: inject image-pull secrets into %s: %w", valuesPath, err), runRollbacks())
			}
		}
		imagePullSecrets, imagePullErr := helm.EnsureImagePullSecrets(ctx, o.HelmRun, opts.KubeconfigPath, opts.ImagePullRegistry,
			productconfig.ProductNamespacesForImagePullPreflight(opts.ChartNamespace)...)
		checks = append(checks, imagePullSecrets.Checks...)
		if imagePullErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", imagePullErr), runRollbacks())
		}
		rollbacks = append(rollbacks, imagePullSecrets.Cleanup)
	}

	aceSystemValuesPath, cleanupAceSystemValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceSystemOverlay())
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare ace-control values: %w", err), runRollbacks())
	}
	defer cleanupAceSystemValues()
	const bootstrapConfigurationSecret = "controlplane-bootstrap-configuration"
	if bootstrapMode == BootstrapRestoreConfig || (bootstrapMode == BootstrapRestoreRecoverySet && len(opts.BootstrapConfigurationPayload) > 0) {
		if err := productconfig.InjectBootstrapConfigurationSecret(aceSystemValuesPath, bootstrapConfigurationSecret); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: configure bootstrap payload mount: %w", err), runRollbacks())
		}
	}
	aceInfraValuesPath, cleanupAceInfraValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceInfraOverlay())
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare ace-infra values: %w", err), runRollbacks())
	}
	defer cleanupAceInfraValues()
	aceAppCoreValuesPath, cleanupAceAppCoreValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceAppCoreOverlay())
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare ace-core values: %w", err), runRollbacks())
	}
	defer cleanupAceAppCoreValues()
	aceAppsValuesPath, cleanupAceAppsValues, err := productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.AceAppsOverlay(resolved.GeoEnabled))
	if err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare ace-apps values: %w", err), runRollbacks())
	}
	defer cleanupAceAppsValues()
	dnsSupportValuesPath := ""
	cleanupDNSSupportValues := func() {}
	if resolved.DNSEnabled {
		var prepErr error
		dnsSupportValuesPath, cleanupDNSSupportValues, prepErr = productconfig.PrepareValuesOverlayFile(preparedValuesPath, rolloutsets.DNSSupportOverlay())
		if prepErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: prepare dns-support values: %w", prepErr), runRollbacks())
		}
		defer cleanupDNSSupportValues()
	}

	ownedDirs := hostdirs.ServiceLogDirs(
		resolved.ArtifactEnabled,
		resolved.FilesEnabled,
		resolved.DNSEnabled,
		resolved.InferenceEnabled,
		resolved.HostEnabled,
		resolved.AutomationsEnabled,
		resolved.GeoEnabled,
	)
	ownedDirs = append(ownedDirs, hostdirs.ApplicationLogDirs(resolved.OfferingEnabled(), resolved.ProviderManagementEnabled)...)
	ownedDirs = append(ownedDirs, hostdirs.GeoSnapshotDirs(resolved.GeoEnabled)...)
	ownedDirs = append(ownedDirs, resolved.MiniAppLogDirs()...)
	for _, dir := range ownedDirs {
		if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: prepare owned directory %s: %w", dir.Path, err), runRollbacks())
		}
		checks = append(checks, evidence.Check{
			ID: dir.CheckID, Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d", dir.Path, dir.UID, dir.GID),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	for _, file := range hostdirs.ServiceLogFiles(
		resolved.ArtifactEnabled,
		resolved.FilesEnabled,
		resolved.DNSEnabled,
		resolved.InferenceEnabled,
		resolved.HostEnabled,
	) {
		if o.EnsureOwnedFile == nil {
			continue
		}
		if err := o.EnsureOwnedFile(file.Path, file.UID, file.GID, file.Mode); err != nil {
			return nil, checks, fmt.Errorf("install: prepare service log file %s: %w", file.Path, err)
		}
		checks = append(checks, evidence.Check{
			ID: file.CheckID, Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("%s owned by %d:%d mode %04o", file.Path, file.UID, file.GID, file.Mode.Perm()),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}
	{
		installHostAgent := o.InstallHostAgent
		if installHostAgent == nil {
			installHostAgent = func(hostagent.InstallSpec) (func() error, error) {
				return func() error { return nil }, nil
			}
		}
		hostAgentRollback, err := installHostAgent(hostagent.InstallSpec{
			SourceBinaryPath: resolved.HostAgentBinaryPath,
			BinaryDestPath:   opts.HostAgentBinaryDestPath,
			UnitPath:         opts.HostAgentUnitPath,
			UnitName:         opts.HostAgentUnitName,
			SocketPath:       opts.HostAgentSocketPath,
			LogPath:          opts.HostAgentLogPath,
		})
		if err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: install host agent: %w", err), runRollbacks())
		}
		rollbacks = append(rollbacks, hostAgentRollback)
		checks = append(checks, evidence.Check{
			ID: "host-agent-installed", Category: "host", Status: evidence.StatusPass,
			Message:   fmt.Sprintf("host agent installed at %s and running via %s", opts.HostAgentBinaryDestPath, opts.HostAgentUnitName),
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		// Reset optional Wi-Fi modes and stale host state. mDNS is then enabled
		// only when the selected profile declares lan-discovery.
		ensureDay2Off := o.EnsureDay2FeaturesDisabled
		if ensureDay2Off == nil {
			ensureDay2Off = hostagent.EnsureDay2FeaturesDisabled
		}
		if err := ensureDay2Off(ctx, opts.HostAgentSocketPath); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: reset day-2 host features off: %w", err), runRollbacks())
		}
		checks = append(checks, evidence.Check{
			ID: "host-wifi-features-off", Category: "host", Status: evidence.StatusPass,
			Message:   "host client Wi-Fi and Wi-Fi AP disabled (enable via Admin UI after first admin login)",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
		if resolved.LANDiscoveryEnabled {
			enableMDNS := o.EnsureMDNSEnabled
			if enableMDNS == nil {
				enableMDNS = hostagent.EnsureMDNSEnabled
			}
			if err := enableMDNS(ctx, opts.HostAgentSocketPath, identity.Name); err != nil {
				return nil, checks, failInstall(fmt.Errorf("install: enable lan-discovery mDNS: %w", err), runRollbacks())
			}
			checks = append(checks, evidence.Check{
				ID: "host-mdns-enabled", Category: "host", Status: evidence.StatusPass,
				Message:   "lan-discovery mDNS enabled for appliance discovery",
				Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
		} else {
			checks = append(checks, evidence.Check{
				ID: "host-mdns-disabled", Category: "host", Status: evidence.StatusPass,
				Message:   "lan-discovery capability is not enabled; host mDNS remains disabled",
				Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
			})
		}
	}
	if strings.TrimSpace(opts.CloudflaredTunnelTokenPath) != "" {
		if !resolved.ChannelIntegrationsEnabled && !resolved.ApplicationIdentityEnabled && !resolved.ApplicationAuthEnabled {
			return nil, checks, failInstall(fmt.Errorf("install: Cloudflare Tunnel connector requires an application-facing capability"), runRollbacks())
		}
		if strings.TrimSpace(resolved.CloudflaredBinaryPath) == "" {
			return nil, checks, failInstall(fmt.Errorf("install: local Cloudflare Tunnel requested but the signed bundle has no cloudflared binary"), runRollbacks())
		}
		installCloudflared := o.InstallCloudflared
		if installCloudflared == nil {
			installCloudflared = func(cloudflared.InstallSpec) (func() error, error) { return func() error { return nil }, nil }
		}
		ingressReplicas := opts.Deployment.IngressReplicas(len(embeddedInventory.Nodes))
		cloudflaredRollback, err := installCloudflared(cloudflared.InstallSpec{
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
			return nil, checks, failInstall(fmt.Errorf("install: install Cloudflare Tunnel connector: %w", err), runRollbacks())
		}
		rollbacks = append(rollbacks, cloudflaredRollback)
		checks = append(checks, evidence.Check{
			ID: "cloudflared-installed", Category: "host", Status: evidence.StatusPass,
			Message:   "local Cloudflare Tunnel connector installed with a release-owned localhost origin redirect to a ready local Traefik endpoint; tunnel token remains redacted",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	} else {
		checks = append(checks, evidence.Check{
			ID: "cloudflared-not-configured", Category: "host", Status: evidence.StatusPass,
			Message:   "Cloudflare Tunnel connector not configured (expected for cloud installs)",
			Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
		})
	}

	if opts.BootstrapRuntimeState != nil && !portablePhase.Ready {
		if err := verifyPortableWriterFence(ctx, o.HelmRun, opts.KubeconfigPath); err != nil {
			return nil, checks, err
		}
		if err := o.restorePortableSecrets(ctx, opts); err != nil {
			return nil, checks, err
		}
	}
	if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, helm.RestrictedNamespaceLabels()); err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare infrastructure namespace: %w", err), runRollbacks())
	}
	if opts.BootstrapRuntimeState != nil && !portablePhase.Ready {
		if err := recoveryset.RestoreProviderSecrets(ctx, o.HelmRun, opts.KubeconfigPath, *opts.BootstrapRuntimeState); err != nil {
			return nil, checks, err
		}
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && opts.BootstrapBlobRestorePath != "" && !portablePhase.Ready {
		if err := restoreBootstrapBlobStorage(opts.BootstrapBlobRestorePath, hostdirs.BlobStorageDir); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: restore system-backup blob storage: %w", err), runRollbacks())
		}
		checks = append(checks, evidence.Check{ID: "system-backup-blob-storage-restored", Category: "backup-restore", Status: evidence.StatusPass, Message: "verified blob-storage artifact restored before blob-storage deployment", Timestamp: time.Now().UTC(), Idempotent: false, SecretsRedacted: true})
	}

	aceInfraRelease := helm.ChartRelease{
		Name:       rolloutsets.AceInfraReleaseName,
		ChartPath:  resolved.ChartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceInfraValuesPath,
	}
	aceSystemRelease := helm.ChartRelease{
		Name:       opts.ChartReleaseName,
		ChartPath:  resolved.ChartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceSystemValuesPath,
		GeoEnabled: resolved.GeoEnabled,
	}
	aceAppCoreRelease := helm.ChartRelease{
		Name:       rolloutsets.AceAppCoreReleaseName,
		ChartPath:  resolved.ChartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceAppCoreValuesPath,
	}
	aceAppsRelease := helm.ChartRelease{
		Name:       rolloutsets.AceAppsReleaseName,
		ChartPath:  resolved.ChartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: aceAppsValuesPath,
		GeoEnabled: resolved.GeoEnabled,
	}
	dnsSupportRelease := helm.ChartRelease{
		Name:       rolloutsets.DNSSupportReleaseName,
		ChartPath:  resolved.ChartPath,
		Namespace:  opts.ChartNamespace,
		ValuesPath: dnsSupportValuesPath,
	}

	if cnpg != nil {
		if err := PrepareCNPGStorage(ctx, o.HelmRun, opts.KubeconfigPath, cnpg); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: CNPG storage: %w", err), cleanupOnFailure())
		}
		operatorRelease, cleanupOperatorValues, err := CNPGOperatorRelease(cnpg)
		if err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		defer cleanupOperatorValues()
		result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, operatorRelease)
		checks = append(checks, result.checks...)
		if result.err != nil {
			return nil, checks, failInstall(result.err, cleanupOnFailure())
		}
		// Do not uninstall the operator during rollback after a database has
		// been provisioned; the retained local volumes require its lifecycle.
		operatorChecks, err := WaitCNPGOperator(ctx, o.HelmRun, opts.KubeconfigPath, cnpg.Inventory)
		checks = append(checks, operatorChecks...)
		if err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
	}
	if err := PrepareInfrastructureStorage(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory); err != nil {
		return nil, checks, failInstall(err, cleanupOnFailure())
	}
	set1Releases := []helm.ChartRelease{aceInfraRelease}
	if resolved.MessageBrokerChartPath != "" {
		broker, cleanup, err := BrokerRelease(resolved, opts.Deployment, embeddedInventory, preparedValuesPath)
		if err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		defer cleanup()
		set1Releases = append(set1Releases, broker)
	}
	for _, rel := range set1Releases {
		result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, rel)
		checks = append(checks, result.checks...)
		// Preserve the CNPG Cluster and its PVC bindings across interrupted
		// installs. Reapplying the same release is the supported retry path.
		rollback := result.rollback
		if (cnpg != nil && rel.Name == aceInfraRelease.Name) || (opts.Deployment.UsesRetainedMessaging() && rel.Name == messageBrokerReleaseName) {
			rollback = nil
		}
		if result.err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", result.err), cleanupOnFailure(rollback))
		}
		if rollback != nil {
			rollbacks = append(rollbacks, rollback)
		}
	}

	ready, waitErr := WaitBlobProvider(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory)
	checks = append(checks, ready)
	if waitErr != nil {
		blobDiag := aceInfraRelease
		blobDiag.Namespace = productconfig.InfrastructureNamespace
		checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, blobDiag)...)
		return nil, checks, failInstall(fmt.Errorf("install: wait for blob storage: %w", waitErr), cleanupOnFailure())
	}
	if resolved.PostgresImageReference != "" {
		ready, waitErr = WaitPostgresProvider(ctx, o.HelmRun, opts.KubeconfigPath, resolved, cnpg)
		checks = append(checks, ready)
		if waitErr != nil {
			postgresDiag := aceInfraRelease
			postgresDiag.Namespace = productconfig.InfrastructureNamespace
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, postgresDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for PostgreSQL: %w", waitErr), cleanupOnFailure())
		}
		databaseReplica, databaseReplicaErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath,
			productconfig.InfrastructureNamespace, opts.ChartNamespace, "controlplane-database-connection")
		checks = append(checks, databaseReplica.Checks...)
		if databaseReplicaErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", databaseReplicaErr), cleanupOnFailure(databaseReplica.Cleanup))
		}
		rollbacks = append(rollbacks, databaseReplica.Cleanup)
		if err := ProvisionMiniAppDatabases(ctx, o.HelmRun, nil, opts.KubeconfigPath, resolved.MiniApps, cnpg != nil); err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		if bootstrapMode == BootstrapRestoreRecoverySet && !portablePhase.Ready {
			if err := restoreBootstrapPostgresProvider(ctx, o.HelmRun, o.FileInput, opts.KubeconfigPath, productconfig.InfrastructureNamespace, opts.BootstrapDatabaseRestorePath, cnpg != nil, recoveryset.MiniAppDatabases(resolved.MiniAppComponents())...); err != nil {
				return nil, checks, failInstall(err, cleanupOnFailure())
			}
			checks = append(checks, evidence.Check{ID: "recovery-set-database-restored", Category: "backup-restore", Status: evidence.StatusPass, Message: "verified PostgreSQL logical artifact restored before control-plane deployment", Timestamp: time.Now().UTC(), Idempotent: false, SecretsRedacted: true})
		}
	}
	if resolved.MessageBrokerChartPath != "" {
		ready, waitErr = WaitBrokerProvider(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory)
		checks = append(checks, ready)
		if waitErr != nil {
			brokerDiag := helm.ChartRelease{
				Name:      messageBrokerReleaseName,
				ChartPath: resolved.MessageBrokerChartPath,
				Namespace: messageBrokerNamespace,
			}
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, brokerDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for message broker: %w", waitErr), cleanupOnFailure())
		}
	}
	if bootstrapMode == BootstrapRestoreRecoverySet && opts.BootstrapProviderRestoreRoot != "" && !portablePhase.Ready {
		if resolved.MessageBrokerChartPath == "" {
			return nil, checks, failInstall(fmt.Errorf("install: recovery set requires the signed messaging provider"), cleanupOnFailure())
		}
		provider := recoveryset.KubernetesInfrastructure{Kubeconfig: opts.KubeconfigPath}
		set, err := recoveryset.Load(opts.BootstrapProviderRestoreRoot)
		if err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		// No application writers have started; retries can replace a partial import.
		replicas := opts.Deployment.MessagingReplicas(len(embeddedInventory.Nodes))
		if err := provider.Replace(ctx, opts.BootstrapProviderRestoreRoot, set, true, true, replicas); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: restore logical providers: %w", err), cleanupOnFailure())
		}
	}
	blobReplica, blobReplicaErr := helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath,
		productconfig.InfrastructureNamespace, opts.ChartNamespace, "blob-storage-credentials")
	checks = append(checks, blobReplica.Checks...)
	if blobReplicaErr != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", blobReplicaErr), cleanupOnFailure(blobReplica.Cleanup))
	}
	rollbacks = append(rollbacks, blobReplica.Cleanup)

	if opts.BootstrapRuntimeState != nil && !portablePhase.Ready {
		if err := o.restorePortableRuntime(ctx, opts, resolved.PostgresImageReference); err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		if resolved.GeoEnabled && opts.GeoSnapshot.Managed && (opts.BootstrapRuntimeState.SourceGeoSnapshot == nil || !opts.BootstrapRuntimeState.SourceGeoSnapshot.Enabled) {
			if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, helm.PrivilegedNamespaceLabels()); err != nil {
				return nil, checks, err
			}
			// The migration creates a credential replica before the apps chart
			// runs. Reserve the namespace for that chart before those resources exist.
			if err := helm.EnsureHelmNamespaceOwnership(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.GeoNamespace, rolloutsets.AceAppsReleaseName, opts.ChartNamespace); err != nil {
				return nil, checks, err
			}
			if _, err := helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.GeoNamespace, opts.GeoSnapshot.CredentialsSecret); err != nil {
				return nil, checks, err
			}
			image, err := SignedControlPlaneImage(resolved, preparedValuesPath)
			if err != nil {
				return nil, checks, err
			}
			if err := recoveryset.MigrateGeoSnapshots(ctx, o.HelmRun, opts.KubeconfigPath, image, []string{opts.NodeName}, opts.GeoSnapshot); err != nil {
				return nil, checks, err
			}
		}
		if err := completePortableRecovery(opts, portablePhase); err != nil {
			return nil, checks, err
		}
		checks = append(checks, evidence.Check{ID: "portable-runtime-restored", Category: "backup-restore", Status: evidence.StatusPass, Message: "verified runtime keys, application volumes and host data restored before application startup", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	// Control-plane pods mount appliance-ca (public ca.crt) and IngressRoutes
	// reference appliance-tls. Create both before the ace-control release so the
	// Deployment can schedule and Traefik has a secret to attach.
	appsTLSNamespace := ""
	if resolved.ChannelIntegrationsEnabled || resolved.CommerceEnabled || resolved.ProviderManagementEnabled || resolved.ApplicationIdentityEnabled || resolved.ApplicationAuthEnabled {
		appsTLSNamespace = productconfig.ControlPlaneAppsNamespace
	}
	miniAppsTLSNamespace := ""
	if len(resolved.MiniApps.Apps) > 0 {
		miniAppsTLSNamespace = productconfig.MiniAppsNamespace
	}
	ingressTLSExtraSANs := append([]string(nil), opts.TLSSANs...)
	if tlsTermination == "traefik" {
		ingressTLSExtraSANs = append(ingressTLSExtraSANs, origins.TLSHosts()...)
	}
	tlsPrepared, tlsErr := helm.EnsureApplianceTLSSecrets(ctx, o.HelmRun, opts.KubeconfigPath, helm.ApplianceTLSOptions{
		ControlNamespace:  opts.ChartNamespace,
		AppsNamespace:     appsTLSNamespace,
		MiniAppsNamespace: miniAppsTLSNamespace,
		ArtifactNamespace: registryNamespace,
		IncludeArtifacts:  resolved.ArtifactEnabled,
		FQDN:              identity.FQDN,
		NodeIPv4:          nodeIPv4,
		ExtraSANs:         ingressTLSExtraSANs,
		TLSSecretName:     opts.TLSSecretName,
		CertificatePath:   opts.TLSCertificatePath,
		KeyPath:           opts.TLSKeyPath,
	})
	checks = append(checks, tlsPrepared.Checks...)
	if tlsErr != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", tlsErr), cleanupOnFailure())
	}
	rollbacks = append(rollbacks, tlsPrepared.Cleanup)
	if bootstrapMode == BootstrapRestoreConfig || (bootstrapMode == BootstrapRestoreRecoverySet && len(opts.BootstrapConfigurationPayload) > 0) {
		cleanupBootstrap, bootstrapCheck, bootstrapErr := createBootstrapConfigurationSecret(ctx, o.HelmRun, opts.KubeconfigPath, opts.ChartNamespace, bootstrapConfigurationSecret, opts.BootstrapConfigurationPayload)
		checks = append(checks, bootstrapCheck)
		if bootstrapErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", bootstrapErr), cleanupOnFailure())
		}
		rollbacks = append(rollbacks, cleanupBootstrap)
	}

	set2Result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, aceSystemRelease)
	checks = append(checks, set2Result.checks...)
	if set2Result.err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", set2Result.err), cleanupOnFailure(set2Result.rollback))
	}
	if set2Result.rollback != nil {
		rollbacks = append(rollbacks, set2Result.rollback)
	}
	ready, waitErr = helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, opts.ChartNamespace, "controlplane", "appliance-controlplane-ready")
	checks = append(checks, ready)
	if waitErr != nil {
		checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, aceSystemRelease)...)
		return nil, checks, failInstall(fmt.Errorf("install: wait for controlplane: %w", waitErr), cleanupOnFailure())
	}
	if bootstrapMode == BootstrapRestoreConfig || bootstrapMode == BootstrapRestoreRecoverySet {
		if _, err := o.HelmRun(ctx, "kubectl", "--kubeconfig", opts.KubeconfigPath, "--namespace", opts.ChartNamespace, "delete", "secret", bootstrapConfigurationSecret, "--ignore-not-found"); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: remove consumed bootstrap configuration secret: %w", err), cleanupOnFailure())
		}
		message := "verified configuration archive was imported during control-plane bootstrap and its temporary payload secret was removed"
		if bootstrapMode == BootstrapRestoreRecoverySet {
			message = "verified recovery-set configuration archive was imported during control-plane bootstrap and its temporary payload secret was removed"
		}
		checks = append(checks, evidence.Check{ID: "configuration-bootstrap-imported", Category: "manifest", Status: evidence.StatusPass, Message: message, Timestamp: time.Now().UTC(), Idempotent: false, SecretsRedacted: true})
	}
	// Shared application prerequisites are installed after the infrastructure and
	// control plane are ready, but before the co-packaged application workloads.
	// Keeping this as its own release lets a future auth service (and other
	// application-core capabilities) move independently without changing the
	// ace-apps release.
	if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ApplicationCoreNamespace, helm.RestrictedNamespaceLabels()); err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare application-core namespace %s: %w", productconfig.ApplicationCoreNamespace, err), cleanupOnFailure())
	}
	if resolved.PostgresImageReference != "" && (resolved.ApplicationAuthEnabled || resolved.ApplicationIdentityEnabled || resolved.CommerceEnabled || resolved.ProviderManagementEnabled) {
		databaseCoreReplica, databaseCoreErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath,
			productconfig.InfrastructureNamespace, productconfig.ApplicationCoreNamespace, "controlplane-database-connection")
		checks = append(checks, databaseCoreReplica.Checks...)
		if databaseCoreErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", databaseCoreErr), cleanupOnFailure(databaseCoreReplica.Cleanup))
		}
		rollbacks = append(rollbacks, databaseCoreReplica.Cleanup)
	}
	// Prepare the identity Secret before auth-service is rendered so the
	// application-core replica uses the same delivery key as channel adapters.
	if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, nil); err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare apps namespace %s: %w", productconfig.ControlPlaneAppsNamespace, err), cleanupOnFailure())
	}
	if resolved.ProviderManagementEnabled {
		providerDatabaseReplica, providerDatabaseErr := helm.EnsureProviderDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "provider-database-connection")
		checks = append(checks, providerDatabaseReplica.Checks...)
		if providerDatabaseErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", providerDatabaseErr), cleanupOnFailure(providerDatabaseReplica.Cleanup))
		}
		rollbacks = append(rollbacks, providerDatabaseReplica.Cleanup)
	}
	if resolved.CommerceEnabled || resolved.ProviderManagementEnabled {
		offeringDatabaseReplica, offeringDatabaseErr := helm.EnsureOfferingDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "offering-database-connection")
		checks = append(checks, offeringDatabaseReplica.Checks...)
		if offeringDatabaseErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", offeringDatabaseErr), cleanupOnFailure(offeringDatabaseReplica.Cleanup))
		}
		rollbacks = append(rollbacks, offeringDatabaseReplica.Cleanup)
	}
	if resolved.ApplicationIdentityEnabled {
		identitySecret, identityErr := helm.EnsureApplicationIdentitySecret(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "application-identity-secrets")
		checks = append(checks, identitySecret.Checks...)
		if identityErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", identityErr), cleanupOnFailure(identitySecret.Cleanup))
		}
		rollbacks = append(rollbacks, identitySecret.Cleanup)
		if resolved.ApplicationAuthEnabled {
			authSecret, authErr := helm.EnsureApplicationAuthSecretReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "application-identity-secrets", productconfig.ApplicationCoreNamespace, "auth-service-secrets")
			checks = append(checks, authSecret.Checks...)
			if authErr != nil {
				return nil, checks, failInstall(fmt.Errorf("install: %w", authErr), cleanupOnFailure(authSecret.Cleanup))
			}
			rollbacks = append(rollbacks, authSecret.Cleanup)
		}
	}
	if resolved.ApplicationAuthEnabled && !resolved.ApplicationIdentityEnabled {
		authSecret, authErr := helm.EnsureApplicationIdentitySecret(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ApplicationCoreNamespace, "auth-service-secrets")
		checks = append(checks, authSecret.Checks...)
		if authErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", authErr), cleanupOnFailure(authSecret.Cleanup))
		}
		rollbacks = append(rollbacks, authSecret.Cleanup)
	}
	appCoreResult := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, aceAppCoreRelease)
	checks = append(checks, appCoreResult.checks...)
	if appCoreResult.err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", appCoreResult.err), cleanupOnFailure(appCoreResult.rollback))
	}
	if appCoreResult.rollback != nil {
		rollbacks = append(rollbacks, appCoreResult.rollback)
	}
	if resolved.ApplicationAuthEnabled {
		ready, waitErr = helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ApplicationCoreNamespace, "auth-service", "application-auth-ready")
		checks = append(checks, ready)
		if waitErr != nil {
			appCoreDiag := aceAppCoreRelease
			appCoreDiag.Namespace = productconfig.ApplicationCoreNamespace
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, appCoreDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for auth-service: %w", waitErr), cleanupOnFailure())
		}
	}

	// ui-server / host-agent / automation-runtime live in ace-apps (chart appsNamespace).

	if resolved.AutomationsEnabled {
		// automation-runtime mounts secrets.keysSecretName in the apps namespace; K8s
		// Secrets are namespaced, so mirror the control-plane keys Secret only after
		// the ace-control release has created the source namespace/secret.
		keysReplica, keysReplicaErr := helm.EnsureKeysSecretReplica(ctx, o.HelmRun, opts.KubeconfigPath,
			opts.ChartNamespace, productconfig.ControlPlaneAppsNamespace, "appliance-keys")
		checks = append(checks, keysReplica.Checks...)
		if keysReplicaErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", keysReplicaErr), cleanupOnFailure())
		}
		rollbacks = append(rollbacks, keysReplica.Cleanup)
	}
	if resolved.AutomationsEnabled && resolved.PostgresImageReference != "" {
		replica, err := helm.EnsureBlobStorageCredentialsReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "blob-storage-credentials")
		checks = append(checks, replica.Checks...)
		if err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure(replica.Cleanup))
		}
		rollbacks = append(rollbacks, replica.Cleanup)
	}
	if resolved.ChannelIntegrationsEnabled {
		if strings.TrimSpace(opts.ChannelIntegrationRuntimePath) == "" {
			return nil, checks, failInstall(fmt.Errorf("install: channel-integrations capability requires --channel-integration-runtime-file"), cleanupOnFailure())
		}
		runtimeSecret, runtimeErr := helm.EnsureSecretFromFile(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "channel-integration-runtime", "runtime.json", opts.ChannelIntegrationRuntimePath)
		checks = append(checks, runtimeSecret.Checks...)
		if runtimeErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", runtimeErr), cleanupOnFailure(runtimeSecret.Cleanup))
		}
		rollbacks = append(rollbacks, runtimeSecret.Cleanup)
	}
	if (resolved.AutomationsEnabled || resolved.CommerceEnabled || resolved.ProviderManagementEnabled || resolved.ApplicationIdentityEnabled) && resolved.PostgresImageReference != "" {
		dbReplica, dbReplicaErr := helm.EnsureControlPlaneDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.ControlPlaneAppsNamespace, "controlplane-database-connection")
		checks = append(checks, dbReplica.Checks...)
		if dbReplicaErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", dbReplicaErr), cleanupOnFailure(dbReplica.Cleanup))
		}
		rollbacks = append(rollbacks, dbReplica.Cleanup)
	}
	if (opts.GeoSnapshot.Enabled || strings.TrimSpace(opts.GeoSnapshotCredentialsPath) != "") && !resolved.GeoEnabled {
		return nil, checks, failInstall(fmt.Errorf("install: Geo snapshot configuration requires the application-core Geo capabilities"), cleanupOnFailure())
	}
	if resolved.GeoEnabled {
		if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.GeoNamespace, helm.PrivilegedNamespaceLabels()); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: prepare Geo namespace: %w", err), cleanupOnFailure())
		}
		geoReplica, geoReplicaErr := helm.EnsureGeoDatabaseConnectionReplica(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.InfrastructureNamespace, productconfig.GeoNamespace, "geo-database-connection")
		checks = append(checks, geoReplica.Checks...)
		if geoReplicaErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", geoReplicaErr), cleanupOnFailure(geoReplica.Cleanup))
		}
		rollbacks = append(rollbacks, geoReplica.Cleanup)
		if resolved.ApplicationIdentityEnabled {
			identitySyncReplica, identitySyncErr := helm.EnsureApplicationIdentitySyncKeyReplica(ctx, o.HelmRun, opts.KubeconfigPath,
				productconfig.ControlPlaneAppsNamespace, "application-identity-secrets", productconfig.GeoNamespace, "application-identity-sync")
			checks = append(checks, identitySyncReplica.Checks...)
			if identitySyncErr != nil {
				return nil, checks, failInstall(fmt.Errorf("install: %w", identitySyncErr), cleanupOnFailure(identitySyncReplica.Cleanup))
			}
			rollbacks = append(rollbacks, identitySyncReplica.Cleanup)
		}
	}
	if err := helm.EnsureHelmNamespaceOwnership(ctx, o.HelmRun, opts.KubeconfigPath,
		productconfig.GeoNamespace, rolloutsets.AceAppsReleaseName, opts.ChartNamespace); err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: prepare Geo namespace ownership: %w", err), cleanupOnFailure())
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
			return nil, checks, failInstall(fmt.Errorf("install: Geo snapshot credentials: %w", snapshotErr), cleanupOnFailure(snapshotSecret.Cleanup))
		}
		rollbacks = append(rollbacks, snapshotSecret.Cleanup)
	}

	set2Result = applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, aceAppsRelease)
	checks = append(checks, set2Result.checks...)
	if set2Result.err != nil {
		return nil, checks, failInstall(fmt.Errorf("install: %w", set2Result.err), cleanupOnFailure(set2Result.rollback))
	}
	if set2Result.rollback != nil {
		rollbacks = append(rollbacks, set2Result.rollback)
	}
	waits := []struct {
		deploy    string
		id        string
		namespace string
	}{
		{deploy: "ui-server", id: "appliance-ui-ready", namespace: productconfig.ControlPlaneAppsNamespace},
	}
	if resolved.AutomationsEnabled {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "automation-runtime", id: "appliance-automation-runtime-ready", namespace: productconfig.ControlPlaneAppsNamespace})
	}
	if resolved.ChannelIntegrationsEnabled {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "channel-integration", id: "channel-integration-ready", namespace: productconfig.ControlPlaneAppsNamespace})
	}
	if resolved.OfferingEnabled() {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "offering-svc", id: "offering-svc-ready", namespace: productconfig.ControlPlaneAppsNamespace})
	}
	if resolved.ProviderManagementEnabled {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "provider-svc", id: "provider-svc-ready", namespace: productconfig.ControlPlaneAppsNamespace})
	}
	if resolved.ApplicationIdentityEnabled {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "identity", id: "identity-ready", namespace: productconfig.ControlPlaneAppsNamespace})
	}
	if resolved.GeoEnabled {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: "geo-data-api", id: "geo-data-api-ready", namespace: productconfig.GeoNamespace})
	}
	for _, app := range resolved.MiniApps.Apps {
		waits = append(waits, struct {
			deploy    string
			id        string
			namespace string
		}{deploy: app.ID, id: "mini-app-" + app.ID + "-ready", namespace: productconfig.MiniAppsNamespace})
	}
	for _, wait := range waits {
		ready, waitErr = helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, wait.namespace, wait.deploy, wait.id)
		checks = append(checks, ready)
		if waitErr != nil {
			appsDiag := aceAppsRelease
			appsDiag.Namespace = wait.namespace
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, appsDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for %s: %w", wait.deploy, waitErr), cleanupOnFailure())
		}
	}
	replicaChecks, replicaErr := VerifyApplicationReplicaPlacement(ctx, o.HelmRun, opts.KubeconfigPath, opts.Deployment, embeddedInventory, resolved)
	checks = append(checks, replicaChecks...)
	if replicaErr != nil {
		return nil, checks, failInstall(replicaErr, cleanupOnFailure())
	}
	if resolved.HostEnabled {
		ready, waitErr = helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, productconfig.ControlPlaneAppsNamespace, "host-agent", "appliance-host-agent-ready")
		checks = append(checks, ready)
		if waitErr != nil {
			appsDiag := aceAppsRelease
			appsDiag.Namespace = productconfig.ControlPlaneAppsNamespace
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, appsDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for host-agent: %w", waitErr), cleanupOnFailure())
		}
	}

	if resolved.DNSEnabled {
		if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, dnsNamespace, nil); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: prepare dns namespace %s: %w", dnsNamespace, err), cleanupOnFailure())
		}
	}
	if resolved.ArtifactEnabled {
		registryKeys, keyErr := helm.EnsureRegistryPublicKeySecret(ctx, o.HelmRun, opts.KubeconfigPath,
			opts.ChartNamespace, "appliance-keys", registryNamespace, productconfig.DefaultRegistryPublicKeySecret)
		checks = append(checks, registryKeys.Checks...)
		if keyErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", keyErr), cleanupOnFailure())
		}
		result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, helm.ChartRelease{Name: registryReleaseName, ChartPath: resolved.RegistryChartPath, Namespace: registryNamespace, ValuesPath: registryValuesPath})
		checks = append(checks, result.checks...)
		if result.err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", result.err), cleanupOnFailure(registryKeys.Cleanup, result.rollback))
		}
		rollbacks = append(rollbacks, registryKeys.Cleanup, result.rollback)
		ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, registryNamespace, "artifact-server", "artifact-server-ready")
		checks = append(checks, ready)
		if waitErr != nil {
			registryDiag := helm.ChartRelease{Name: registryReleaseName, ChartPath: resolved.RegistryChartPath, Namespace: registryNamespace, ValuesPath: registryValuesPath}
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, registryDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for artifact-server: %w", waitErr), cleanupOnFailure())
		}
	}
	if resolved.DNSEnabled {
		result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, dnsSupportRelease)
		checks = append(checks, result.checks...)
		if result.err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", result.err), cleanupOnFailure(result.rollback))
		}
		rollbacks = append(rollbacks, result.rollback)
		if err := hostpackages.QuiesceConflictingHostDaemons(); err != nil {
			return nil, checks, failInstall(err, cleanupOnFailure())
		}
		result = applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, helm.ChartRelease{Name: dnsReleaseName, ChartPath: resolved.DNSChartPath, Namespace: dnsNamespace, ValuesPath: dnsValuesPath, NamespaceLabels: helm.PrivilegedNamespaceLabels()})
		checks = append(checks, result.checks...)
		if result.err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", result.err), cleanupOnFailure(result.rollback))
		}
		rollbacks = append(rollbacks, result.rollback)
		ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, dnsNamespace, "dns-server", "appliance-dns-ready")
		checks = append(checks, ready)
		if waitErr != nil {
			dnsDiag := helm.ChartRelease{Name: dnsReleaseName, ChartPath: resolved.DNSChartPath, Namespace: dnsNamespace, ValuesPath: dnsValuesPath}
			checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, dnsDiag)...)
			return nil, checks, failInstall(fmt.Errorf("install: wait for dns-server: %w", waitErr), cleanupOnFailure())
		}
	}
	if resolved.InferenceEnabled {
		inferenceRelease := helm.ChartRelease{Name: inferenceReleaseName, ChartPath: resolved.InferenceChartPath, Namespace: inferenceNamespace, ValuesPath: inferenceValuesPath, NamespaceLabels: helm.RestrictedNamespaceLabels()}
		result := applyFreshRelease(ctx, o.HelmRun, opts.KubeconfigPath, applier, inferenceRelease)
		checks = append(checks, result.checks...)
		if result.err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: %w", result.err), cleanupOnFailure(result.rollback))
		}
		rollbacks = append(rollbacks, result.rollback)
		waitInference := func(deployment, checkID string) error {
			ready, waitErr := helm.WaitDeploymentAvailable(ctx, o.HelmRun, opts.KubeconfigPath, inferenceNamespace, deployment, checkID)
			checks = append(checks, ready)
			if waitErr != nil {
				checks = append(checks, helm.CollectFailureDiagnostics(ctx, o.HelmRun, opts.KubeconfigPath, inferenceRelease)...)
			}
			return waitErr
		}
		if waitErr := waitInference("inference-gateway", "inference-gateway-ready"); waitErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: wait for inference-gateway: %w", waitErr), cleanupOnFailure())
		}
		if webUIEnabled {
			if waitErr := waitInference("inference-gateway-open-webui", "inference-open-webui-ready"); waitErr != nil {
				return nil, checks, failInstall(fmt.Errorf("install: wait for inference-gateway-open-webui: %w", waitErr), cleanupOnFailure())
			}
			if waitErr := waitInference("inference-gateway-open-webui-gateway", "inference-open-webui-gateway-ready"); waitErr != nil {
				return nil, checks, failInstall(fmt.Errorf("install: wait for inference-gateway-open-webui-gateway: %w", waitErr), cleanupOnFailure())
			}
		}
	}
	checks = append(checks, installationReadinessSummary(resolved, webUIEnabled))

	// Re-attach image-pull secrets to ServiceAccounts created by charts after the
	// first pass (for example chart-managed service accounts in a dependent namespace).
	if strings.TrimSpace(opts.ImagePullRegistry.Registry) != "" {
		reconcilePull, reconcileErr := helm.EnsureImagePullSecrets(ctx, o.HelmRun, opts.KubeconfigPath, opts.ImagePullRegistry,
			productconfig.ProductNamespaces(opts.ChartNamespace)...)
		checks = append(checks, reconcilePull.Checks...)
		if reconcileErr != nil {
			return nil, checks, failInstall(fmt.Errorf("install: reconcile image-pull secrets: %w", reconcileErr), cleanupOnFailure())
		}
	}

	zonctlRollback, err := zonctlhost.Install(zonctlhost.InstallSpec{
		SourceBinaryPath:  resolved.ZonctlBinaryPath,
		RealDestPath:      opts.ZonctlRealDestPath,
		LauncherDestPath:  opts.ZonctlLauncherDestPath,
		HelperSourcePaths: resolved.HelperBinaryPaths,
	})
	if err != nil {
		var cleanupErr error
		if !opts.PreserveFailedState {
			cleanupErr = applier.Rollback(ctx, opts.ChartReleaseName, true)
			cleanupErr = errors.Join(cleanupErr, runRollbacks())
		}
		return nil, checks, failInstall(fmt.Errorf("install: install host zonctl: %w", err), cleanupErr)
	}
	rollbacks = append(rollbacks, zonctlRollback)

	// Older releases installed message-broker in ace-control. The canonical
	// topology is ace-infra, and all application workloads are ready before this
	// final migration step. Missing releases are tolerated by Helm so fresh
	// installs and reruns share the same convergent path.
	if resolved.MessageBrokerChartPath != "" {
		if err := applier.UninstallInNamespace(ctx, messageBrokerReleaseName, opts.ChartNamespace); err != nil {
			return nil, checks, failInstall(fmt.Errorf("install: remove legacy message broker from %s: %w", opts.ChartNamespace, err), runRollbacks())
		}
		checks = append(checks, evidence.Check{ID: "install-legacy-message-broker-removed", Category: "chart", Status: evidence.StatusPass, Message: fmt.Sprintf("removed legacy message-broker release from %s after the ace-infra broker became ready", opts.ChartNamespace), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}

	now := time.Now().UTC()
	instanceID := newApplianceInstanceID()
	clusterRecord := state.NewSingleServerCluster(instanceID, opts.NodeName, k3s.DefaultClusterCIDR, k3s.DefaultServiceCIDR)
	if finalization := opts.EmbeddedEtcdFinalization; finalization != nil {
		instanceID = finalization.ClusterID
		clusterRecord = state.Cluster{
			ID:                          finalization.ClusterID,
			Topology:                    state.TopologyMultiServer,
			DeploymentTopology:          state.DeploymentTopologyEmbeddedEtcdV1,
			ControlPlaneNode:            finalization.ControlPlaneNode,
			IngressNode:                 finalization.ControlPlaneNode,
			ControlEndpoint:             finalization.ControlEndpoint,
			ControlEndpoints:            append([]string(nil), finalization.ControlEndpoints...),
			ClusterCAHash:               finalization.ClusterCAHash,
			EnrollmentSignerFingerprint: finalization.EnrollmentSignerFingerprint,
			ClusterCIDR:                 k3s.DefaultClusterCIDR,
			ServiceCIDR:                 k3s.DefaultServiceCIDR,
			Nodes:                       append([]state.ClusterNode(nil), finalization.Nodes...),
		}
	} else if opts.ClusterInit {
		clusterRecord.Topology = state.TopologyMultiServer
	}
	if ips := hostdns.LiteralIPv4s(opts.TLSSANs...); len(ips) > 0 {
		clusterRecord.SetPreferredAPI(ips[0])
		clusterRecord.AddAPIEndpoints(ips...)
	}
	if opts.EmbeddedEtcdFinalization == nil {
		clusterRecord.Nodes[0].NodeUID = controlPlaneNodeUID
	}
	// The control-plane signer is created on the target, never bundled. Its
	// public fingerprint is cluster state so a future worker can pin the
	// enrollment authority before accepting a join artifact.
	signerPath := filepath.Join(filepath.Dir(opts.InstalledStatePath), "cluster-enrollment-ed25519.key")
	_, signerStatErr := os.Stat(signerPath)
	signerExisted := signerStatErr == nil
	_, signerFingerprint, err := cluster.LoadOrCreateSigner(signerPath)
	if err != nil {
		var cleanupErr error
		if !opts.PreserveFailedState {
			cleanupErr = applier.Rollback(ctx, opts.ChartReleaseName, true)
			cleanupErr = errors.Join(cleanupErr, runRollbacks())
		}
		return nil, checks, failInstall(fmt.Errorf("install: create cluster enrollment signer: %w", err), cleanupErr)
	}
	if expected := strings.TrimSpace(clusterRecord.EnrollmentSignerFingerprint); expected != "" && expected != signerFingerprint {
		return nil, checks, failInstall(fmt.Errorf("install: staged enrollment signer differs from local key"), runRollbacks())
	}
	clusterRecord.EnrollmentSignerFingerprint = signerFingerprint
	geoReceipt := productconfig.GeoSnapshotReceipt(opts.GeoSnapshot)
	if existing != nil && !resolved.GeoEnabled {
		geoReceipt = existing.GeoSnapshot
	}
	if opts.BootstrapRuntimeState != nil {
		instanceID = opts.BootstrapRuntimeState.ApplianceInstanceID
	}
	installed := &state.InstalledState{
		SchemaVersion:          1,
		ApplianceInstanceID:    instanceID,
		InstalledVersion:       targetVersion,
		InstalledReleaseID:     resolved.ReleaseID,
		ApplianceProfile:       effectiveProfile,
		Deployment:             opts.Deployment,
		GeoSnapshot:            geoReceipt,
		AutomationSharedState:  resolved.AutomationsEnabled && resolved.PostgresImageReference != "",
		ChannelDeliveryJournal: resolved.ChannelIntegrationsEnabled,
		ApplianceName:          identity.Name,
		DNSZone:                identity.Zone,
		Cluster:                &clusterRecord,
		Runtimes:               resolved.Runtimes,
		Components: state.Components{
			K3sVersion:                 resolved.Compatibility.K3sVersion,
			ChartVersion:               resolved.Compatibility.ChartVersion,
			DatabaseEngine:             DatabaseEngine(resolved),
			PostgresImageReference:     resolved.PostgresImageReference,
			CNPGPostgresImageReference: cnpg.PostgresReference(),
			CNPGOperatorImageReference: cnpg.OperatorReference(),
			ArtifactServerVersion:      resolved.ArtifactServerComponentVersion(resolved.Compatibility.ArtifactServerVersion),
			DNSVersion:                 resolved.DNSComponentVersion(resolved.Compatibility.DNSVersion),
			InferenceVersion:           resolved.InferenceComponentVersion(resolved.Compatibility.InferenceVersion),
			MetadataVersion:            metadataVersion,
			MetadataDigest:             metadataDigest,
			MiniApps:                   resolved.MiniAppComponents(),
		},
		K3sOwnership: state.K3sOwnership{Owned: true, OwnerApplianceVersion: targetVersion},
		LastOperation: state.Operation{
			Type:          "install",
			Status:        "completed",
			TransactionID: opts.TransactionID,
			StartedAt:     now,
			CompletedAt:   &now,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := state.Save(opts.InstalledStatePath, installed); err != nil {
		if !signerExisted {
			_ = os.Remove(signerPath)
		}
		var cleanupErr error
		if !opts.PreserveFailedState {
			cleanupErr = applier.Rollback(ctx, opts.ChartReleaseName, true)
			cleanupErr = errors.Join(cleanupErr, runRollbacks())
		}
		return nil, checks, failInstall(fmt.Errorf("install: %w", err), cleanupErr)
	}

	if opts.BootstrapRuntimeState != nil {
		if err := recordPortableCompletion(opts, portablePhase); err != nil {
			return installed, checks, fmt.Errorf("record completed portable recovery: %w", err)
		}
	}
	return installed, checks, nil
}

// discardUncommittedEmbeddedEtcdDatabase removes PostgreSQL files created
// after the embedded-etcd substrate was staged and before installed-state
// was written. A failed finalize leaves that hostPath behind, and Helm
// rollback does not delete it. Data older than the stage was not created by
// this uncommitted install.
func discardUncommittedEmbeddedEtcdDatabase(databaseDir string, staged *clustertopology.BootstrapState) (bool, error) {
	if staged == nil || staged.CreatedAt.IsZero() {
		return false, nil
	}
	switch staged.Phase {
	case clustertopology.PhaseServerReady, clustertopology.PhaseJoined:
	default:
		return false, nil
	}
	occupied, err := nonEmptyDirectory(databaseDir)
	if err != nil || !occupied {
		return false, err
	}
	predates, err := directoryHasEntryBefore(databaseDir, staged.CreatedAt)
	if err != nil || predates {
		return false, err
	}
	if err := removeInstallOwnedDirectory(databaseDir); err != nil {
		return false, err
	}
	return true, nil
}

// directoryHasEntryBefore reports whether any entry under root, excluding the
// root directory itself, has a modification time before cutoff.
func directoryHasEntryBefore(root string, cutoff time.Time) (bool, error) {
	predates := false
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.ModTime().Before(cutoff) {
			predates = true
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return predates, nil
}

// removeInstallOwnedDirectory deletes a directory this fresh install created.
// It refuses roots and relative paths so a bad option cannot wipe the host.
func removeInstallOwnedDirectory(path string) error {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "" || path == "." || path == string(filepath.Separator) || !filepath.IsAbs(path) {
		return fmt.Errorf("install: refusing to remove invalid directory %q", path)
	}
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("install: remove uncommitted directory %s: %w", path, err)
	}
	return nil
}

// nonEmptyDirectory reports whether a durable directory already holds state.
// A missing directory is the normal fresh-install case. It deliberately does
// not recurse: PostgreSQL's top-level directory must be treated as occupied
// as soon as any entry is present, including a partially initialized cluster.
func nonEmptyDirectory(path string) (bool, error) {
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(entries) > 0, nil
}

// preferredLocalIPv4 returns the first candidate that parses as a literal
// IPv4 address, used for host DNS prepare and CoreDNS NS glue. Hostnames and
// IPv6 literals are skipped.
func hostDNSPrepareConfig(opts Options) hostdns.PrepareConfig {
	hostname := strings.TrimSpace(opts.NodeName)
	if hostname == "" {
		if h, err := os.Hostname(); err == nil {
			hostname = strings.TrimSpace(h)
		}
	}
	aliases := make([]string, 0, 1+len(opts.TLSSANs))
	if identity, err := productconfig.ResolveApplianceIdentity(opts.ApplianceName, opts.DNSZone); err == nil {
		aliases = append(aliases, identity.FQDN)
	}
	aliases = append(aliases, opts.TLSSANs...)
	return hostdns.PrepareConfig{
		Hostname: hostname,
		IPv4:     preferredLocalIPv4(opts.TLSSANs...),
		Aliases:  aliases,
	}
}

func preferredLocalIPv4(candidates ...string) string {
	return hostdns.PreferredLocalIPv4(candidates...)
}

func firstString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// writeImagePullRegistries writes optional K3s registries.yaml when
// ImagePullRegistry.Registry is set. No-op when unset (air-gap preload-only).
func writeImagePullRegistries(o *Orchestrator, opts Options, checks *[]evidence.Check) error {
	if strings.TrimSpace(opts.ImagePullRegistry.Registry) == "" {
		return nil
	}
	path := strings.TrimSpace(opts.K3sRegistriesPath)
	if path == "" {
		return fmt.Errorf("install: image pull registry configured but K3sRegistriesPath is empty")
	}
	cfg := opts.ImagePullRegistry
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("install: image pull registry: %w", err)
	}
	if o.K3s.WriteRegistries == nil {
		return fmt.Errorf("install: WriteRegistries is not configured")
	}
	if err := o.K3s.WriteRegistries(path, cfg); err != nil {
		return fmt.Errorf("install: write k3s registries.yaml: %w", err)
	}
	*checks = append(*checks, evidence.Check{
		ID: "k3s-image-pull-registries", Category: "k3s", Status: evidence.StatusPass,
		Message:   fmt.Sprintf("wrote image-pull registries.yaml for %s", cfg.Registry),
		Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	return nil
}

func k3sArtifactsAbsent(paths ...string) bool {
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err == nil || !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func applyManifestFiles(ctx context.Context, run cli.Runner, kubeconfig string, manifestPaths []string, checkPrefix string) ([]evidence.Check, error) {
	checks := make([]evidence.Check, 0, len(manifestPaths))
	for _, manifestPath := range manifestPaths {
		check := evidence.Check{
			ID:              checkPrefix + "-" + evidence.SanitizeIDSegment(filepath.Base(manifestPath)),
			Category:        "chart",
			Timestamp:       time.Now().UTC(),
			Idempotent:      true,
			SecretsRedacted: true,
		}
		if _, err := os.Stat(manifestPath); err != nil {
			check.Status = evidence.StatusFail
			check.Message = fmt.Sprintf("required artifact missing: %v", err)
			checks = append(checks, check)
			return checks, fmt.Errorf("apply kubernetes manifest %s: %w", manifestPath, err)
		}
		if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", manifestPath); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			checks = append(checks, check)
			return checks, fmt.Errorf("apply kubernetes manifest %s: %w", manifestPath, err)
		}
		check.Status = evidence.StatusPass
		check.Message = fmt.Sprintf("applied %s", filepath.Base(manifestPath))
		checks = append(checks, check)
	}
	return checks, nil
}

// StageMetadataBundle copies the signed metadata-bundle archive into archiveDestDir
// for audit, extracts it under hostExtractDir for the control-plane hostPath
// mount, and validates profileID against the policy profiles catalog.
func StageMetadataBundle(archivePath, archiveDestDir, hostExtractDir, profileID string) (metadataVersion, digest string, err error) {
	archivePath = strings.TrimSpace(archivePath)
	if archivePath == "" {
		return "", "", fmt.Errorf("metadata bundle archive path is empty")
	}
	seeded, err := metadatabundle.SeedHost(archivePath, archiveDestDir, hostExtractDir, profileID)
	if err != nil {
		return "", "", err
	}
	return seeded.MetadataVersion, seeded.Digest, nil
}

func stageMetadataBundle(archivePath, archiveDestDir, hostExtractDir, profileID string) (metadataVersion, digest string, err error) {
	return StageMetadataBundle(archivePath, archiveDestDir, hostExtractDir, profileID)
}

func joinCleanupError(primary, cleanup error) error {
	if cleanup == nil {
		return primary
	}
	return errors.Join(primary, fmt.Errorf("install cleanup failed: %w", cleanup))
}

// wipeK3sDataDir removes leftover K3s etcd/server state preserved by
// uninstall so a fresh install can re-pin pod/service CIDRs safely.
func wipeK3sDataDir(dataDir string) error {
	dataDir = filepath.Clean(strings.TrimSpace(dataDir))
	if dataDir == "" || dataDir == "." || dataDir == string(filepath.Separator) || !filepath.IsAbs(dataDir) {
		return fmt.Errorf("refusing to wipe invalid k3s data dir %q", dataDir)
	}
	if err := os.RemoveAll(dataDir); err != nil {
		return err
	}
	return nil
}

func applyFreshRelease(ctx context.Context, run cli.Runner, kubeconfig string, applier *helm.Applier, rel helm.ChartRelease) freshReleaseResult {
	prepared, err := helm.EnsureReleasePrereqs(ctx, run, kubeconfig, rel)
	if err != nil {
		return freshReleaseResult{checks: prepared.Checks, err: err}
	}

	checks := append([]evidence.Check{}, prepared.Checks...)
	rollback := func() error {
		return errors.Join(
			applier.RollbackInNamespace(ctx, rel.Name, rel.Namespace, true),
			prepared.Cleanup(),
		)
	}
	chartCheck, err := applier.InstallOrUpgrade(ctx, rel)
	checks = append(checks, chartCheck)
	if err != nil {
		checks = append(checks, helm.CollectFailureDiagnostics(ctx, run, kubeconfig, rel)...)
		return freshReleaseResult{checks: checks, rollback: rollback, err: err}
	}

	return freshReleaseResult{
		checks:   checks,
		rollback: rollback,
	}
}

func newApplianceInstanceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func toEvidenceChecks(checks []preflight.Check) []evidence.Check {
	out := make([]evidence.Check, 0, len(checks))
	for _, c := range checks {
		out = append(out, evidence.Check{
			ID:              c.ID,
			Category:        c.Category,
			Status:          evidence.Status(c.Status),
			Message:         c.Message,
			Remediation:     c.Remediation,
			Timestamp:       c.Timestamp,
			DurationMs:      c.DurationMs,
			Idempotent:      true,
			SecretsRedacted: true,
		})
	}
	return out
}
