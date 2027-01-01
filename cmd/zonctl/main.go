// Command zonctl is the versioned lifecycle entrypoint for the Zon
// platform appliance. It wires subcommand dispatch, the host-wide
// installer lock, the transaction journal, dry-run, and redacted
// logging. See docs/release-plan.md.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/redact"
)

var version = "dev"

const defaultStateDir = "/var/lib/zon/state"

// System paths for the K3s adapter. These are fixed, real system
// locations (not derived from --state-dir), matching where a production
// host actually needs them.
const (
	defaultK3sConfigPath         = "/etc/rancher/k3s/config.yaml"
	defaultK3sRegistriesPath     = "/etc/rancher/k3s/registries.yaml"
	defaultK3sDataDir            = "/var/lib/rancher/k3s"
	defaultK3sCNINetworkDir      = "/var/lib/cni/networks/cbr0"
	defaultK3sUnitPath           = "/etc/systemd/system/k3s.service"
	defaultK3sBinaryDestPath     = "/usr/local/bin/k3s"
	defaultKubectlSymlinkPath    = "/usr/local/bin/kubectl"
	defaultZonctlLauncherPath    = "/usr/local/bin/zonctl"
	defaultZonctlRealPath        = "/usr/local/lib/zon/bin/zonctl-real"
	defaultHostAgentBinaryPath   = "/usr/local/lib/zon/bin/appliance-host-agentd"
	defaultHostAgentUnitPath     = "/etc/systemd/system/zon-host-agent.service"
	defaultHostAgentUnitName     = "zon-host-agent.service"
	defaultHostAgentSocketPath   = "/run/zon/host-agent/agent.sock"
	defaultHostAgentLogPath      = "/data/zon/logs/host-agent/host-agentd.log"
	defaultCloudflaredBinaryPath = "/usr/local/lib/zon/bin/cloudflared"
	defaultCloudflaredUnitPath   = "/etc/systemd/system/zon-cloudflared.service"
	defaultCloudflaredUnitName   = "zon-cloudflared.service"
	defaultCloudflaredTokenPath  = "/etc/zon/cloudflared/tunnel-token"
	defaultKubeconfigPath        = "/etc/rancher/k3s/k3s.yaml"
	defaultK3sUnitName           = "k3s.service"
	defaultPublicKeyPath         = "/etc/zon/keys/release-signing.pub"
	defaultChartReleaseName      = "appliance"
	defaultChartNamespace        = productconfig.DefaultControlPlaneNamespace
)

var defaultK3sCNIInterfaces = []string{"cni0", "flannel.1"}

// cliOptions carries every flag value dispatch needs. Only bundleDir and
// publicKeyPath are install-specific; the rest are shared or unused by
// most commands (unused flags are harmless).
type cliOptions struct {
	dryRun                   bool
	output                   string
	stateDir                 string
	configPath               string
	bundleDir                string
	packDirs                 []string
	publicKey                string
	applianceProfile         string
	nodeName                 string
	applianceName            string
	dnsZone                  string
	publicOrigin             string
	providerOrigin           string
	operatorOrigin           string
	channelIntegrationOrigin string
	tlsTermination           string
	tlsSANs                  []string
	tlsCertificateFile       string
	tlsKeyFile               string
	tlsSecretName            string
	preserveFailedState      bool
	applicationOnly          bool
	backupID                 string
	confirm                  string
	acknowledgeDataLoss      bool
	forceDataLoss            bool
	forceAdopt               bool
	// Optional image-pull registry (K3s registries.yaml). Host empty = omit.
	imagePullRegistry             string
	imagePullRegistryUsernameEnv  string
	imagePullRegistryTokenEnv     string
	imagePullRegistryTLSVerifyEnv string
	enrollmentOut                 string
	controlEndpoint               string
	workerName                    string
	serverName                    string
	workerRole                    string
	enrollmentTTL                 string
	enrollmentFile                string
	clusterSignerFingerprint      string
	clusterInit                   bool
	clusterInventoryPath          string
	bootstrapMode                 string
	configurationEndpoint         string
	configurationTokenFile        string
	configurationArchivePath      string
	configurationArchiveKeyFile   string
	replaceConfiguration          bool
	recoverySetPath               string
	recoveryMetadataArchive       string
	preparedConfigurationArchive  string
	recoveryDataOnly              bool
	portableRecovery              bool
	keepWritersFenced             bool
	channelIntegrationRuntimeFile string
	cloudflareTunnelTokenFile     string
	authServiceOTPDeliveryMode    string
	deploymentConfig              *deploymentconfig.Config
	geoSnapshotEnabled            bool
	geoSnapshotConsumer           bool
	geoSnapshotSyncInterval       string
	geoSnapshotEndpoint           string
	geoSnapshotBucket             string
	geoSnapshotRegion             string
	geoSnapshotPrefix             string
	geoSnapshotCredentialsFile    string
}

type commandSpec struct {
	name string
	// hostMutating commands take the host-wide lock and record a
	// transaction in the journal. Read-only and release-engineering
	// commands do not touch the live host and therefore skip that path.
	mutating bool
}

var commands = []commandSpec{
	{"assemble-bundle", false},
	{"preflight", false},
	{"install", true},
	{"status", false},
	{"verify", false},
	{"verify-bundle", false},
	{"verify-recovery-set", false},
	{"cluster-ha-check", false},
	{"cluster-server-stage", true},
	{"cluster-server-enrollment-create", true},
	{"cluster-finalize", true},
	{"backup", true},
	{"backup-fence-recover", true},
	{"restore", true},
	{"upgrade", true},
	{"repair", true},
	{"support-bundle", false},
	{"uninstall", true},
	{"factory-reset", true},
	{"models-import", true},
	{"cluster-enrollment-create", true},
	{"cluster-join", true},
	{"cluster-worker-upgrade", true},
	{"cluster-node-register", true},
	{"cluster-inference-deploy", true},
	{"cluster-node-remove", true},
	{"configuration-export", false},
	{"configuration-list", false},
	{"configuration-import", true},
}

func findCommand(name string) (commandSpec, bool) {
	for _, c := range commands {
		if c.name == name {
			return c, true
		}
	}
	return commandSpec{}, false
}

func usage() string {
	names := make([]string, len(commands))
	for i, c := range commands {
		names[i] = c.name
	}
	return "usage: zonctl <command> [--dry-run] [--output text|json] [--state-dir DIR]\n\ncommands:\n  " + strings.Join(names, "\n  ")
}

func main() {
	os.Exit(run(os.Args[1:]))
}

type stringListFlag []string

func (f *stringListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringListFlag) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	*f = append(*f, value)
	return nil
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage())
		return 2
	}

	name := args[0]
	spec, ok := findCommand(name)
	if !ok {
		fmt.Fprintf(os.Stderr, "zonctl: unknown command %q\n\n%s\n", name, usage())
		return 2
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "show what would happen without making changes")
	output := fs.String("output", "text", `output format: "text" or "json"`)
	stateDir := fs.String("state-dir", defaultStateDir, "directory holding the installer lock, transaction journal, and installed-state record")
	configPath := fs.String("config", "", "path to a bundle assembly config JSON file (required for assemble-bundle)")
	bundleDir := fs.String("bundle-dir", "", "path to an extracted signed appliance bundle directory (required for install/upgrade)")
	var packDirs stringListFlag
	fs.Var(&packDirs, "pack-dir", "additional signed pack bundle directory to merge (app-stack, geo-stack, storage-network, deviceuser, inference); repeatable")
	publicKey := fs.String("public-key", defaultPublicKeyPath, "path to the pinned release-signing public key for bundle verification")
	applianceProfile := fs.String("appliance-profile", "", "product-facing appliance profile from the signed metadata catalog; install defaults to core and upgrade preserves the installed profile when omitted")
	nodeName := fs.String("node-name", "", "K3s node name (defaults to this host's appliance node from the local receipt, else hostname)")
	applianceName := fs.String("appliance-name", "", "product LAN instance label (single DNS label); FQDN is the internal appliance identity (required for install; upgrade preserves installed value when omitted)")
	dnsZone := fs.String("dns-zone", "", "LAN DNS zone for appliance identity and landns CoreDNS (default appliance.internal)")
	publicOrigin := fs.String("public-origin", "", "customer HTTPS origin, optionally including a port (required for application-facing capabilities; independent of LAN identity)")
	providerOrigin := fs.String("provider-origin", "", "provider HTTPS origin; defaults from --public-origin; shared host uses /provider/login")
	operatorOrigin := fs.String("operator-origin", "", "operator HTTPS origin; defaults from --public-origin; shared host uses /operator/login")
	channelIntegrationOrigin := fs.String("channel-integration-origin", "", "external HTTPS origin for channel webhooks; defaults to --public-origin")
	tlsTermination := fs.String("tls-termination", "", "public TLS termination for channel integrations: traefik or cloudflare (default traefik)")
	tlsCertificateFile := fs.String("tls-cert-file", "", "protected public TLS certificate PEM for Traefik ingress (cloud/direct-TLS installs)")
	tlsKeyFile := fs.String("tls-key-file", "", "protected public TLS private key PEM for Traefik ingress (cloud/direct-TLS installs)")
	tlsSecretName := fs.String("tls-secret-name", "", "Kubernetes TLS Secret name for Traefik ingress (default appliance-tls)")
	var tlsSANs stringListFlag
	fs.Var(&tlsSANs, "tls-san", "additional TLS subjectAltName to include on the appliance certificate; repeatable (for example a raw IP)")
	preserveFailedState := fs.Bool("preserve-failed-state", false, "debug mode: do not roll back a failed install or upgrade; preserve the partial target state for investigation")
	applicationOnly := fs.Bool("application-only", false, "internal: refresh application-owned Deployments in ace-control, ace-core, ace-apps, and enabled ace-apps-mini and ace-app-geo without reconciling infrastructure")
	backupID := fs.String("backup-id", "", "backup identifier to restore from (required for restore; optionally the verified recovery point for factory-reset)")
	confirm := fs.String("confirm", "", "confirmation token acknowledging this destructive operation (required for uninstall, factory-reset, and cluster-node-remove)")
	acknowledgeDataLoss := fs.Bool("acknowledge-data-loss", false, "explicitly acknowledge permanent data loss (required for factory-reset)")
	forceDataLoss := fs.Bool("force-data-loss", false, "override the requirement for a verified recent backup before factory-reset (still requires --acknowledge-data-loss)")
	forceAdopt := fs.Bool("force-adopt", false, "take ownership of an existing K3s cluster even if it isn't obviously safe to adopt (unhealthy and/or carrying foreign workloads)")
	imagePullRegistry := fs.String("image-pull-registry", "", "optional private registry host for K3s containerd pulls (writes /etc/rancher/k3s/registries.yaml); empty keeps preload-only")
	imagePullRegistryUsernameEnv := fs.String("image-pull-registry-username-env", "", "env var name holding the image-pull registry username (required when --image-pull-registry is set; e.g. DEV_REGISTRY_USER)")
	imagePullRegistryTokenEnv := fs.String("image-pull-registry-token-env", "", "env var name holding the image-pull registry password/token (required when --image-pull-registry is set; e.g. DEV_REGISTRY_TOKEN)")
	imagePullRegistryTLSVerifyEnv := fs.String("image-pull-registry-tls-verify-env", "", "env var name holding true|false for registry TLS verify (optional; default true; e.g. DEV_REGISTRY_TLS_VERIFY)")
	enrollmentOut := fs.String("enrollment-out", "", "legacy-only owner path for a worker/prime enrollment artifact; unsupported by embedded-etcd releases")
	controlEndpoint := fs.String("control-endpoint", "", "legacy enrollment API URL; embedded-etcd peers use their signed inventory-bound bootstrap endpoint")
	workerName := fs.String("worker-name", "", "legacy enrollment node name; embedded-etcd peer enrollment uses --server-name")
	serverName := fs.String("server-name", "", "inventory node name for cluster-server-enrollment-create")
	workerRole := fs.String("worker-role", "worker", "legacy enrollment/registration role: worker, inference, or prime")
	enrollmentTTL := fs.String("enrollment-ttl", "15m", "legacy enrollment validity, from 1 minute through 24 hours")
	enrollmentFile := fs.String("enrollment-file", "", "legacy protected enrollment artifact; embedded-etcd peers use --server-enrollment-file internally")
	clusterSignerFingerprint := fs.String("cluster-signer-fingerprint", "", "pinned enrollment signer fingerprint for staged embedded-etcd peers or legacy join")
	clusterInit := fs.Bool("cluster-init", false, "deprecated manual topology flag; signed embedded-etcd inventory selects the bootstrap server")
	clusterInventoryPath := fs.String("cluster-inventory", "", "path to the install-time embedded-etcd inventory JSON file")
	bootstrapMode := fs.String("bootstrap-mode", "fresh", "install bootstrap source: fresh, adopt, restore-config, or restore-recovery-set")
	configurationEndpoint := fs.String("configuration-endpoint", "", "HTTPS base URL of the control-plane API for configuration export/import")
	configurationTokenFile := fs.String("configuration-token-file", "", "protected file containing a control-plane bearer token for configuration export/import")
	configurationArchivePath := fs.String("configuration-archive", "", "portable encrypted configuration archive file path")
	configurationArchiveKeyFile := fs.String("configuration-archive-key-file", "", "protected file containing the 32-byte or base64-encoded archive encryption key")
	replaceConfiguration := fs.Bool("replace-configuration", false, "configuration-import only: explicitly replace the active desired configuration")
	recoverySetPath := fs.String("recovery-set", "", "empty destination directory for a PostgreSQL recovery set (required by backup on PostgreSQL installations)")
	recoveryMetadataArchive := fs.String("recovery-metadata-archive", "", "original signed metadata archive for independent portable recovery-set verification")
	preparedConfigurationArchive := fs.String("prepared-configuration-archive", "", "internal: sealed configuration archive supplied by the host-agent backup operation")
	recoveryDataOnly := fs.Bool("recovery-data-only", false, "internal: create a clean-reinstall recovery set without the separate configuration archive")
	portableRecovery := fs.Bool("portable-recovery", false, "create an encrypted full-appliance recovery set for fresh inventory recovery; requires --configuration-archive-key-file")
	keepWritersFenced := fs.Bool("keep-writers-fenced", false, "portable backup for planned reset: keep applications stopped after a verified backup")
	channelIntegrationRuntimeFile := fs.String("channel-integration-runtime-file", "", "protected JSON runtime descriptor for the channel-integrations capability")
	cloudflareTunnelTokenFile := fs.String("cloudflare-tunnel-token-file", "", "protected Cloudflare Tunnel token file for local LAN installs; omit for cloud installs")
	deploymentConfig := fs.String("deployment-config", "", "non-secret deployment policy as JSON; omit to preserve current defaults")
	authServiceOTPDeliveryMode := fs.String("auth-service-otp-delivery-mode", "", "Auth Service OTP delivery mode: event (default) or local (development/test only)")
	geoSnapshotEnabled := fs.Bool("geo-snapshot-enabled", false, "enable operator-directed Geo-Zone S3 snapshots")
	geoSnapshotConsumer := fs.Bool("geo-snapshot-consumer", false, "consume a published Geo dataset without local authoring")
	geoSnapshotSyncInterval := fs.String("geo-snapshot-sync-interval", "", "published Geo synchronization interval (default 24h in consumer mode)")
	geoSnapshotEndpoint := fs.String("geo-snapshot-endpoint", "", "S3-compatible endpoint for Geo-Zone snapshots")
	geoSnapshotBucket := fs.String("geo-snapshot-bucket", "", "S3 bucket for Geo-Zone snapshots")
	geoSnapshotRegion := fs.String("geo-snapshot-region", "", "S3 signing region for Geo-Zone snapshots")
	geoSnapshotPrefix := fs.String("geo-snapshot-prefix", "", "object prefix for Geo-Zone snapshots (default geo/zones)")
	geoSnapshotCredentialsFile := fs.String("geo-snapshot-credentials-file", "", "protected JSON file containing accessKey and secretKey for Geo-Zone snapshots")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *output != "text" && *output != "json" {
		fmt.Fprintf(os.Stderr, "zonctl: invalid --output %q: must be \"text\" or \"json\"\n", *output)
		return 2
	}
	if *nodeName == "" {
		hostname := ""
		if h, err := os.Hostname(); err == nil {
			hostname = h
		}
		*nodeName = resolveApplianceNodeName(*stateDir, hostname)
	}

	deployment, err := deploymentconfig.Parse(*deploymentConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zonctl: %v\n", err)
		return 2
	}
	opts := cliOptions{
		deploymentConfig:              deployment,
		dryRun:                        *dryRun,
		output:                        *output,
		stateDir:                      *stateDir,
		configPath:                    *configPath,
		bundleDir:                     *bundleDir,
		packDirs:                      append([]string(nil), packDirs...),
		publicKey:                     *publicKey,
		applianceProfile:              *applianceProfile,
		nodeName:                      *nodeName,
		applianceName:                 *applianceName,
		dnsZone:                       *dnsZone,
		publicOrigin:                  *publicOrigin,
		providerOrigin:                *providerOrigin,
		operatorOrigin:                *operatorOrigin,
		channelIntegrationOrigin:      *channelIntegrationOrigin,
		tlsTermination:                *tlsTermination,
		tlsSANs:                       append([]string(nil), tlsSANs...),
		tlsCertificateFile:            *tlsCertificateFile,
		tlsKeyFile:                    *tlsKeyFile,
		tlsSecretName:                 *tlsSecretName,
		preserveFailedState:           *preserveFailedState,
		applicationOnly:               *applicationOnly,
		backupID:                      *backupID,
		confirm:                       *confirm,
		acknowledgeDataLoss:           *acknowledgeDataLoss,
		forceDataLoss:                 *forceDataLoss,
		forceAdopt:                    *forceAdopt,
		imagePullRegistry:             *imagePullRegistry,
		imagePullRegistryUsernameEnv:  *imagePullRegistryUsernameEnv,
		imagePullRegistryTokenEnv:     *imagePullRegistryTokenEnv,
		imagePullRegistryTLSVerifyEnv: *imagePullRegistryTLSVerifyEnv,
		enrollmentOut:                 *enrollmentOut,
		controlEndpoint:               *controlEndpoint,
		workerName:                    *workerName,
		serverName:                    *serverName,
		workerRole:                    *workerRole,
		enrollmentTTL:                 *enrollmentTTL,
		enrollmentFile:                *enrollmentFile,
		clusterSignerFingerprint:      *clusterSignerFingerprint,
		clusterInit:                   *clusterInit,
		clusterInventoryPath:          *clusterInventoryPath,
		bootstrapMode:                 *bootstrapMode,
		configurationEndpoint:         *configurationEndpoint,
		configurationTokenFile:        *configurationTokenFile,
		configurationArchivePath:      *configurationArchivePath,
		configurationArchiveKeyFile:   *configurationArchiveKeyFile,
		replaceConfiguration:          *replaceConfiguration,
		recoverySetPath:               *recoverySetPath,
		recoveryMetadataArchive:       *recoveryMetadataArchive,
		preparedConfigurationArchive:  *preparedConfigurationArchive,
		recoveryDataOnly:              *recoveryDataOnly,
		portableRecovery:              *portableRecovery,
		keepWritersFenced:             *keepWritersFenced,
		channelIntegrationRuntimeFile: *channelIntegrationRuntimeFile,
		cloudflareTunnelTokenFile:     *cloudflareTunnelTokenFile,
		authServiceOTPDeliveryMode:    *authServiceOTPDeliveryMode,
		geoSnapshotEnabled:            *geoSnapshotEnabled,
		geoSnapshotConsumer:           *geoSnapshotConsumer,
		geoSnapshotSyncInterval:       *geoSnapshotSyncInterval,
		geoSnapshotEndpoint:           *geoSnapshotEndpoint,
		geoSnapshotBucket:             *geoSnapshotBucket,
		geoSnapshotRegion:             *geoSnapshotRegion,
		geoSnapshotPrefix:             *geoSnapshotPrefix,
		geoSnapshotCredentialsFile:    *geoSnapshotCredentialsFile,
	}

	logger := newLogger(redact.New(), opts.output)
	result := dispatch(spec, opts, logger)
	return emit(result, opts.output)
}

func installTLSSANs(opts cliOptions) []string {
	fqdn := ""
	if identity, err := productconfig.ResolveApplianceIdentity(opts.applianceName, opts.dnsZone); err == nil {
		fqdn = identity.FQDN
	}
	extra := append([]string(nil), opts.tlsSANs...)
	// Always include management AP SANs and appliance-name.local so mDNS /
	// Wi-Fi AP enablement works with the install-time certificate
	// (https://manage.ap/, https://10.42.0.1/, https://<appliance-name>.local/).
	extra = append([]string{
		productconfig.WifiAPManagementHostname,
		productconfig.WifiAPManagementAddress,
	}, extra...)
	if san := applianceMDNSTLSSAN(opts.applianceName); san != "" {
		extra = append([]string{san}, extra...)
	}
	return effectiveTLSSANs(opts.nodeName, fqdn, extra...)
}

func geoSnapshotConfig(opts cliOptions) productconfig.GeoSnapshotConfig {
	return productconfig.GeoSnapshotConfig{
		Enabled:           opts.geoSnapshotEnabled || opts.geoSnapshotConsumer || opts.geoSnapshotSyncInterval != "",
		Consumer:          opts.geoSnapshotConsumer,
		SyncInterval:      opts.geoSnapshotSyncInterval,
		Endpoint:          opts.geoSnapshotEndpoint,
		Bucket:            opts.geoSnapshotBucket,
		Region:            opts.geoSnapshotRegion,
		Prefix:            opts.geoSnapshotPrefix,
		CredentialsSecret: "geo-snapshot-credentials",
	}
}

func effectiveTLSSANs(nodeName, fqdn string, extra ...string) []string {
	var out []string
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
	appendUnique(nodeName)
	for _, san := range extra {
		appendUnique(san)
	}
	return out
}

func applianceMDNSTLSSAN(applianceName string) string {
	applianceName, err := productconfig.NormalizeApplianceName(applianceName)
	if err != nil {
		return ""
	}
	return applianceName + ".local"
}

func parseOptionalBool(value string) (bool, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return false, false, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, true, err
	}
	return parsed, true, nil
}

func newLogger(r *redact.Redactor, output string) *slog.Logger {
	handlerOpts := &slog.HandlerOptions{Level: slog.LevelWarn}
	var base slog.Handler
	if output == "json" {
		base = slog.NewJSONHandler(os.Stderr, handlerOpts)
	} else {
		base = slog.NewTextHandler(os.Stderr, handlerOpts)
	}
	return slog.New(redact.NewHandler(base, r))
}
