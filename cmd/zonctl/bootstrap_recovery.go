package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/configarchive"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

type bootstrapRecoveryInputs struct {
	databasePath            string
	blobPath                string
	providerRoot            string
	setID                   string
	configPayload           []byte
	archiveID               string
	runtime                 *recoveryset.RuntimeState
	runtimeRoot             string
	runtimeDigest           string
	cleanup                 func()
	channelRuntimePath      string
	tlsCertPath, tlsKeyPath string
}

// resolveBootstrapRecoveryInputs validates the recovery-set contract shared
// by ordinary install and embedded-etcd finalization. It is deliberately
// bundle-bound: a clean reinstall must never feed a database dump or desired
// configuration captured from one platform/PostgreSQL version into another.
func resolveBootstrapRecoveryInputs(opts cliOptions, resolved install.Resolved) (bootstrapRecoveryInputs, error) {
	if opts.bootstrapMode != string(install.BootstrapRestoreRecoverySet) {
		return bootstrapRecoveryInputs{}, nil
	}
	if opts.confirm != "restore-recovery-set" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("--bootstrap-mode restore-recovery-set requires --confirm restore-recovery-set")
	}
	if strings.TrimSpace(opts.recoverySetPath) == "" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("restore-recovery-set requires --recovery-set")
	}
	portable, err := recoveryset.IsPortable(opts.recoverySetPath)
	if err != nil {
		return bootstrapRecoveryInputs{}, err
	}
	var key []byte
	if portable {
		key, err = readPortableRecoveryKey(opts.configurationArchiveKeyFile)
		if err != nil {
			return bootstrapRecoveryInputs{}, err
		}
	}
	root, set, cleanup, err := recoveryset.OpenPortable(opts.recoverySetPath, key)
	if err != nil {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set verification failed: %w", err)
	}
	success := false
	defer func() {
		if !success && cleanup != nil {
			cleanup()
		}
	}()

	if set.PlatformVersion != "" && strings.TrimSpace(resolved.BundleVersion) != "" && set.PlatformVersion != resolved.BundleVersion {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set platform version does not match the signed bundle")
	}
	if !set.DeclaresArtifact("installed-state.json") {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery set has no declared installation receipt")
	}
	recoveredState, err := state.Load(filepath.Join(root, "installed-state.json"))
	if err != nil || recoveredState == nil || recoveredState.Components.DatabaseEngine != "postgres" || recoveredState.Components.PostgresImageReference != resolved.PostgresImageReference {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set database image is incompatible with the signed bundle")
	}
	if err := validateRecoveryDatabaseProvider(recoveredState, opts, resolved, portable); err != nil {
		return bootstrapRecoveryInputs{}, err
	}
	if recoveredState.ApplianceName != opts.applianceName ||
		recoveredState.ApplianceProfile != resolved.EffectiveProfile ||
		recoveredState.DNSZone != opts.dnsZone {
		return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set appliance identity does not match the requested appliance")
	}
	var runtime *recoveryset.RuntimeState
	digest := ""
	var channelRuntimePath, tlsCertPath, tlsKeyPath string
	if portable {
		if resolved.ReleaseID == "" || recoveredState.InstalledReleaseID != resolved.ReleaseID {
			return bootstrapRecoveryInputs{}, fmt.Errorf("portable recovery requires the original signed release ID")
		}
		r, err := recoveryset.LoadRuntime(root, set, recoveredState)
		if err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		if err := validatePortableCatalog(recoveredState, resolved, r); err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		if recoveredState.Deployment.UsesCNPG() != opts.deploymentConfig.UsesCNPG() {
			if err := r.AdaptDatabaseSecrets(opts.deploymentConfig.UsesCNPG()); err != nil {
				return bootstrapRecoveryInputs{}, err
			}
		}
		runtime = &r
		digest, err = recoveryset.ChecksumFile(filepath.Join(root, "manifest.json"))
		if err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		if r, ok := runtime.Secret("ace-apps", "channel-integration-runtime"); ok && opts.channelIntegrationRuntimeFile == "" {
			channelRuntimePath = filepath.Join(root, "restored-channel-runtime.json")
			if err := os.WriteFile(channelRuntimePath, r.Data["runtime.json"], 0600); err != nil {
				return bootstrapRecoveryInputs{}, err
			}
		}
		// Preserve a separately provisioned public TLS certificate. The
		// appliance's own CA is restored and issues a new LAN-safe leaf.
		if opts.tlsCertificateFile == "" && opts.tlsKeyFile == "" {
			tlsCertPath, tlsKeyPath, err = portablePublicTLS(root, r)
			if err != nil {
				return bootstrapRecoveryInputs{}, err
			}
		}
		if recoveredState.GeoSnapshot != nil && recoveredState.GeoSnapshot.Enabled {
			if !recoveredState.GeoSnapshot.Managed && !recoveredState.GeoSnapshot.Consumer {
				return bootstrapRecoveryInputs{}, fmt.Errorf("external Geo snapshot recovery requires its verified adapter")
			}
			if recoveredState.GeoSnapshot.Consumer && strings.TrimSpace(opts.geoSnapshotCredentialsFile) == "" {
				return bootstrapRecoveryInputs{}, fmt.Errorf("published Geo source recovery requires --geo-snapshot-credentials-file")
			}
		}
	}
	var configPayload []byte
	archiveID := ""
	if set.ConfigurationArchive != "" && !portable {
		if strings.TrimSpace(opts.configurationArchiveKeyFile) == "" {
			return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set configuration archive requires --configuration-archive-key-file")
		}
		key, err := readConfigurationArchiveKey(opts.configurationArchiveKeyFile)
		if err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		archive, err := os.ReadFile(filepath.Join(root, set.ConfigurationArchive))
		if err != nil {
			return bootstrapRecoveryInputs{}, fmt.Errorf("read recovery-set configuration archive: %w", err)
		}
		archiveManifest, payload, err := configarchive.Open(archive, key)
		if err != nil {
			return bootstrapRecoveryInputs{}, fmt.Errorf("recovery-set configuration archive verification failed: %w", err)
		}
		configPayload = payload
		archiveID = archiveManifest.ArchiveID
	}
	blobPath := ""
	for _, artifact := range set.Artifacts {
		if artifact.Path == "blob-storage.tar" {
			blobPath = filepath.Join(root, artifact.Path)
			break
		}
	}
	providerRoot := ""
	if hasLogicalProviders(set) {
		if !portable && (recoveredState.Deployment.InfrastructurePolicy() != "" || opts.deploymentConfig.InfrastructurePolicy() != "") {
			return bootstrapRecoveryInputs{}, fmt.Errorf("clustered provider recovery requires in-place restore to retain runtime secrets")
		}
		if err := recoveryset.ValidateProviderBackup(root, set, true, true); err != nil {
			return bootstrapRecoveryInputs{}, err
		}
		providerRoot = root
		blobPath = ""
	} else if portable && (opts.deploymentConfig.UsesRetainedBlob() || opts.deploymentConfig.UsesRetainedMessaging()) {
		return bootstrapRecoveryInputs{}, fmt.Errorf("clustered provider restore requires logical provider artifacts")
	} else if blobPath == "" {
		return bootstrapRecoveryInputs{}, fmt.Errorf("system backup does not include required blob-storage artifact")
	}
	success = true
	return bootstrapRecoveryInputs{
		databasePath: filepath.Join(root, set.Database.Path),
		runtime:      runtime, runtimeRoot: root, runtimeDigest: digest, cleanup: cleanup, channelRuntimePath: channelRuntimePath, tlsCertPath: tlsCertPath, tlsKeyPath: tlsKeyPath,
		blobPath:      blobPath,
		providerRoot:  providerRoot,
		setID:         set.ID,
		configPayload: configPayload,
		archiveID:     archiveID,
	}, nil
}

func validateRecoveryDatabaseProvider(recovered *state.InstalledState, opts cliOptions, resolved install.Resolved, portable bool) error {
	if !portable && recovered.Deployment.UsesCNPG() != opts.deploymentConfig.UsesCNPG() {
		return fmt.Errorf("recovery-set provider differs from the selected deployment; an explicit provider-migration procedure is required")
	}
	if recovered.Deployment.UsesCNPG() && opts.deploymentConfig.UsesCNPG() && recovered.Components.CNPGPostgresImageReference != resolved.CNPGPostgresImageReference {
		return fmt.Errorf("recovery-set CNPG operand differs from the signed bundle")
	}
	return nil
}

func validatePortableCatalog(source *state.InstalledState, resolved install.Resolved, r recoveryset.RuntimeState) error {
	if source.Components.MetadataDigest != "" {
		if err := verify.VerifyDigest(resolved.MetadataBundleArchivePath, source.Components.MetadataDigest); err != nil {
			return fmt.Errorf("recovery set base metadata differs from signed bundle")
		}
	}
	expected := resolved.MiniAppComponents()
	actual := slices.Clone(source.Components.MiniApps)
	sortApps := func(apps []state.MiniAppComponent) {
		slices.SortFunc(apps, func(a, b state.MiniAppComponent) int { return strings.Compare(a.ID, b.ID) })
	}
	sortApps(expected)
	sortApps(actual)
	if !slices.Equal(actual, expected) {
		return fmt.Errorf("recovery set mini-app catalog differs from the signed bundle")
	}
	return validatePortableAssets(resolved, r)
}

// The backup producer and the recovery consumer enforce the same required
// runtime assets derived from the original signed profile and module policy.
func validatePortableAssets(resolved install.Resolved, r recoveryset.RuntimeState) error {
	for _, requirement := range []struct {
		enabled bool
		name    string
	}{{resolved.GeoEnabled, "geo-database-connection"}, {resolved.ProviderManagementEnabled, "provider-database-connection"}, {resolved.OfferingEnabled(), "offering-database-connection"}} {
		if requirement.enabled {
			if _, ok := r.Secret("ace-infra", requirement.name); !ok {
				return fmt.Errorf("recovery set lacks provider Secret %s", requirement.name)
			}
		}
	}
	if resolved.ApplicationIdentityEnabled {
		if _, ok := r.Secret("ace-apps", "application-identity-secrets"); !ok {
			return fmt.Errorf("recovery set lacks application identity keys")
		}
	}
	if resolved.ApplicationAuthEnabled {
		if _, ok := r.Secret("ace-core", "auth-service-secrets"); !ok {
			return fmt.Errorf("recovery set lacks application authentication keys")
		}
	}
	if resolved.ChannelIntegrationsEnabled {
		s, ok := r.Secret("ace-apps", "channel-integration-runtime")
		if !ok || len(s.Data["runtime.json"]) == 0 {
			return fmt.Errorf("recovery set lacks channel runtime credentials")
		}
	}
	if resolved.ArtifactEnabled {
		if !slices.ContainsFunc(r.Volumes, func(v recoveryset.RuntimeVolume) bool {
			return v.Namespace == "artifacts" && v.Claim == "appliance-registry-data"
		}) {
			return fmt.Errorf("recovery set lacks artifact registry volume")
		}
	}
	return nil
}

func portablePublicTLS(root string, r recoveryset.RuntimeState) (string, string, error) {
	leaf, ok := r.Secret("ace-control", "appliance-tls")
	if !ok {
		return "", "", nil
	}
	ca, _ := r.Secret("ace-control", "appliance-ca")
	pair, err := tls.X509KeyPair(leaf.Data["tls.crt"], leaf.Data["tls.key"])
	if err != nil {
		return "", "", fmt.Errorf("invalid recovered TLS leaf certificate")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", "", err
	}
	block, _ := pem.Decode(ca.Data["ca.crt"])
	if block == nil {
		return "", "", fmt.Errorf("invalid recovered appliance CA")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", err
	}
	if cert.CheckSignatureFrom(caCert) == nil {
		return "", "", nil
	}
	certPath, keyPath := filepath.Join(root, "restored-ingress.crt"), filepath.Join(root, "restored-ingress.key")
	if err := os.WriteFile(certPath, leaf.Data["tls.crt"], 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, leaf.Data["tls.key"], 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
