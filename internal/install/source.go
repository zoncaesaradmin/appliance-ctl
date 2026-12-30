package install

import (
	"context"
	"fmt"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/bundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
	"github.com/zoncaesaradmin/appliance-ctl/internal/zonctlhost"
)

// Resolved is every artifact the install sequence needs, as verified
// local filesystem paths loaded from the signed appliance bundle.
// Install and Upgrade consume these paths without caring about bundle
// layout details.
type Resolved struct {
	Runtimes                   map[string]runtimeconfig.Selection
	BundleVersion              string
	ReleaseID                  string
	HostBaseline               bundle.HostBaseline
	Compatibility              bundle.Compatibility
	EffectiveProfile           string
	ProfileCatalog             productconfig.ProfileCatalog
	Modules                    []productconfig.ModuleDescriptor
	MiniApps                   miniapp.Catalog
	AutomationsEnabled         bool
	ChannelIntegrationsEnabled bool
	CommerceEnabled            bool
	ProviderManagementEnabled  bool
	ApplicationIdentityEnabled bool
	ApplicationAuthEnabled     bool
	LANDiscoveryEnabled        bool
	HostEnabled                bool
	FilesEnabled               bool
	ArtifactEnabled            bool
	DNSEnabled                 bool
	InferenceEnabled           bool
	GeoEnabled                 bool
	ZonctlBinaryPath           string
	// HelperBinaryPaths are durable host tools (currently helm) installed
	// next to zonctl-real so status/verify work without the temp bundle PATH.
	HelperBinaryPaths []string

	K3sBinaryPath              string
	ChartPath                  string
	RegistryChartPath          string
	DNSChartPath               string
	InferenceChartPath         string
	MessageBrokerChartPath     string
	CNPGOperatorChartPath      string
	CNPGOperatorImageReference string
	LANVIPImageReference       string
	CNPGPostgresImageReference string
	CNPGEnabled                bool
	ConfigurationPath          string
	HostAgentBinaryPath        string
	CloudflaredBinaryPath      string
	HostPackagesRootDir        string
	// MetadataBundleArchivePath is the signed base appliance metadata-bundle archive.
	MetadataBundleArchivePath string
	// HostAgentImageReference is the bundled, digest-pinned appliance host
	// agent image reference used by the host capability.
	HostAgentImageReference      string
	ArtifactServerImageReference string
	BlobStorageImageReference    string
	PostgresImageReference       string
	PostGISImageReference        string
	// DNSImageReference is the bundled, digest-pinned registry.local/coredns
	// image reference used for the landns/storage-landns capability.
	DNSImageReference string
	// InferenceImageReference is the bundled, digest-pinned
	// registry.local/inference-runtime image reference used for the
	// inference capability.
	InferenceImageReference string
	// InferenceManagerImageReference is the bundled, digest-pinned
	// registry.local/inference-manager image reference used for the
	// inference capability.
	InferenceManagerImageReference string
	// OpenWebUIImageReference and OpenWebUIGatewayImageReference are the
	// optional inference-pack images for the trusted appliance Web UI bridge.
	OpenWebUIImageReference           string
	OpenWebUIGatewayImageReference    string
	MessageBrokerImageReference       string
	ChannelIntegrationImageReference  string
	OfferingSvcImageReference         string
	ProviderSvcImageReference         string
	ApplicationIdentityImageReference string
	AuthServiceImageReference         string

	// K3sImages and OCIImages are preloaded directly into the K3s image
	// store before chart application so the appliance can run with public
	// egress denied.
	K3sImages []images.Image
	OCIImages []images.Image
}

// OfferingEnabled matches the chart/productconfig runtime shared by commerce
// and provider-management. It does not enable any additional capability.
func (r Resolved) OfferingEnabled() bool {
	return r.CommerceEnabled || r.ProviderManagementEnabled
}

// ProductImageReferences projects the verified source into typed values inputs.
// It neither selects artifacts nor rewrites any signed image reference.
func (r Resolved) ProductImageReferences() productconfig.ImageReferences {
	return productconfig.ImageReferences{
		HostAgent: r.HostAgentImageReference, ArtifactServer: r.ArtifactServerImageReference,
		BlobStorage: r.BlobStorageImageReference, Postgres: r.PostgresImageReference,
		ChannelIntegration: r.ChannelIntegrationImageReference, OfferingSvc: r.OfferingSvcImageReference,
		ApplicationIdentity: r.ApplicationIdentityImageReference, AuthService: r.AuthServiceImageReference,
		PostGIS: r.PostGISImageReference, ProviderSvc: r.ProviderSvcImageReference,
	}
}

// DatabaseEngine records the only production database engine represented by
// this release input. Keeping this derived from the verified resolved source
// avoids trusting an operator-supplied value when lifecycle code decides which
// recovery protocol is safe.
func DatabaseEngine(resolved Resolved) string {
	if strings.TrimSpace(resolved.PostgresImageReference) != "" {
		return "postgres"
	}
	return ""
}

// Source acquires and verifies every artifact Install needs, returning
// local paths. V1 uses a signed local bundle only, but the interface
// keeps the orchestration logic decoupled from bundle layout details.
// requestedProfile is the target appliance profile requested by the
// operator (or the caller's current-profile fallback). The source
// resolves it against the bundle's catalog when present, falling back to
// built-ins otherwise, so artifact selection follows the same catalog the
// installer/control plane will later use.
type Source interface {
	Resolve(ctx context.Context, requestedProfile string) (Resolved, []evidence.Check, error)
}

// OfflineSource resolves artifacts from a verified local air-gap bundle.
type OfflineSource struct {
	BundleDir string
	// PackDirs are additional signed pack bundle directories (storage-network,
	// deviceuser, std-llm) verified with the same public key and merged into Resolved.
	PackDirs  []string
	PublicKey *verify.PublicKey
}

func (s OfflineSource) Resolve(ctx context.Context, requestedProfile string) (Resolved, []evidence.Check, error) {
	_ = ctx
	b, checks, err := bundle.Load(s.BundleDir, s.PublicKey)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	var packs []*bundle.Bundle
	for _, dir := range s.PackDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		pb, packChecks, packErr := bundle.Load(dir, s.PublicKey)
		checks = append(checks, packChecks...)
		if packErr != nil {
			return Resolved{}, checks, fmt.Errorf("install: pack-dir %s: %w", dir, packErr)
		}
		packs = append(packs, pb)
	}
	view := mergedBundle{primary: b, packs: packs}
	if err := validatePackTopologies(b, packs); err != nil {
		return Resolved{}, checks, err
	}
	compat := mergeCompatibility(b, packs)
	runtimeOwners, err := runtimeBundleOwners(b, packs)
	if err != nil {
		return Resolved{}, checks, err
	}

	k3sBinaryPath, ok := b.Path("k3s-binary")
	if !ok {
		return Resolved{}, checks, fmt.Errorf("install: bundle has no k3s-binary entry")
	}
	chartPath, err := applianceChartPath(b)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	zonctlBinaryPath, err := applianceBinaryPath(b, "zonctl-real")
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	helperBinaryPaths, err := zonctlhost.ResolveHelperSourcePaths(filepath.Dir(zonctlBinaryPath))
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	configurationPath, err := configurationPath(b)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	metadataBundleArchivePath, err := requiredMetadataBundleArchivePath(b)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	metadataProfiles, err := metadatabundle.LoadProfileCatalogArchive(metadataBundleArchivePath)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: load profile catalog from metadata bundle: %w", err)
	}
	profileCatalog, err := productconfig.ProfileCatalogFromMetadata(metadataProfiles)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: convert profile catalog from metadata bundle: %w", err)
	}
	metadataModules, err := metadatabundle.LoadModuleCatalogArchive(metadataBundleArchivePath)
	var moduleCatalog []productconfig.ModuleDescriptor
	if err != nil && strings.Contains(err.Error(), "archive has no modules/catalog.yaml") {
		// Legacy fixture bundles predate the signed module catalog. Real
		// releases generated with the current metadata bundle always take the
		// manifest-driven path below.
		moduleCatalog = productconfig.BuiltInModuleCatalog()
	} else if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: load module catalog from metadata bundle: %w", err)
	} else {
		moduleCatalog, err = productconfig.ModuleCatalogFromMetadata(metadataModules)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: convert module catalog from metadata bundle: %w", err)
		}
	}
	effectiveProfile, err := productconfig.ResolveApplianceProfileWithCatalog(requestedProfile, "", profileCatalog)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}
	resolvedModules := productconfig.ResolveModulesWithCatalog(effectiveProfile, profileCatalog, productconfig.AlwaysEntitled{}, moduleCatalog)
	automationsEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityAutomations, profileCatalog)
	lanDiscoveryEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityLANDiscovery, profileCatalog)
	// Direct application endpoints require the same deviceuser host-agent
	// boundary as Wi-Fi and host details, even when the profile omits the
	// user-facing host capability.
	hostEnabled := productconfig.HostAgentEnabled(resolvedModules)
	artifactEnabled := productconfig.ModuleEnabled(resolvedModules, productconfig.ModuleNameArtifactRegistry)
	filesEnabled := productconfig.ModuleEnabled(resolvedModules, productconfig.ModuleNameFiles)
	dnsEnabled := productconfig.ModuleEnabled(resolvedModules, productconfig.ModuleNameLANDNS)
	inferenceEnabled := productconfig.ModuleEnabled(resolvedModules, productconfig.ModuleNameInferenceRuntime)
	registryChartPath := ""
	if artifactEnabled && strings.TrimSpace(compat.ArtifactServerVersion) != "" {
		registryChartPath, err = requiredRegistryChartPath(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
	}
	dnsChartPath := ""
	if dnsEnabled && strings.TrimSpace(compat.DNSVersion) != "" {
		dnsChartPath, err = requiredDNSChartPath(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
	}
	runtimes := map[string]runtimeconfig.Selection{}
	if inferenceEnabled {
		packages, err := metadatabundle.LoadPackageCatalogArchive(metadataBundleArchivePath)
		if err != nil {
			return Resolved{}, checks, err
		}
		// Inference is delivered by an optional runtime pack, not foundation.
		// Select the package declared by the unique signed runtime owner so the
		// complete metadata catalog may safely contain future architecture
		// variants of the same capability.
		owner := runtimeOwners["inference"]
		if owner == nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires an inference runtime pack", effectiveProfile)
		}
		selectedPackage := owner.Runtimes["inference"].Package
		selected, err := metadatabundle.ResolvePackage(packages, "inference", selectedPackage)
		if err != nil {
			return Resolved{}, checks, err
		}
		selected.Architecture = strings.TrimSpace(b.HostBaseline.Arch)
		if err := runtimeconfig.ValidateInference(selected); err != nil {
			return Resolved{}, checks, err
		}
		if !runtimeconfig.Equal(owner.Runtimes["inference"], selected) {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires signed inference package %s", effectiveProfile, selected.Package)
		}
		if owner.Compatibility.InferenceVersion == "" || owner.Compatibility.InferenceVersion != compat.InferenceVersion {
			return Resolved{}, checks, fmt.Errorf("install: inference runtime version is missing or inconsistent across delivery packs")
		}
		if _, err := requiredInferenceChartPath(owner); err != nil {
			return Resolved{}, checks, err
		}
		if _, err := requiredInferenceImageReference(owner); err != nil {
			return Resolved{}, checks, err
		}
		if _, err := requiredInferenceManagerImageReference(owner); err != nil {
			return Resolved{}, checks, err
		}
		runtimes["inference"] = selected
	}
	inferenceChartPath := ""
	if inferenceEnabled {
		inferenceChartPath, err = requiredInferenceChartPath(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires inference capability but its selected inference runtime pack was not provided: %w", effectiveProfile, err)
		}
	}
	// Foundation always supplies the host-side mDNS daemon and packages. The
	// lan-discovery capability controls activation; host still controls host
	// APIs and the in-cluster host-agent image.
	hostAgentBinaryPath, err := applianceBinaryPath(view, "appliance-host-agentd")
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: foundation mDNS requires host agent daemon: %w", err)
	}
	cloudflaredBinaryPath := optionalApplianceBinaryPath(view, "cloudflared")
	hostPackagesRootDir := componentRootDir(view, "host-packages")
	if hostPackagesRootDir == "" {
		return Resolved{}, checks, fmt.Errorf("install: foundation mDNS requires host-packages")
	}
	messageBrokerChartPath := optionalMessageBrokerChartPath(view)
	cnpgOperatorChartPath, cnpgOperatorImage, cnpgPostgresImage, err := resolveCNPGArtifacts(view)
	if err != nil {
		return Resolved{}, checks, err
	}

	var k3sImages, ociImages []images.Image
	for _, e := range b.Entries("k3s-images") {
		name, requireReference := imageName(e)
		k3sImages = append(k3sImages, images.Image{Name: name, ArchivePath: e.Path, ExpectedDigest: e.Digest, Category: images.CategoryK3sPlatform, RequireReference: requireReference})
	}
	for _, e := range view.Entries("oci-images") {
		name, requireReference := imageName(e)
		category := images.CategoryApplication
		if isCNPGImageReference(e.ImageReference) || isArtifactServerImageReference(e.ImageReference) || isBlobStorageImageReference(e.ImageReference) || isPostgresImageReference(e.ImageReference) || isPostGISImageReference(e.ImageReference) || isChannelIntegrationImageReference(e.ImageReference) || isOfferingSvcImageReference(e.ImageReference) || isProviderSvcImageReference(e.ImageReference) || isApplicationIdentityImageReference(e.ImageReference) || isAuthServiceImageReference(e.ImageReference) || isDNSImageReference(e.ImageReference) || isInferenceRuntimeImageReference(e.ImageReference) || isInferenceManagerImageReference(e.ImageReference) || isOpenWebUIImageReference(e.ImageReference) || isOpenWebUIGatewayImageReference(e.ImageReference) || isMessageBrokerImageReference(e.ImageReference) {
			category = images.CategoryDependency
		}
		ociImages = append(ociImages, images.Image{Name: name, ArchivePath: e.Path, ExpectedDigest: e.Digest, Category: category, RequireReference: requireReference})
	}
	hostAgentImageReference := ""
	if hostEnabled {
		hostAgentImageReference, err = requiredHostAgentImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
	}
	artifactServerImageReference := ""
	if artifactEnabled && strings.TrimSpace(compat.ArtifactServerVersion) != "" {
		artifactServerImageReference, err = requiredArtifactServerImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
	}
	blobStorageImageReference, err := requiredBlobStorageImageReference(view)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: foundation blob storage requires a signed image: %w", err)
	}
	dnsImageReference := ""
	if dnsEnabled && strings.TrimSpace(compat.DNSVersion) != "" {
		dnsImageReference, err = requiredDNSImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
	}
	inferenceImageReference := ""
	inferenceManagerImageReference := ""
	openWebUIImageReference := ""
	openWebUIGatewayImageReference := ""
	if inferenceEnabled {
		inferenceImageReference, err = requiredInferenceImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires inference capability but its selected inference runtime pack was not provided: %w", effectiveProfile, err)
		}
		inferenceManagerImageReference, err = requiredInferenceManagerImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires inference capability but its selected inference manager pack was not provided: %w", effectiveProfile, err)
		}
		openWebUIImageReference, err = optionalOpenWebUIImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
		openWebUIGatewayImageReference, err = optionalOpenWebUIGatewayImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: %w", err)
		}
		if (openWebUIImageReference == "") != (openWebUIGatewayImageReference == "") {
			return Resolved{}, checks, fmt.Errorf("install: inference delivery must include Open WebUI and its session-bridge gateway together")
		}
	}
	messageBrokerImageReference := optionalMessageBrokerImageReference(view)
	postgresImageReference := optionalPostgresImageReference(view)
	geoEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityGeoSpatialStore, profileCatalog)
	postGISImageReference := ""
	if geoEnabled {
		if postgresImageReference == "" {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires the PostGIS database image", effectiveProfile)
		}
		postGISImageReference = postgresImageReference
	}
	channelIntegrationsEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityChannelIntegrations, profileCatalog)
	channelIntegrationImageReference := ""
	if channelIntegrationsEnabled {
		channelIntegrationImageReference, err = requiredChannelIntegrationImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires channel-integrations capability but its image is missing: %w", effectiveProfile, err)
		}
	}
	commerceEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityCommerce, profileCatalog)
	providerManagementEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityProviderManagement, profileCatalog)
	offeringSvcImageReference := ""
	if commerceEnabled || providerManagementEnabled {
		offeringSvcImageReference, err = requiredOfferingSvcImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires the offering runtime but its image is missing: %w", effectiveProfile, err)
		}
	}
	providerSvcImageReference := ""
	if providerManagementEnabled {
		providerSvcImageReference, err = requiredProviderSvcImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires provider-management capability but its image is missing: %w", effectiveProfile, err)
		}
	}
	applicationIdentityEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityApplicationIdentity, profileCatalog)
	applicationIdentityImageReference := ""
	if applicationIdentityEnabled {
		applicationIdentityImageReference, err = requiredApplicationIdentityImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires application-identity capability but its image is missing: %w", effectiveProfile, err)
		}
	}
	applicationAuthEnabled := productconfig.HasCapabilityInCatalog(effectiveProfile, productconfig.CapabilityApplicationAuth, profileCatalog)
	authServiceImageReference := ""
	if applicationAuthEnabled {
		authServiceImageReference, err = requiredAuthServiceImageReference(view)
		if err != nil {
			return Resolved{}, checks, fmt.Errorf("install: profile %q requires application-auth capability but its image is missing: %w", effectiveProfile, err)
		}
	}
	miniApps, err := resolveMiniApps(view, b.HostBaseline.Arch, applicationIdentityEnabled && applicationAuthEnabled && providerManagementEnabled)
	if err != nil {
		return Resolved{}, checks, fmt.Errorf("install: %w", err)
	}

	return Resolved{
		Runtimes:                          runtimes,
		BundleVersion:                     b.BundleVersion,
		ReleaseID:                         b.ReleaseID,
		HostBaseline:                      b.HostBaseline,
		Compatibility:                     compat,
		EffectiveProfile:                  effectiveProfile,
		ProfileCatalog:                    profileCatalog,
		Modules:                           moduleCatalog,
		MiniApps:                          miniApps,
		AutomationsEnabled:                automationsEnabled,
		ChannelIntegrationsEnabled:        channelIntegrationsEnabled,
		CommerceEnabled:                   commerceEnabled,
		ProviderManagementEnabled:         providerManagementEnabled,
		ApplicationIdentityEnabled:        applicationIdentityEnabled,
		ApplicationAuthEnabled:            applicationAuthEnabled,
		LANDiscoveryEnabled:               lanDiscoveryEnabled,
		HostEnabled:                       hostEnabled,
		FilesEnabled:                      filesEnabled,
		ArtifactEnabled:                   artifactEnabled,
		DNSEnabled:                        dnsEnabled,
		InferenceEnabled:                  inferenceEnabled,
		GeoEnabled:                        geoEnabled,
		ZonctlBinaryPath:                  zonctlBinaryPath,
		HelperBinaryPaths:                 helperBinaryPaths,
		K3sBinaryPath:                     k3sBinaryPath,
		ChartPath:                         chartPath,
		RegistryChartPath:                 registryChartPath,
		DNSChartPath:                      dnsChartPath,
		InferenceChartPath:                inferenceChartPath,
		MessageBrokerChartPath:            messageBrokerChartPath,
		CNPGOperatorChartPath:             cnpgOperatorChartPath,
		CNPGOperatorImageReference:        cnpgOperatorImage,
		CNPGPostgresImageReference:        cnpgPostgresImage,
		ConfigurationPath:                 configurationPath,
		HostAgentBinaryPath:               hostAgentBinaryPath,
		CloudflaredBinaryPath:             cloudflaredBinaryPath,
		HostPackagesRootDir:               hostPackagesRootDir,
		MetadataBundleArchivePath:         metadataBundleArchivePath,
		HostAgentImageReference:           hostAgentImageReference,
		ArtifactServerImageReference:      artifactServerImageReference,
		BlobStorageImageReference:         blobStorageImageReference,
		PostgresImageReference:            postgresImageReference,
		PostGISImageReference:             postGISImageReference,
		DNSImageReference:                 dnsImageReference,
		InferenceImageReference:           inferenceImageReference,
		InferenceManagerImageReference:    inferenceManagerImageReference,
		OpenWebUIImageReference:           openWebUIImageReference,
		OpenWebUIGatewayImageReference:    openWebUIGatewayImageReference,
		MessageBrokerImageReference:       messageBrokerImageReference,
		ChannelIntegrationImageReference:  channelIntegrationImageReference,
		OfferingSvcImageReference:         offeringSvcImageReference,
		ProviderSvcImageReference:         providerSvcImageReference,
		ApplicationIdentityImageReference: applicationIdentityImageReference,
		AuthServiceImageReference:         authServiceImageReference,
		K3sImages:                         k3sImages,
		OCIImages:                         ociImages,
	}, checks, nil
}

// entrySource is anything that can list verified bundle entries by component.
type entrySource interface {
	Entries(component string) []bundle.Entry
}

// mergedBundle presents primary + pack entries as one lookup surface for
// charts, CRDs, and OCI images while keeping base-only artifacts on primary.
type mergedBundle struct {
	primary *bundle.Bundle
	packs   []*bundle.Bundle
}

func (m mergedBundle) Entries(component string) []bundle.Entry {
	out := append([]bundle.Entry{}, m.primary.Entries(component)...)
	for _, p := range m.packs {
		out = append(out, p.Entries(component)...)
	}
	return out
}

func validatePackTopologies(primary *bundle.Bundle, packs []*bundle.Bundle) error {
	for _, pack := range packs {
		if pack.Compatibility.DeploymentTopology != primary.Compatibility.DeploymentTopology {
			return fmt.Errorf("install: delivery pack deployment topology %q does not match foundation %q", pack.Compatibility.DeploymentTopology, primary.Compatibility.DeploymentTopology)
		}
	}
	return nil
}

func mergeCompatibility(primary *bundle.Bundle, packs []*bundle.Bundle) bundle.Compatibility {
	compat := primary.Compatibility
	for _, p := range packs {
		if strings.TrimSpace(compat.InferenceVersion) == "" {
			compat.InferenceVersion = p.Compatibility.InferenceVersion
		}
		if strings.TrimSpace(compat.ArtifactServerVersion) == "" {
			compat.ArtifactServerVersion = p.Compatibility.ArtifactServerVersion
		}
		if strings.TrimSpace(compat.DNSVersion) == "" {
			compat.DNSVersion = p.Compatibility.DNSVersion
		}
	}
	return compat
}

func isArtifactServerImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/artifact-server@sha256:")
}

func isBlobStorageImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/blob-storage@sha256:")
}

func isPostgresImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/postgis@sha256:")
}

func isPostGISImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/postgis@sha256:")
}

func isChannelIntegrationImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/channel-integration@sha256:")
}

func isOfferingSvcImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/offering-svc@sha256:")
}

func isProviderSvcImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/provider-svc@sha256:")
}

func isApplicationIdentityImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/application-identity@sha256:")
}

func isAuthServiceImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/auth-service@sha256:")
}

func requiredProviderSvcImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isProviderSvcImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple provider-svc image references")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/provider-svc@sha256 image")
	}
	return found, nil
}

func requiredAuthServiceImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isAuthServiceImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple auth service image references")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/auth-service@sha256 image")
	}
	return found, nil
}

func requiredApplicationIdentityImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isApplicationIdentityImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple application identity image references")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/application-identity@sha256 image")
	}
	return found, nil
}

func requiredOfferingSvcImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isOfferingSvcImageReference(e.ImageReference) {
			continue
		}
		candidate := strings.TrimSpace(e.ImageReference)
		// provider-stack and app-stack intentionally share the offering
		// service image. Repeated identical entries are valid after pack
		// merge; conflicting digests are still rejected below.
		if found != "" && found != candidate {
			return "", fmt.Errorf("bundle has multiple offering-svc image references")
		}
		found = candidate
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/offering-svc@sha256 image")
	}
	return found, nil
}

func requiredChannelIntegrationImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isChannelIntegrationImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple channel integration image references")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/channel-integration@sha256 image")
	}
	return found, nil
}

func optionalPostgresImageReference(b entrySource) string {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isPostgresImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return ""
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	return found
}

func isDNSImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/coredns@sha256:")
}

func isInferenceRuntimeImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/inference-runtime@sha256:")
}

func isInferenceManagerImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/inference-manager@sha256:")
}

func isOpenWebUIImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/open-webui@sha256:")
}

func isOpenWebUIGatewayImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/open-webui-gateway@sha256:")
}

func isMessageBrokerImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/nats@sha256:")
}

func optionalMessageBrokerImageReference(b entrySource) string {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isMessageBrokerImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return ""
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	return found
}

func isHostAgentImageReference(ref string) bool {
	return strings.HasPrefix(strings.TrimSpace(ref), "registry.local/appliance-host-agent@sha256:")
}

func requiredHostAgentImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isHostAgentImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple appliance host agent image entries")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/appliance-host-agent@sha256 image entry")
	}
	return found, nil
}

func requiredArtifactServerImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isArtifactServerImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple artifact server image entries")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/artifact-server@sha256 image entry")
	}
	return found, nil
}

func requiredBlobStorageImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isBlobStorageImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple blob-storage image entries")
		}
		found = e.ImageReference
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no registry.local/blob-storage digest-pinned image entry")
	}
	return found, nil
}

func requiredDNSImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isDNSImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple coredns image entries")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/coredns@sha256 image entry")
	}
	return found, nil
}

func requiredInferenceImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isInferenceRuntimeImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple inference-runtime image entries")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/inference-runtime@sha256 image entry")
	}
	return found, nil
}

func requiredInferenceManagerImageReference(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !isInferenceManagerImageReference(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple inference-manager image entries")
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/inference-manager@sha256 image entry")
	}
	return found, nil
}

func requiredOpenWebUIImageReference(b entrySource) (string, error) {
	return requiredUniqueImageReference(b, isOpenWebUIImageReference, "Open WebUI")
}

func requiredOpenWebUIGatewayImageReference(b entrySource) (string, error) {
	return requiredUniqueImageReference(b, isOpenWebUIGatewayImageReference, "Open WebUI gateway")
}

func optionalOpenWebUIImageReference(b entrySource) (string, error) {
	return optionalUniqueImageReference(b, isOpenWebUIImageReference, "Open WebUI")
}

func optionalOpenWebUIGatewayImageReference(b entrySource) (string, error) {
	return optionalUniqueImageReference(b, isOpenWebUIGatewayImageReference, "Open WebUI gateway")
}

func optionalUniqueImageReference(b entrySource, matches func(string) bool, description string) (string, error) {
	value, err := requiredUniqueImageReference(b, matches, description)
	if err != nil && strings.Contains(err.Error(), "has no canonical") {
		return "", nil
	}
	return value, err
}

func requiredUniqueImageReference(b entrySource, matches func(string) bool, description string) (string, error) {
	var found string
	for _, e := range b.Entries("oci-images") {
		if !matches(e.ImageReference) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple %s image entries", description)
		}
		found = strings.TrimSpace(e.ImageReference)
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no canonical registry.local/%s@sha256 image entry", strings.ReplaceAll(strings.ToLower(description), " ", "-"))
	}
	return found, nil
}

func imageName(e bundle.Entry) (string, bool) {
	if e.ImageReference != "" {
		return e.ImageReference, true
	}
	return e.Path, false
}

func applianceChartPath(b entrySource) (string, error) {
	entries := b.Entries("chart")
	if len(entries) == 0 {
		return "", fmt.Errorf("bundle has no chart entry")
	}
	if len(entries) == 1 {
		return entries[0].Path, nil
	}
	for _, e := range entries {
		base := strings.ToLower(filepath.Base(e.Path))
		if base == "appliance-chart.tgz" || strings.HasPrefix(base, "appliance-chart-") {
			return e.Path, nil
		}
	}
	return "", fmt.Errorf("bundle has multiple chart entries but none named appliance-chart-*")
}

func requiredRegistryChartPath(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("chart") {
		base := strings.ToLower(filepath.Base(e.Path))
		if !strings.HasPrefix(base, "appliance-registry-") {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple appliance-registry chart entries")
		}
		found = e.Path
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no appliance-registry chart entry")
	}
	return found, nil
}

func requiredDNSChartPath(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("chart") {
		base := strings.ToLower(filepath.Base(e.Path))
		if !strings.HasPrefix(base, "appliance-dns-") {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple appliance-dns chart entries")
		}
		found = e.Path
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no appliance-dns chart entry")
	}
	return found, nil
}

func requiredInferenceChartPath(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("chart") {
		base := strings.ToLower(filepath.Base(e.Path))
		if !strings.HasPrefix(base, "appliance-inference-") {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple appliance-inference chart entries")
		}
		found = e.Path
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no appliance-inference chart entry")
	}
	return found, nil
}

func optionalMessageBrokerChartPath(b entrySource) string {
	var found string
	for _, e := range b.Entries("chart") {
		base := strings.ToLower(filepath.Base(e.Path))
		if !strings.HasPrefix(base, "appliance-message-broker-") {
			continue
		}
		if found != "" {
			return ""
		}
		found = e.Path
	}
	return found
}

func crdPaths(b entrySource) []string {
	entries := b.Entries("kubernetes-crds")
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	sort.Strings(paths)
	return paths
}

func requiredMetadataBundleArchivePath(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("artifacts") {
		base := strings.ToLower(filepath.Base(e.Path))
		if !strings.HasPrefix(base, "appliance-metadata-bundle-") || !strings.HasSuffix(base, ".tar.zst") {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple appliance metadata-bundle archives")
		}
		found = e.Path
	}
	if found == "" {
		return "", fmt.Errorf("bundle has no appliance-metadata-bundle-*.tar.zst artifact")
	}
	return found, nil
}

func configurationPath(b entrySource) (string, error) {
	entries := b.Entries("configuration")
	if len(entries) == 0 {
		return "", fmt.Errorf("bundle has no configuration entry")
	}
	if len(entries) == 1 {
		return entries[0].Path, nil
	}
	for _, e := range entries {
		base := strings.ToLower(filepath.Base(e.Path))
		if base == "values.yaml" || base == "values.yml" {
			return e.Path, nil
		}
	}
	return "", fmt.Errorf("bundle has multiple configuration entries but none is values.yaml/values.yml")
}

func optionalCatalogPath(b entrySource) (string, error) {
	var found string
	for _, e := range b.Entries("configuration") {
		base := strings.ToLower(filepath.Base(e.Path))
		if base != "appliance-catalog.json" {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("bundle has multiple configuration entries named appliance-catalog.json")
		}
		found = e.Path
	}
	return found, nil
}

func applianceBinaryPath(b entrySource, baseName string) (string, error) {
	for _, e := range b.Entries("appliance") {
		if strings.EqualFold(filepath.Base(e.Path), baseName) {
			return e.Path, nil
		}
	}
	return "", fmt.Errorf("bundle has no appliance entry named %s", baseName)
}

func optionalApplianceBinaryPath(b entrySource, baseName string) string {
	path, err := applianceBinaryPath(b, baseName)
	if err != nil {
		return ""
	}
	return path
}

func componentRootDir(b entrySource, component string) string {
	entries := b.Entries(component)
	if len(entries) == 0 {
		return ""
	}
	for path := filepath.Clean(entries[0].Path); ; path = filepath.Dir(path) {
		if filepath.Base(path) == component {
			return path
		}
		parent := filepath.Dir(path)
		if parent == path {
			return ""
		}
	}
}

// FilterOCIImages removes dependency archives that the resolved module set
// does not need, while preserving the original relative order of everything
// else for deterministic preload behavior.
func (r Resolved) FilterOCIImages(all []images.Image) []images.Image {
	out := make([]images.Image, 0, len(all))
	for _, image := range all {
		if strings.HasPrefix(image.Name, "registry.local/kube-vip@") && image.Name != r.LANVIPImageReference {
			continue
		}
		if isCNPGImageReference(image.Name) && !r.CNPGEnabled {
			continue
		}
		if strings.HasPrefix(image.Name, miniapp.ImagePrefix) && !r.includesMiniAppImage(image.Name) {
			continue
		}
		if isHostAgentImageReference(image.Name) && !r.HostEnabled {
			continue
		}
		if strings.HasPrefix(image.Name, "registry.local/offering-svc@") && !r.OfferingEnabled() {
			continue
		}
		if strings.HasPrefix(image.Name, "registry.local/provider-svc@") && !r.ProviderManagementEnabled {
			continue
		}
		if strings.HasPrefix(image.Name, "registry.local/application-identity@") && !r.ApplicationIdentityEnabled {
			continue
		}
		if strings.HasPrefix(image.Name, "registry.local/auth-service@") && !r.ApplicationAuthEnabled {
			continue
		}
		if image.Category == images.CategoryDependency {
			if strings.HasPrefix(image.Name, "registry.local/artifact-server@") && !r.ArtifactEnabled {
				continue
			}
			if strings.HasPrefix(image.Name, "registry.local/channel-integration@") && !r.ChannelIntegrationsEnabled {
				continue
			}
			if strings.HasPrefix(image.Name, "registry.local/coredns@") && !r.DNSEnabled {
				continue
			}
			if (strings.HasPrefix(image.Name, "registry.local/inference-runtime@") ||
				strings.HasPrefix(image.Name, "registry.local/inference-manager@") ||
				strings.HasPrefix(image.Name, "registry.local/open-webui@") ||
				strings.HasPrefix(image.Name, "registry.local/open-webui-gateway@")) && !r.InferenceEnabled {
				continue
			}
		}
		out = append(out, image)
	}
	return out
}

// FilterApplicationOCIImages keeps only images owned by the application-facing
// rollouts. This includes the control-plane and UI images as well as optional
// application services, but never imports host-agent or infrastructure images
// during an application-only refresh.
func (r Resolved) FilterApplicationOCIImages(all []images.Image) []images.Image {
	allowed := map[string]struct{}{}
	for _, ref := range []string{
		r.PostGISImageReference,
		r.LANVIPImageReference,
		r.ChannelIntegrationImageReference,
		r.OfferingSvcImageReference,
		r.ProviderSvcImageReference,
		r.ApplicationIdentityImageReference,
		r.AuthServiceImageReference,
	} {
		if ref = strings.TrimSpace(ref); ref != "" {
			allowed[ref] = struct{}{}
		}
	}

	out := make([]images.Image, 0, len(all))
	for _, image := range all {
		if _, ok := allowed[image.Name]; ok {
			out = append(out, image)
			continue
		}
		// Control-plane and UI archives are CategoryApplication entries but do
		// not have capability-specific Resolved fields. Keep them in the
		// application refresh while excluding the host-side agent image.
		if image.Category == images.CategoryApplication && !isHostAgentImageReference(image.Name) {
			out = append(out, image)
		}
	}
	return out
}

func (r Resolved) ArtifactServerComponentVersion(version string) string {
	if r.ArtifactEnabled {
		return version
	}
	return ""
}

func (r Resolved) DNSComponentVersion(version string) string {
	if r.DNSEnabled {
		return version
	}
	return ""
}

func (r Resolved) InferenceComponentVersion(version string) string {
	if r.InferenceEnabled {
		return version
	}
	return ""
}

// A runtime must be supplied by exactly one signed pack from the same release.
// Reject duplicate variants even when they share an engine or identical image.
func runtimeBundleOwners(primary *bundle.Bundle, packs []*bundle.Bundle) (map[string]*bundle.Bundle, error) {
	owners := map[string]*bundle.Bundle{}
	all := append([]*bundle.Bundle{primary}, packs...)
	for _, pack := range all {
		if len(pack.Runtimes) > 0 && pack.BundleVersion != primary.BundleVersion {
			return nil, fmt.Errorf("install: runtime pack version %q does not match foundation %q", pack.BundleVersion, primary.BundleVersion)
		}
		for capability := range pack.Runtimes {
			if owners[capability] != nil {
				return nil, fmt.Errorf("install: multiple delivery packs supply runtime %q; select exactly one variant", capability)
			}
			owners[capability] = pack
		}
	}
	return owners, nil
}
