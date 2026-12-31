package productconfig

import (
	"fmt"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"gopkg.in/yaml.v3"
)

// ImageReferences names the verified, digest-pinned inputs selected from the
// signed bundle. This is an internal configuration type, not a wire format.
type ImageReferences struct {
	HostAgent           string
	ArtifactServer      string
	BlobStorage         string
	Postgres            string
	ChannelIntegration  string
	OfferingSvc         string
	ApplicationIdentity string
	AuthService         string
	PostGIS             string
	ProviderSvc         string
}

// ValuesConfig carries installer-owned product settings. Runtime is nil only
// when no inference selection is supplied (for example in values-only tooling).
// ProfileCatalog and Modules come from verified metadata, not local policy.
type CNPGValues struct {
	ImageReference string
	Instances      int
	StorageSize    string
	APIServerCIDRs []string
}

type ValuesConfig struct {
	CNPG                       *CNPGValues
	InventoryNodes             []string
	Profile                    string
	Deployment                 *deploymentconfig.Config
	ProfileCatalog             ProfileCatalog
	Modules                    []ModuleDescriptor
	MiniApps                   miniapp.Catalog
	Images                     ImageReferences
	ApplianceName              string
	DNSZone                    string
	NodeIPv4                   string
	Runtime                    *runtimeconfig.Selection
	WebUIEnabled               bool
	Origins                    OriginConfig
	TLSTermination             string
	AuthServiceOTPDeliveryMode string
}

type resolvedValuesConfig struct {
	cnpg                       *CNPGValues
	inventoryNodes             []string
	images                     ImageReferences
	workloadValues             map[string]any
	deployment                 *deploymentconfig.Config
	effectiveProfile           string
	profileCatalog             ProfileCatalog
	identity                   ApplianceIdentity
	origins                    ResolvedOrigins
	tlsTermination             string
	resolvedModules            []ModuleDescriptor
	miniApps                   miniapp.Catalog
	hostAgentEnabled           bool
	artifactEnabled            bool
	dnsEnabled                 bool
	inferenceEnabled           bool
	channelIntegrationsEnabled bool
	offeringEnabled            bool
	providerManagementEnabled  bool
	identityEnabled            bool
	authEnabled                bool
	geoEnabled                 bool
	runtime                    *runtimeconfig.Selection
	webUIEnabled               bool
	nodeIPv4                   string
	authServiceOTPDeliveryMode string
}

// resolveValuesConfig validates and derives settings without reading or writing
// files. Invalid or misassigned images fail before any values file is created.
func resolveValuesConfig(input ValuesConfig) (resolvedValuesConfig, error) {
	profile := input.Profile
	profileCatalog := input.ProfileCatalog
	modules := input.Modules
	applianceName := input.ApplianceName
	dnsZone := input.DNSZone
	nodeIPv4 := input.NodeIPv4
	runtime := input.Runtime
	webUIEnabled := input.WebUIEnabled
	tlsTermination := input.TLSTermination
	authServiceOTPDeliveryMode := input.AuthServiceOTPDeliveryMode

	effectiveProfile, err := ResolveApplianceProfileWithCatalog(profile, "", profileCatalog)
	if err != nil {
		return resolvedValuesConfig{}, err
	}
	if len(modules) == 0 {
		modules = BuiltInModuleCatalog()
	}
	resolvedModules := ResolveModulesWithCatalog(effectiveProfile, profileCatalog, AlwaysEntitled{}, modules)
	hostAgentEnabled := HostAgentEnabled(resolvedModules)
	artifactEnabled := ModuleEnabled(resolvedModules, ModuleNameArtifactRegistry)
	dnsEnabled := ModuleEnabled(resolvedModules, ModuleNameLANDNS)
	inferenceEnabled := ModuleEnabled(resolvedModules, ModuleNameInferenceRuntime)
	identity, err := ResolveApplianceIdentity(applianceName, dnsZone)
	if err != nil {
		return resolvedValuesConfig{}, err
	}
	origins, err := ResolveOrigins(input.Origins, identity)
	if err != nil {
		return resolvedValuesConfig{}, err
	}
	tlsTermination, err = normalizeTLSTermination(tlsTermination)
	if err != nil {
		return resolvedValuesConfig{}, err
	}
	images := input.Images
	images.HostAgent = strings.TrimSpace(images.HostAgent)
	images.ArtifactServer = strings.TrimSpace(images.ArtifactServer)
	images.BlobStorage = strings.TrimSpace(images.BlobStorage)
	images.Postgres = strings.TrimSpace(images.Postgres)
	images.ChannelIntegration = strings.TrimSpace(images.ChannelIntegration)
	images.OfferingSvc = strings.TrimSpace(images.OfferingSvc)
	images.ApplicationIdentity = strings.TrimSpace(images.ApplicationIdentity)
	images.AuthService = strings.TrimSpace(images.AuthService)
	images.PostGIS = strings.TrimSpace(images.PostGIS)
	images.ProviderSvc = strings.TrimSpace(images.ProviderSvc)
	if artifactEnabled && !validArtifactServerImageDigest(images.ArtifactServer) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: artifact capability requires bundled registry.local/artifact-server@sha256 image reference; got %q", images.ArtifactServer)
	}
	if !validBlobStorageImageDigest(images.BlobStorage) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: foundation requires a bundled registry.local/blob-storage@sha256 image reference; got %q", images.BlobStorage)
	}
	if images.Postgres != "" && !validPostgresImageDigest(images.Postgres) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: PostgreSQL image must be registry.local/postgis@sha256:<64>; got %q", images.Postgres)
	}
	channelIntegrationsEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityChannelIntegrations, profileCatalog)
	if channelIntegrationsEnabled && !validChannelIntegrationImageDigest(images.ChannelIntegration) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: channel-integrations capability requires a bundled registry.local/channel-integration@sha256 image reference; got %q", images.ChannelIntegration)
	}
	commerceEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityCommerce, profileCatalog)
	providerManagementEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityProviderManagement, profileCatalog)
	offeringEnabled := commerceEnabled || providerManagementEnabled
	if offeringEnabled && !validOfferingSvcImageDigest(images.OfferingSvc) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: offering or provider capability requires a bundled registry.local/offering-svc@sha256 image reference; got %q", images.OfferingSvc)
	}
	if providerManagementEnabled && !validProviderSvcImageDigest(images.ProviderSvc) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: provider-management capability requires a bundled registry.local/provider-svc@sha256 image reference; got %q", images.ProviderSvc)
	}
	identityEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityApplicationIdentity, profileCatalog)
	if identityEnabled && !validApplicationIdentityImageDigest(images.ApplicationIdentity) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: application-identity capability requires a bundled registry.local/application-identity@sha256 image reference; got %q", images.ApplicationIdentity)
	}
	authEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityApplicationAuth, profileCatalog)
	if authEnabled && !validAuthServiceImageDigest(images.AuthService) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: application-auth capability requires a bundled registry.local/auth-service@sha256 image reference; got %q", images.AuthService)
	}
	geoEnabled := HasCapabilityInCatalog(effectiveProfile, CapabilityGeoSpatialStore, profileCatalog)
	if geoEnabled && !validPostgresImageDigest(images.Postgres) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: Geo capabilities require the bundled registry.local/postgis@sha256 database image; got %q", images.Postgres)
	}
	if images.PostGIS != "" && images.PostGIS != images.Postgres {
		return resolvedValuesConfig{}, fmt.Errorf("product config: PostGIS image %q must be the platform database image %q", images.PostGIS, images.Postgres)
	}
	authServiceOTPDeliveryMode = strings.ToLower(strings.TrimSpace(authServiceOTPDeliveryMode))
	if authServiceOTPDeliveryMode != "" && authServiceOTPDeliveryMode != "local" && authServiceOTPDeliveryMode != "event" {
		return resolvedValuesConfig{}, fmt.Errorf("product config: auth service OTP delivery mode must be local or event, got %q", authServiceOTPDeliveryMode)
	}
	if authServiceOTPDeliveryMode != "" && !authEnabled {
		return resolvedValuesConfig{}, fmt.Errorf("product config: auth service OTP delivery mode requires the application-auth capability")
	}
	if hostAgentEnabled && !validHostAgentImageDigest(images.HostAgent) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: host or application capability requires a bundled digest-pinned appliance host agent image reference; got %q", images.HostAgent)
	}

	if inferenceEnabled && runtime != nil {
		if err := runtimeconfig.ValidateInference(*runtime); err != nil {
			return resolvedValuesConfig{}, fmt.Errorf("product config: %w", err)
		}
	}

	if input.Deployment.UsesCNPG() != (input.CNPG != nil) {
		return resolvedValuesConfig{}, fmt.Errorf("product config: CNPG values must be resolved from the verified deployment and inventory")
	}
	if input.Deployment.UsesMultipleReplicas() || input.Deployment.UsesClusteredMessaging() || input.Deployment.UsesDistributedBlob() {
		if len(input.InventoryNodes) < 2 {
			return resolvedValuesConfig{}, fmt.Errorf("product config: multiple application replicas require a validated server inventory")
		}
		if err := input.Deployment.ValidateReplicaCapacity(len(input.InventoryNodes)); err != nil {
			return resolvedValuesConfig{}, err
		}
		if input.Deployment.Replicas("auth-service") > 1 && authServiceOTPDeliveryMode == "local" {
			return resolvedValuesConfig{}, fmt.Errorf("product config: multiple auth-service replicas require event OTP delivery")
		}
	}
	workloadValues, err := DeploymentValues(input.Deployment, effectiveProfile, profileCatalog, modules)
	if err != nil {
		return resolvedValuesConfig{}, err
	}
	return resolvedValuesConfig{
		workloadValues:             workloadValues,
		deployment:                 input.Deployment,
		cnpg:                       input.CNPG,
		inventoryNodes:             input.InventoryNodes,
		images:                     images,
		effectiveProfile:           effectiveProfile,
		profileCatalog:             profileCatalog,
		identity:                   identity,
		origins:                    origins,
		tlsTermination:             tlsTermination,
		resolvedModules:            resolvedModules,
		miniApps:                   input.MiniApps,
		hostAgentEnabled:           hostAgentEnabled,
		artifactEnabled:            artifactEnabled,
		dnsEnabled:                 dnsEnabled,
		inferenceEnabled:           inferenceEnabled,
		channelIntegrationsEnabled: channelIntegrationsEnabled,
		offeringEnabled:            offeringEnabled,
		providerManagementEnabled:  providerManagementEnabled,
		identityEnabled:            identityEnabled,
		authEnabled:                authEnabled,
		geoEnabled:                 geoEnabled,
		runtime:                    runtime,
		webUIEnabled:               webUIEnabled,
		nodeIPv4:                   nodeIPv4,
		authServiceOTPDeliveryMode: authServiceOTPDeliveryMode,
	}, nil
}

func renderValues(base []byte, c resolvedValuesConfig) ([]byte, error) {

	var values map[string]any
	if err := yaml.Unmarshal(base, &values); err != nil {
		return nil, fmt.Errorf("product config: parse values: %w", err)
	}
	if values == nil {
		values = map[string]any{}
	}
	// The verified deployment selects the recovery policy once for the chart.
	delete(values, "availability") // The signed chart supplies the standard default.
	if c.deployment.UsesHAAvailability() {
		values["availability"] = "ha"
	}

	config, _ := values["config"].(map[string]any)
	if config == nil {
		config = map[string]any{}
	}
	config["applianceProfile"] = c.effectiveProfile
	// Helm needs capability facts for install-time RBAC and token mounts, but
	// profile policy remains exclusively in the signed metadata catalog. Pass
	// the resolved set rather than duplicating individual feature booleans.
	capabilities := capabilitiesForProfileInCatalog(c.effectiveProfile, c.profileCatalog)
	enabledCapabilities := make([]string, len(capabilities))
	for i, capability := range capabilities {
		enabledCapabilities[i] = string(capability)
	}
	config["enabledCapabilities"] = enabledCapabilities
	if len(c.miniApps.Apps) == 0 {
		delete(values, "miniApps")
	} else {
		values["miniApps"] = c.miniApps.Apps
		values["miniAppReplicas"] = c.deployment.DefaultApplicationReplicas()
	}
	delete(config, "applianceCatalog")
	config["applianceName"] = c.identity.Name
	config["dnsZoneName"] = c.identity.Zone
	// mDNS is enabled by the installer for every appliance;
	// Wi-Fi AP stays explicitly day-2. Neither value is a chart-side policy.
	delete(config, "hostMDNSEnabled")
	delete(config, "hostWifiAPEnabled")
	config["canonicalOrigin"] = c.origins.PublicOrigin
	if ip := strings.TrimSpace(c.nodeIPv4); ip != "" {
		config["nodeIPv4"] = ip
	} else {
		delete(config, "nodeIPv4")
	}
	if c.artifactEnabled {
		config["artifactServerBaseURL"] = DefaultArtifactServerBaseURL
	} else {
		delete(config, "artifactServerBaseURL")
	}
	if c.dnsEnabled {
		config["dnsReadyURL"] = DefaultDNSReadyURL
		config["dnsConfigMapNamespace"] = "dns"
		config["dnsConfigMapName"] = "dns-server-config"
		// Do not seed product A records at install. Operators add the
		// appliance FQDN on the landns appliance via API/UI (or peer publish).
		config["dnsBootstrapHostname"] = ""
		config["dnsBootstrapIPv4"] = ""
		config["dnsAllowFakeZoneSync"] = false
	} else {
		delete(config, "dnsReadyURL")
		delete(config, "dnsConfigMapNamespace")
		delete(config, "dnsConfigMapName")
		delete(config, "dnsBootstrapHostname")
		delete(config, "dnsBootstrapIPv4")
		delete(config, "dnsAllowFakeZoneSync")
	}
	if c.inferenceEnabled {
		config["inferenceGatewayBaseURL"] = DefaultInferenceGatewayBaseURL
		if c.runtime != nil {
			config["inferenceRuntimePackage"] = c.runtime.Package
			config["inferenceEngine"] = c.runtime.InferenceEngine
			config["inferenceArchitecture"] = c.runtime.Architecture
		}
	} else {
		delete(config, "inferenceGatewayBaseURL")
		delete(config, "inferenceRuntimePackage")
		delete(config, "inferenceEngine")
		delete(config, "inferenceArchitecture")
	}
	openWebUIEnabled := c.inferenceEnabled && c.webUIEnabled && HasCapabilityInCatalog(c.effectiveProfile, CapabilityOpenWebUI, c.profileCatalog)
	config["webUIEnabled"] = openWebUIEnabled
	if openWebUIEnabled {
		config["webUIHealthURL"] = DefaultOpenWebUIHealthURL
	} else {
		delete(config, "webUIHealthURL")
	}
	ingress, _ := values["ingress"].(map[string]any)
	if ingress == nil {
		ingress = map[string]any{}
	}
	ingress["webUIEnabled"] = openWebUIEnabled
	// The public TLS terminator determines how the appliance is reached from
	// outside. Cloudflare terminates HTTPS at the edge and tunnels to the
	// appliance's local HTTP entrypoint; project that existing install setting
	// into the chart so the full UI/API route is available on web as well.
	ingress["tlsTermination"] = c.tlsTermination
	values["ingress"] = ingress
	ui, _ := values["ui"].(map[string]any)
	if ui == nil {
		ui = map[string]any{}
	}
	ui["customerHost"] = c.origins.CustomerHost
	ui["operatorHost"] = c.origins.OperatorHost
	values["ui"] = ui

	if registryConfig := ServiceRegistryConfig(c.resolvedModules); registryConfig != nil {
		config["serviceRegistry"] = registryConfig
	} else {
		delete(config, "serviceRegistry")
	}
	delete(config, "buildCatalog")
	delete(config, "allowedGitSourceHosts")
	values["config"] = config
	automationRuntime, _ := values["automationRuntime"].(map[string]any)
	if automationRuntime == nil {
		automationRuntime = map[string]any{}
	}
	automationRuntime["enabled"] = HasCapabilityInCatalog(c.effectiveProfile, CapabilityAutomations, c.profileCatalog)
	automationRuntime["sharedState"] = automationRuntime["enabled"] == true && c.images.Postgres != ""
	values["automationRuntime"] = automationRuntime
	channelIntegration, _ := values["channelIntegration"].(map[string]any)
	if channelIntegration == nil {
		channelIntegration = map[string]any{}
	}
	channelIntegration["enabled"] = c.channelIntegrationsEnabled
	channelIngress, _ := channelIntegration["ingress"].(map[string]any)
	if channelIngress == nil {
		channelIngress = map[string]any{}
	}
	if c.channelIntegrationsEnabled {
		channelIngress["host"] = c.origins.ChannelIntegrationHost
		if c.tlsTermination == "cloudflare" {
			channelIngress["entryPoints"] = []string{"web"}
			channelIngress["tls"] = map[string]any{"enabled": false}
		} else {
			channelIngress["entryPoints"] = []string{"websecure"}
			channelIngress["tls"] = map[string]any{"enabled": true}
		}
	}
	channelIntegration["ingress"] = channelIngress
	channelImage, _ := channelIntegration["image"].(map[string]any)
	if channelImage == nil {
		channelImage = map[string]any{}
	}
	if c.channelIntegrationsEnabled {
		channelImage["reference"] = c.images.ChannelIntegration
	}
	channelIntegration["image"] = channelImage
	values["channelIntegration"] = channelIntegration
	applicationServices, _ := values["applicationServices"].(map[string]any)
	if applicationServices == nil {
		applicationServices = map[string]any{}
	}
	identityValues, _ := applicationServices["identity"].(map[string]any)
	if identityValues == nil {
		identityValues = map[string]any{}
	}
	if c.channelIntegrationsEnabled && HasCapabilityInCatalog(c.effectiveProfile, CapabilityApplicationIdentity, c.profileCatalog) {
		identityValues["deliveryMode"] = "event"
	} else {
		identityValues["deliveryMode"] = "local"
	}
	applicationServices["identity"] = identityValues
	offeringSvc, _ := applicationServices["offeringSvc"].(map[string]any)
	if offeringSvc == nil {
		offeringSvc = map[string]any{}
	}
	offeringSvc["enabled"] = c.offeringEnabled
	offeringDatabase, _ := offeringSvc["database"].(map[string]any)
	if offeringDatabase == nil {
		offeringDatabase = map[string]any{}
	}
	offeringDatabase["connectionSecretName"] = "offering-database-connection"
	offeringDatabase["connectionSecretKey"] = "dsn"
	offeringSvc["database"] = offeringDatabase
	offeringSvcIngress, _ := offeringSvc["ingress"].(map[string]any)
	if offeringSvcIngress == nil {
		offeringSvcIngress = map[string]any{}
	}
	if c.offeringEnabled {
		offeringSvcIngress["host"] = c.origins.PublicHost
		if c.tlsTermination == "cloudflare" {
			offeringSvcIngress["entryPoints"] = []string{"web"}
			offeringSvcIngress["tls"] = map[string]any{"enabled": false}
		} else {
			offeringSvcIngress["entryPoints"] = []string{"websecure"}
			offeringSvcIngress["tls"] = map[string]any{"enabled": true}
		}
	}
	offeringSvc["ingress"] = offeringSvcIngress
	offeringSvcImage, _ := offeringSvc["image"].(map[string]any)
	if offeringSvcImage == nil {
		offeringSvcImage = map[string]any{}
	}
	if c.offeringEnabled {
		offeringSvcImage["reference"] = c.images.OfferingSvc
	}
	offeringSvc["image"] = offeringSvcImage
	providerSvc, _ := applicationServices["providerSvc"].(map[string]any)
	if providerSvc == nil {
		providerSvc = map[string]any{}
	}
	providerSvc["enabled"] = c.providerManagementEnabled
	providerDatabase, _ := providerSvc["database"].(map[string]any)
	if providerDatabase == nil {
		providerDatabase = map[string]any{}
	}
	providerDatabase["connectionSecretName"] = "provider-database-connection"
	providerDatabase["connectionSecretKey"] = "dsn"
	providerSvc["database"] = providerDatabase
	providerSvcIngress, _ := providerSvc["ingress"].(map[string]any)
	if providerSvcIngress == nil {
		providerSvcIngress = map[string]any{}
	}
	providerSvcIngress["host"] = c.origins.ProviderHost
	if c.providerManagementEnabled {
		if c.tlsTermination == "cloudflare" {
			providerSvcIngress["entryPoints"] = []string{"web"}
			providerSvcIngress["tls"] = map[string]any{"enabled": false}
		} else {
			providerSvcIngress["entryPoints"] = []string{"websecure"}
			providerSvcIngress["tls"] = map[string]any{"enabled": true}
		}
	}
	providerSvc["ingress"] = providerSvcIngress
	providerSvcImage, _ := providerSvc["image"].(map[string]any)
	if providerSvcImage == nil {
		providerSvcImage = map[string]any{}
	}
	if c.providerManagementEnabled {
		providerSvcImage["reference"] = c.images.ProviderSvc
	}
	providerSvc["image"] = providerSvcImage
	identityService, _ := applicationServices["identity"].(map[string]any)
	if identityService == nil {
		identityService = map[string]any{}
	}
	identityService["enabled"] = c.identityEnabled
	identityService["origin"] = c.origins.PublicOrigin
	identityService["providerOrigin"] = c.origins.ProviderOrigin
	identityService["operatorOrigin"] = c.origins.OperatorOrigin
	identityImage, _ := identityService["image"].(map[string]any)
	if identityImage == nil {
		identityImage = map[string]any{}
	}
	if c.identityEnabled {
		identityImage["reference"] = c.images.ApplicationIdentity
	}
	identityService["image"] = identityImage
	authService, _ := applicationServices["auth"].(map[string]any)
	if authService == nil {
		authService = map[string]any{}
	}
	authService["enabled"] = c.authEnabled
	if identityEnvironment, ok := identityService["environment"].(string); ok && identityEnvironment != "" {
		authService["environment"] = identityEnvironment
	}
	authService["origin"] = c.origins.PublicOrigin
	authService["providerOrigin"] = c.origins.ProviderOrigin
	authService["operatorOrigin"] = c.origins.OperatorOrigin
	if c.authEnabled {
		if c.authServiceOTPDeliveryMode == "" {
			c.authServiceOTPDeliveryMode = "event"
		}
		authService["deliveryMode"] = c.authServiceOTPDeliveryMode
	}
	authImage, _ := authService["image"].(map[string]any)
	if authImage == nil {
		authImage = map[string]any{}
	}
	authImage["reference"] = c.images.AuthService
	authService["image"] = authImage
	applicationServices["auth"] = authService
	applicationServices["identity"] = identityService
	applicationServices["offeringSvc"] = offeringSvc
	applicationServices["providerSvc"] = providerSvc
	values["applicationServices"] = applicationServices
	geo, _ := values["geo"].(map[string]any)
	if geo == nil {
		geo = map[string]any{}
	}
	geo["enabled"] = c.geoEnabled
	delete(geo, "postgres")
	values["geo"] = geo
	blobStorage, _ := values["blobStorage"].(map[string]any)
	if blobStorage == nil {
		blobStorage = map[string]any{}
	}
	image, _ := blobStorage["image"].(map[string]any)
	if image == nil {
		image = map[string]any{}
	}
	image["repository"] = "registry.local/blob-storage"
	image["digest"] = strings.TrimPrefix(c.images.BlobStorage, "registry.local/blob-storage@")
	image["pullPolicy"] = "IfNotPresent"
	blobStorage["image"] = image
	// Shared foundation service, brought up before the control plane.
	blobStorage["endpoint"] = "http://blob-storage.ace-infra.svc.cluster.local:9000"
	delete(blobStorage, "namespace")
	values["blobStorage"] = blobStorage
	if c.images.Postgres != "" {
		database, _ := values["database"].(map[string]any)
		if database == nil {
			database = map[string]any{}
		}
		database["driver"] = "postgres"
		database["maxOpenConns"] = 12
		database["maxIdleConns"] = 4
		database["connMaxLifetime"] = "30m"
		postgres, _ := database["postgres"].(map[string]any)
		if postgres == nil {
			postgres = map[string]any{}
		}
		postgres["connectionSecretName"] = "controlplane-database-connection"
		local, _ := postgres["local"].(map[string]any)
		if local == nil {
			local = map[string]any{}
		}
		local["enabled"] = true
		image, _ := local["image"].(map[string]any)
		if image == nil {
			image = map[string]any{}
		}
		image["repository"] = "registry.local/postgis"
		image["digest"] = strings.TrimPrefix(c.images.Postgres, "registry.local/postgis@")
		image["pullPolicy"] = "IfNotPresent"
		local["image"] = image
		geoDatabase, _ := local["geoDatabase"].(map[string]any)
		if geoDatabase == nil {
			geoDatabase = map[string]any{}
		}
		geoDatabase["enabled"] = c.geoEnabled
		geoDatabase["name"] = "geodata"
		geoDatabase["username"] = "geo"
		geoDatabase["credentialsSecretName"] = "geo-database-connection"
		local["geoDatabase"] = geoDatabase
		providerDatabase := map[string]any{
			"enabled":               c.providerManagementEnabled,
			"name":                  "provider",
			"username":              "provider",
			"credentialsSecretName": "provider-database-connection",
		}
		offeringDatabase := map[string]any{
			"enabled":               c.offeringEnabled,
			"name":                  "offering",
			"username":              "offering",
			"credentialsSecretName": "offering-database-connection",
		}
		local["providerDatabase"] = providerDatabase
		local["offeringDatabase"] = offeringDatabase
		if c.cnpg != nil {
			local["enabled"] = false
			postgres["cnpg"] = map[string]any{
				"enabled": true, "imageReference": c.cnpg.ImageReference,
				"instances": c.cnpg.Instances, "synchronousStandbys": c.cnpg.Instances / 2,
				"storageClass": deploymentconfig.CNPGStorageClass, "storageSize": c.cnpg.StorageSize,
				"apiServerCIDRs": c.cnpg.APIServerCIDRs,
			}
		}
		postgres["local"] = local
		database["postgres"] = postgres
		values["database"] = database
	}

	// controlplane lives in the Helm release namespace (zonctl defaultChartNamespace =
	// ace-control). Co-packaged apps go in ace-apps.
	values["namespace"] = map[string]any{"create": false}
	values["appsNamespace"] = map[string]any{
		"create": false,
		"name":   ControlPlaneAppsNamespace,
	}
	values["appCoreNamespace"] = map[string]any{
		"create": false,
		"name":   ApplicationCoreNamespace,
	}
	// Default empty: lab install injects appliance-image-pull via
	// InjectImagePullSecrets when --image-pull-registry is set.
	if _, has := values["imagePullSecrets"]; !has {
		values["imagePullSecrets"] = []any{}
	}
	networkPolicy, _ := values["networkPolicy"].(map[string]any)
	if networkPolicy == nil {
		networkPolicy = map[string]any{}
	}
	if c.artifactEnabled {
		// The artifact server ships in the dedicated artifacts namespace; CP
		// egress must target that namespace, not the control-plane namespace.
		networkPolicy["registryNamespaceLabel"] = map[string]any{
			"kubernetes.io/metadata.name": "artifacts",
		}
		networkPolicy["registryPodLabels"] = map[string]any{
			"app.kubernetes.io/name": "appliance-registry",
		}
		networkPolicy["registryPort"] = 5000
	}
	if c.dnsEnabled {
		// CoreDNS readiness (:8181) is polled by the control plane; allow
		// that egress only when the dns capability is enabled.
		networkPolicy["dnsNamespaceLabel"] = map[string]any{
			"kubernetes.io/metadata.name": "dns",
		}
		networkPolicy["dnsPodLabels"] = map[string]any{
			"app.kubernetes.io/name": "dns-server",
		}
		networkPolicy["dnsReadyPort"] = 8181
	} else {
		delete(networkPolicy, "dnsNamespaceLabel")
		delete(networkPolicy, "dnsPodLabels")
		delete(networkPolicy, "dnsReadyPort")
	}
	if c.inferenceEnabled {
		networkPolicy["inferenceNamespaceLabel"] = map[string]any{
			"kubernetes.io/metadata.name": "inference",
		}
		networkPolicy["inferencePodLabels"] = map[string]any{
			"app.kubernetes.io/name": "inference-gateway",
		}
		networkPolicy["inferencePort"] = 8080
	} else {
		delete(networkPolicy, "inferenceNamespaceLabel")
		delete(networkPolicy, "inferencePodLabels")
		delete(networkPolicy, "inferencePort")
	}
	if c.channelIntegrationsEnabled {
		// The channel webhook is exposed through the K3s-managed Traefik
		// namespace. Keep this allow-list capability-scoped; other profiles
		// remain ingress-denied by default.
		networkPolicy["traefikNamespaceLabel"] = map[string]any{
			"kubernetes.io/metadata.name": "kube-system",
		}
	}
	if c.artifactEnabled || c.dnsEnabled || c.inferenceEnabled || c.channelIntegrationsEnabled {
		values["networkPolicy"] = networkPolicy
	}

	hostAgent, _ := values["hostAgent"].(map[string]any)
	if hostAgent == nil {
		hostAgent = map[string]any{}
	}
	hostAgent["enabled"] = c.hostAgentEnabled
	if c.hostAgentEnabled && len(c.inventoryNodes) > 0 {
		hostAgent["perNode"] = true
	}
	imageConfig, _ := hostAgent["image"].(map[string]any)
	if imageConfig == nil {
		imageConfig = map[string]any{}
	}
	if c.hostAgentEnabled {
		imageConfig["reference"] = c.images.HostAgent
	} else {
		delete(imageConfig, "reference")
	}
	hostAgent["image"] = imageConfig
	values["hostAgent"] = hostAgent

	if len(c.workloadValues) != 0 {
		values["workloads"] = c.workloadValues
	}
	if c.deployment.UsesClusteredMessaging() {
		values["messaging"] = map[string]any{"replicas": c.deployment.MessagingReplicas(len(c.inventoryNodes))}
	}
	if c.deployment.UsesRetainedBlob() {
		blob := values["blobStorage"].(map[string]any)
		blob["distributed"] = c.deployment.UsesDistributedBlob()
		blob["retainedStorage"] = true
		blob["replicas"] = c.deployment.BlobReplicas(len(c.inventoryNodes))
		blob["storageClassName"] = deploymentconfig.BlobStorageClass
		persistence, _ := blob["persistence"].(map[string]any)
		if persistence == nil {
			persistence = map[string]any{}
		}
		persistence["size"] = c.deployment.BlobStorageSize()
		blob["persistence"] = persistence
	}
	if len(c.inventoryNodes) > 0 {
		placement, _ := values["placement"].(map[string]any)
		if placement == nil {
			placement = map[string]any{}
		}
		placement["replicaNodes"] = c.inventoryNodes
		values["placement"] = placement
	}

	rendered, err := yaml.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("product config: render values override: %w", err)
	}

	return rendered, nil
}
