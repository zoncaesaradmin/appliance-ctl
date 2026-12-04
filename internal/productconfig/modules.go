package productconfig

import "strings"

type ModuleKind string

const (
	ModuleKindPlatform    ModuleKind = "platform"
	ModuleKindApplication ModuleKind = "application"
)

const (
	ModuleNameHostAgent          = "host-agent"
	ModuleNameFiles              = "files"
	ModuleNameArtifactRegistry   = "artifact-registry"
	ModuleNameLANDNS             = "lan-dns"
	ModuleNameChannelIntegration = "channel-integration"
	ModuleNameInferenceRuntime   = "inference-runtime"
	ModuleNameGeoDataAPI         = "geo-data-api"
)

type ExecutionMode string

const (
	ExecutionModeClusterService ExecutionMode = "cluster-service"
	ExecutionModeHostAgent      ExecutionMode = "host-agent"
)

type SecurityClass string

const (
	SecurityClassRestricted     SecurityClass = "restricted"
	SecurityClassHostPrivileged SecurityClass = "host-privileged"
	SecurityClassInternalOnly   SecurityClass = "internal-only"
)

type ModuleRoute struct {
	Method       string
	ExternalPath string
	UpstreamPath string
	StripPrefix  string
	Permission   string
}

type ModuleDescriptor struct {
	Name                 string
	Kind                 ModuleKind
	RequiredCapabilities []Capability
	Dependencies         []string
	ExecutionMode        ExecutionMode
	EntitlementKey       string
	BaseURL              string
	Routes               []ModuleRoute
	SecurityClass        SecurityClass
}

func (m ModuleDescriptor) PrimaryCapability() Capability {
	if len(m.RequiredCapabilities) == 0 {
		return ""
	}
	return m.RequiredCapabilities[0]
}

type EntitlementContext struct {
	Profile      string
	Capabilities []Capability
}

type EntitlementEvaluator interface {
	IsEntitled(module ModuleDescriptor, ctx EntitlementContext) bool
}

type AlwaysEntitled struct{}

func (AlwaysEntitled) IsEntitled(ModuleDescriptor, EntitlementContext) bool {
	return true
}

func BuiltInModuleCatalog() []ModuleDescriptor {
	return []ModuleDescriptor{
		{
			Name:                 ModuleNameGeoDataAPI,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityGeoDataAPI},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameGeoDataAPI,
			BaseURL:              "http://geo-data-api.ace-app-geo.svc.cluster.local:8080",
			SecurityClass:        SecurityClassRestricted,
			Routes: []ModuleRoute{
				{Method: "GET", ExternalPath: "/api/v1/geo/{path...}", UpstreamPath: "/api/v1/geo/{path...}", Permission: "geo.read"},
				{Method: "POST", ExternalPath: "/api/v1/geo/{path...}", UpstreamPath: "/api/v1/geo/{path...}", Permission: "geo.write"},
				{Method: "PUT", ExternalPath: "/api/v1/geo/{path...}", UpstreamPath: "/api/v1/geo/{path...}", Permission: "geo.write"},
				{Method: "PATCH", ExternalPath: "/api/v1/geo/{path...}", UpstreamPath: "/api/v1/geo/{path...}", Permission: "geo.write"},
				{Method: "DELETE", ExternalPath: "/api/v1/geo/{path...}", UpstreamPath: "/api/v1/geo/{path...}", Permission: "geo.write"},
			},
		},
		{
			Name:                 ModuleNameChannelIntegration,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityChannelIntegrations},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameChannelIntegration,
			BaseURL:              "http://channel-integration.ace-apps.svc.cluster.local:8080",
			SecurityClass:        SecurityClassRestricted,
			Routes: []ModuleRoute{{
				Method: "POST", ExternalPath: "/api/v1/outreach/zonity-onboarding",
				UpstreamPath: "/internal/v1/channel/outreach/operator", Permission: "outreach.send",
			}},
		},
		{
			Name:                 ModuleNameHostAgent,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityHost},
			ExecutionMode:        ExecutionModeHostAgent,
			EntitlementKey:       ModuleNameHostAgent,
			BaseURL:              "http://host-agent.ace-apps.svc.cluster.local:8080",
			SecurityClass:        SecurityClassHostPrivileged,
			Routes: []ModuleRoute{
				{Method: "GET", ExternalPath: "/api/v1/host/info", UpstreamPath: "/internal/v1/host/info", Permission: "host.read"},
				{Method: "GET", ExternalPath: "/api/v1/host/stats", UpstreamPath: "/internal/v1/host/stats", Permission: "host.read"},
				{Method: "GET", ExternalPath: "/api/v1/host/health", UpstreamPath: "/internal/v1/host/health", Permission: "host.read"},
				{Method: "GET", ExternalPath: "/api/v1/host/wifi", UpstreamPath: "/internal/v1/host/wifi", Permission: "host.read"},
				{Method: "PUT", ExternalPath: "/api/v1/host/wifi/enable", UpstreamPath: "/internal/v1/host/wifi/enable", Permission: "host.write"},
				{Method: "PUT", ExternalPath: "/api/v1/host/wifi", UpstreamPath: "/internal/v1/host/wifi", Permission: "host.write"},
				{Method: "GET", ExternalPath: "/api/v1/host/wifi/scan", UpstreamPath: "/internal/v1/host/wifi/scan", Permission: "host.read"},
				{Method: "GET", ExternalPath: "/api/v1/host/wifi-ap", UpstreamPath: "/internal/v1/host/wifi-ap", Permission: "host.read"},
				{Method: "PUT", ExternalPath: "/api/v1/host/wifi-ap", UpstreamPath: "/internal/v1/host/wifi-ap", Permission: "host.write"},
				{Method: "GET", ExternalPath: "/api/v1/host/mdns", UpstreamPath: "/internal/v1/host/mdns", Permission: "host.read"},
				{Method: "PUT", ExternalPath: "/api/v1/host/mdns", UpstreamPath: "/internal/v1/host/mdns", Permission: "host.write"},
			},
		},
		{
			Name:                 ModuleNameFiles,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityFiles},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameFiles,
			SecurityClass:        SecurityClassRestricted,
		},
		{
			Name:                 ModuleNameArtifactRegistry,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityArtifact},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameArtifactRegistry,
			SecurityClass:        SecurityClassRestricted,
		},
		{
			Name:                 ModuleNameLANDNS,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityDNS},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameLANDNS,
			SecurityClass:        SecurityClassRestricted,
		},
		{
			Name:                 ModuleNameInferenceRuntime,
			Kind:                 ModuleKindPlatform,
			RequiredCapabilities: []Capability{CapabilityInference},
			ExecutionMode:        ExecutionModeClusterService,
			EntitlementKey:       ModuleNameInferenceRuntime,
			BaseURL:              DefaultInferenceGatewayBaseURL,
			SecurityClass:        SecurityClassRestricted,
			Routes: []ModuleRoute{
				// OpenAI-compatible catch-all: strip /inference and forward.
				{Method: "ANY", ExternalPath: "/inference/{path...}", StripPrefix: "/inference", Permission: "inference.use"},
			},
		},
	}
}

func ResolveModulesWithCatalog(profile string, profileCatalog ProfileCatalog, evaluator EntitlementEvaluator, catalog []ModuleDescriptor) []ModuleDescriptor {
	if evaluator == nil {
		evaluator = AlwaysEntitled{}
	}
	enabled := make([]ModuleDescriptor, 0, len(catalog))
	ctx := EntitlementContext{Profile: profile, Capabilities: capabilitiesForProfileInCatalog(profile, profileCatalog)}
	for _, module := range catalog {
		if !moduleEnabled(profile, profileCatalog, module) {
			continue
		}
		if !evaluator.IsEntitled(module, ctx) {
			continue
		}
		enabled = append(enabled, normalizeModule(module))
	}
	return enabled
}

func ServiceRegistryConfig(modules []ModuleDescriptor) map[string]any {
	services := make([]map[string]any, 0, len(modules))
	for _, module := range modules {
		if strings.TrimSpace(module.BaseURL) == "" || len(module.Routes) == 0 {
			continue
		}
		routes := make([]map[string]any, 0, len(module.Routes))
		for _, route := range module.Routes {
			entry := map[string]any{
				"method":       strings.ToUpper(strings.TrimSpace(route.Method)),
				"externalPath": strings.TrimSpace(route.ExternalPath),
				"permission":   strings.TrimSpace(route.Permission),
			}
			if strip := strings.TrimSpace(route.StripPrefix); strip != "" {
				entry["stripPrefix"] = strip
			} else {
				entry["upstreamPath"] = strings.TrimSpace(route.UpstreamPath)
			}
			routes = append(routes, entry)
		}
		services = append(services, map[string]any{
			"name":       strings.TrimSpace(module.Name),
			"capability": string(module.PrimaryCapability()),
			"baseURL":    strings.TrimSpace(module.BaseURL),
			"routes":     routes,
		})
	}
	if len(services) == 0 {
		return nil
	}
	return map[string]any{"services": services}
}

func ModuleNamed(modules []ModuleDescriptor, name string) (ModuleDescriptor, bool) {
	for _, module := range modules {
		if strings.TrimSpace(module.Name) == strings.TrimSpace(name) {
			return module, true
		}
	}
	return ModuleDescriptor{}, false
}

func ModuleEnabled(modules []ModuleDescriptor, name string) bool {
	_, ok := ModuleNamed(modules, name)
	return ok
}

func HostAgentEnabled(modules []ModuleDescriptor) bool {
	return ModuleEnabled(modules, ModuleNameHostAgent)
}

func moduleEnabled(profile string, profileCatalog ProfileCatalog, module ModuleDescriptor) bool {
	for _, capability := range module.RequiredCapabilities {
		if !HasCapabilityInCatalog(profile, capability, profileCatalog) {
			return false
		}
	}
	return true
}

func normalizeModule(module ModuleDescriptor) ModuleDescriptor {
	module.Name = strings.TrimSpace(module.Name)
	module.BaseURL = strings.TrimSpace(module.BaseURL)
	for i := range module.Routes {
		module.Routes[i].Method = strings.ToUpper(strings.TrimSpace(module.Routes[i].Method))
		module.Routes[i].ExternalPath = strings.TrimSpace(module.Routes[i].ExternalPath)
		module.Routes[i].UpstreamPath = strings.TrimSpace(module.Routes[i].UpstreamPath)
		module.Routes[i].StripPrefix = strings.TrimSpace(module.Routes[i].StripPrefix)
		module.Routes[i].Permission = strings.TrimSpace(module.Routes[i].Permission)
	}
	return module
}
