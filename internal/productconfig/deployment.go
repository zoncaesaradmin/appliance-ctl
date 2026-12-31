package productconfig

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
)

// ApplicationWorkload describes the chart identity of a configurable workload.
type ApplicationWorkload struct {
	Name, Deployment, Namespace string
	Capabilities                []Capability
}

func ApplicationWorkloads() []ApplicationWorkload {
	return []ApplicationWorkload{
		{"controlplane", "controlplane", DefaultControlPlaneNamespace, nil},
		{"ui-server", "ui-server", ControlPlaneAppsNamespace, nil},
		{"auth-service", "auth-service", ApplicationCoreNamespace, []Capability{CapabilityApplicationAuth}},
		{"application-identity", "identity", ControlPlaneAppsNamespace, []Capability{CapabilityApplicationIdentity}},
		{"provider-svc", "provider-svc", ControlPlaneAppsNamespace, []Capability{CapabilityProviderManagement}},
		{"offering-svc", "offering-svc", ControlPlaneAppsNamespace, []Capability{CapabilityCommerce, CapabilityProviderManagement}},
		{"channel-integration", "channel-integration", ControlPlaneAppsNamespace, []Capability{CapabilityChannelIntegrations}},
		{"automation-runtime", "automation-runtime", ControlPlaneAppsNamespace, []Capability{CapabilityAutomations}},
		{"geo-data-api", "geo-data-api", GeoNamespace, []Capability{CapabilityGeoSpatialStore}},
		{"host-agent", "host-agent", ControlPlaneAppsNamespace, nil},
	}
}

// DeploymentValues resolves optional site overrides against the enabled product
// workloads. Capability selection stays in the signed catalog. Unconfigured
// workloads retain their canonical chart values.
func DeploymentValues(config *deploymentconfig.Config, profile string, catalog ProfileCatalog, modules []ModuleDescriptor) (map[string]any, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config == nil || (len(config.Workloads) == 0 && !config.UsesHAAvailability() && !config.UsesInventoryPlacement()) {
		return nil, nil
	}
	if len(modules) == 0 {
		modules = BuiltInModuleCatalog()
	}
	resolved := ResolveModulesWithCatalog(profile, catalog, AlwaysEntitled{}, modules)
	has := func(capability Capability) bool { return HasCapabilityInCatalog(profile, capability, catalog) }
	enabled := make(map[string]bool)
	for _, workload := range ApplicationWorkloads() {
		enabled[workload.Name] = len(workload.Capabilities) == 0
		for _, capability := range workload.Capabilities {
			enabled[workload.Name] = enabled[workload.Name] || has(capability)
		}
	}
	enabled["host-agent"] = HostAgentEnabled(resolved)

	values := make(map[string]any, len(config.Workloads))
	for name, override := range config.Workloads {
		if !enabled[name] {
			return nil, fmt.Errorf("deployment config: workload %q is unknown or disabled for appliance profile %q", name, profile)
		}
		value := map[string]any{}
		if override.Replicas != nil {
			value["replicas"] = *override.Replicas
		}
		if override.Resources != nil {
			resources := override.Resources
			value["resources"] = map[string]any{
				"requests": map[string]any{"cpu": string(resources.Requests.CPU), "memory": string(resources.Requests.Memory)},
				"limits":   map[string]any{"cpu": string(resources.Limits.CPU), "memory": string(resources.Limits.Memory)},
			}
		}
		values[name] = value
	}
	if config.UsesHAAvailability() || config.UsesInventoryPlacement() {
		for name, available := range enabled {
			if !available || name == "host-agent" || (!config.UsesInventoryPlacement() && config.Replicas(name) <= 1) {
				continue
			}
			override, _ := values[name].(map[string]any)
			if override == nil {
				override = map[string]any{}
				values[name] = override
			}
			override["replicas"] = config.Replicas(name)
		}
	}
	return values, nil
}

// RequireDeploymentChartSupport checks the verified chart's schema before
// an override can be accepted. An older chart can ignore unknown Helm values;
// accepting those values would record an override that never took effect.
type DeploymentChartFeatures struct{ AutomationSharedState, InventoryHostAgents bool }

func RequireDeploymentChartSupport(chartPath string, config *deploymentconfig.Config, features ...DeploymentChartFeatures) error {
	var required DeploymentChartFeatures
	if len(features) > 0 {
		required = features[0]
	}
	if !required.AutomationSharedState && !required.InventoryHostAgents && (config == nil || (len(config.Workloads) == 0 && !config.UsesCNPG())) {
		return nil
	}
	file, err := os.Open(chartPath)
	if err != nil {
		return fmt.Errorf("deployment config: open verified chart: %w", err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("deployment config: read verified chart: %w", err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("deployment config: read chart archive: %w", err)
		}
		parts := strings.Split(header.Name, "/")
		if len(parts) != 2 || parts[1] != "values.schema.json" || header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Size > 1024*1024 {
			return fmt.Errorf("deployment config: chart schema exceeds 1 MiB")
		}
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.NewDecoder(archive).Decode(&schema); err != nil {
			return fmt.Errorf("deployment config: decode chart schema: %w", err)
		}
		for _, feature := range []struct {
			required       bool
			section, field string
		}{{required.AutomationSharedState, "automationRuntime", "sharedState"}, {required.InventoryHostAgents, "hostAgent", "perNode"}} {
			if feature.required {
				var fields struct{ Properties map[string]json.RawMessage }
				if err := json.Unmarshal(schema.Properties[feature.section], &fields); err != nil || len(fields.Properties[feature.field]) == 0 {
					return fmt.Errorf("deployment config: verified chart lacks %s.%s support", feature.section, feature.field)
				}
			}
		}
		if config.UsesHAAvailability() {
			var availability struct {
				Enum []string `json:"enum"`
			}
			if err := json.Unmarshal(schema.Properties["availability"], &availability); err != nil || !slices.Contains(availability.Enum, "ha") {
				return fmt.Errorf("deployment config: verified chart does not support HA availability recovery policy")
			}
		}
		if config.UsesCNPG() {
			var databaseSchema struct {
				Properties struct {
					Postgres struct {
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"postgres"`
				} `json:"properties"`
			}
			if err := json.Unmarshal(schema.Properties["database"], &databaseSchema); err != nil || len(databaseSchema.Properties.Postgres.Properties["cnpg"]) == 0 {
				return fmt.Errorf("deployment config: verified chart does not support CNPG")
			}
		}
		if config.UsesMultipleReplicas() || config.UsesDistributedBlob() {
			var placement struct {
				Properties map[string]json.RawMessage `json:"properties"`
			}
			if err := json.Unmarshal(schema.Properties["placement"], &placement); err != nil || len(placement.Properties["replicaNodes"]) == 0 {
				return fmt.Errorf("deployment config: verified chart does not support distributed application replicas")
			}
		}
		for _, feature := range []struct {
			enabled        bool
			section, field string
		}{
			{config.UsesClusteredMessaging(), "messaging", "replicas"},
			{config.UsesDistributedBlob(), "blobStorage", "distributed"},
			{config.UsesRetainedBlob() && !config.UsesDistributedBlob(), "blobStorage", "retainedStorage"},
			{config.UsesRetainedBlob() && !config.UsesDistributedBlob(), "blobStorage", "replicas"},
		} {
			if feature.enabled {
				var section struct {
					Properties map[string]json.RawMessage `json:"properties"`
				}
				if err := json.Unmarshal(schema.Properties[feature.section], &section); err != nil || len(section.Properties[feature.field]) == 0 {
					return fmt.Errorf("deployment config: verified chart does not support %s HA", feature.section)
				}
			}
		}
		// Older signed charts explicitly constrained these workloads to one
		// replica. Check the actual workload schema rather than accepting a
		// generic workloads field and discovering the mismatch after staging.
		for _, name := range []string{"geo-data-api", "channel-integration", "automation-runtime"} {
			if requested := config.Replicas(name); requested > 1 {
				var workloads struct {
					PatternProperties map[string]struct {
						Properties struct {
							Replicas struct{ Maximum int }
						}
					}
				}
				if err := json.Unmarshal(schema.Properties["workloads"], &workloads); err != nil {
					return fmt.Errorf("deployment config: read verified workload schema: %w", err)
				}
				supported := false
				for pattern, value := range workloads.PatternProperties {
					matches, err := regexp.MatchString(pattern, name)
					if err != nil {
						return fmt.Errorf("deployment config: invalid verified workload pattern: %w", err)
					}
					if matches && value.Properties.Replicas.Maximum >= requested {
						supported = true
					}
				}
				if !supported {
					return fmt.Errorf("deployment config: verified chart does not support %d %s replicas", requested, name)
				}
			}
		}
		if config == nil || (len(config.Workloads) == 0 && !config.UsesHAAvailability()) || len(schema.Properties["workloads"]) != 0 {
			return nil
		}
		break
	}
	return fmt.Errorf("deployment config: verified chart does not support workload overrides")
}

// RequireBrokerHA checks the signed broker chart before setting clustered values.
func RequireBrokerHA(chartPath string, requireRetained ...bool) error {
	file, err := os.Open(chartPath)
	if err != nil {
		return fmt.Errorf("deployment config: open signed broker chart: %w", err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		parts := strings.Split(header.Name, "/")
		if len(parts) != 2 || parts[1] != "values.schema.json" || header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Size > 1024*1024 {
			return fmt.Errorf("deployment config: broker chart schema exceeds 1 MiB")
		}
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.NewDecoder(archive).Decode(&schema); err != nil {
			return err
		}
		retainedOnly := len(requireRetained) != 0 && requireRetained[0]
		if len(schema.Properties["clustered"]) != 0 && ((retainedOnly && len(schema.Properties["retainedStorage"]) != 0) || (!retainedOnly && len(schema.Properties["recovery"]) != 0)) {
			return nil
		}
		break
	}
	return fmt.Errorf("deployment config: verified broker chart does not support the selected messaging recovery policy")
}
