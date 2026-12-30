package productconfig

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
)

// DeploymentValues resolves optional site overrides against the enabled product
// workloads. Capability selection stays in the signed catalog. Unconfigured
// workloads retain their canonical chart values.
func DeploymentValues(config *deploymentconfig.Config, profile string, catalog ProfileCatalog, modules []ModuleDescriptor) (map[string]any, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config == nil || len(config.Workloads) == 0 {
		return nil, nil
	}
	if len(modules) == 0 {
		modules = BuiltInModuleCatalog()
	}
	resolved := ResolveModulesWithCatalog(profile, catalog, AlwaysEntitled{}, modules)
	has := func(capability Capability) bool { return HasCapabilityInCatalog(profile, capability, catalog) }
	enabled := map[string]bool{
		"controlplane":         true,
		"ui-server":            true,
		"auth-service":         has(CapabilityApplicationAuth),
		"application-identity": has(CapabilityApplicationIdentity),
		"provider-svc":         has(CapabilityProviderManagement),
		"offering-svc":         has(CapabilityCommerce) || has(CapabilityProviderManagement),
		"channel-integration":  has(CapabilityChannelIntegrations),
		"automation-runtime":   has(CapabilityAutomations),
		"geo-data-api":         has(CapabilityGeoSpatialStore),
		"host-agent":           HostAgentEnabled(resolved),
	}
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
	return values, nil
}

// RequireDeploymentChartSupport checks the verified chart's schema before
// an override can be accepted. An older chart can ignore unknown Helm values;
// accepting those values would record an override that never took effect.
func RequireDeploymentChartSupport(chartPath string, config *deploymentconfig.Config) error {
	if config == nil || (len(config.Workloads) == 0 && !config.UsesCNPG()) {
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
		if len(config.Workloads) == 0 || len(schema.Properties["workloads"]) != 0 {
			return nil
		}
		break
	}
	return fmt.Errorf("deployment config: verified chart does not support workload overrides")
}

// RequireBrokerHA checks the signed broker chart before setting clustered values.
func RequireBrokerHA(chartPath string) error {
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
		if len(schema.Properties["clustered"]) != 0 {
			return nil
		}
		break
	}
	return fmt.Errorf("deployment config: verified broker chart does not support clustered NATS")
}
