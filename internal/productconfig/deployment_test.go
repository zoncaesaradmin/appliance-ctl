package productconfig_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"gopkg.in/yaml.v3"
)

func TestDeploymentPolicyOverlaysOnlyEnabledWorkloads(t *testing.T) {
	cfg := completeValuesConfig()
	base := []byte("{}\n")
	original, err := productconfig.RenderValues(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Deployment, err = deploymentconfig.Parse(`{"profile":"single-node-postgres-v1"}`)
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := productconfig.RenderValues(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, defaults) {
		t.Fatal("default deployment changed the rendered values")
	}
	cfg.Deployment, err = deploymentconfig.Parse(`{"workloads":{"ui-server":{"replicas":1,"resources":{"requests":{"cpu":"75m","memory":"64Mi"},"limits":{"cpu":"250m","memory":"128Mi"}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := productconfig.RenderValues(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Workloads map[string]struct {
			Replicas  int `yaml:"replicas"`
			Resources struct {
				Requests struct {
					CPU string `yaml:"cpu"`
				} `yaml:"requests"`
			} `yaml:"resources"`
		} `yaml:"workloads"`
	}
	if err := yaml.Unmarshal(rendered, &values); err != nil {
		t.Fatal(err)
	}
	if len(values.Workloads) != 1 || values.Workloads["ui-server"].Replicas != 1 || values.Workloads["ui-server"].Resources.Requests.CPU != "75m" {
		t.Fatalf("unexpected workloads: %#v", values.Workloads)
	}
	for _, name := range []string{"unrelated", "automation-runtime"} {
		cfg.Deployment = &deploymentconfig.Config{Workloads: map[string]deploymentconfig.Workload{name: {}}}
		if _, err := productconfig.RenderValues(base, cfg); err == nil {
			t.Fatalf("accepted disabled or unknown workload %q", name)
		}
	}
}

func TestWorkloadOverridesRequireVerifiedChartSupport(t *testing.T) {
	config := &deploymentconfig.Config{Workloads: map[string]deploymentconfig.Workload{"ui-server": {}}}
	for _, tc := range []struct {
		schema    string
		supported bool
	}{
		{`{"properties":{"replicaCount":{}}}`, false},
		{`{"properties":{"workloads":{"type":"object"}}}`, true},
	} {
		path := filepath.Join(t.TempDir(), "chart.tgz")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		zipped := gzip.NewWriter(file)
		writer := tar.NewWriter(zipped)
		if err := writer.WriteHeader(&tar.Header{Name: "appliance-control-plane/values.schema.json", Mode: 0600, Size: int64(len(tc.schema))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(tc.schema)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zipped.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := productconfig.RequireDeploymentChartSupport(path, config); (err == nil) != tc.supported {
			t.Fatalf("support check: %v, supported=%v", err, tc.supported)
		}
	}
	if err := productconfig.RequireDeploymentChartSupport("missing.tgz", nil); err != nil {
		t.Fatal(err)
	}
}

func TestDistributedReplicaValuesPreserveInventoryAndPrime(t *testing.T) {
	cfg := completeValuesConfig()
	cfg.Deployment, _ = deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","workloads":{"ui-server":{"replicas":2}}}`)
	cfg.CNPG = &productconfig.CNPGValues{Instances: 3, StorageSize: "24Gi"}
	cfg.InventoryNodes = []string{"server-a", "server-b", "server-c"}
	rendered, err := productconfig.RenderValues([]byte("{}"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, rendered, 0600); err != nil {
		t.Fatal(err)
	}
	if err := productconfig.InjectPlacementNodeName(path, "server-a"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Placement struct {
			NodeName     string   `yaml:"nodeName"`
			ReplicaNodes []string `yaml:"replicaNodes"`
		} `yaml:"placement"`
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	if values.Placement.NodeName != "server-a" || len(values.Placement.ReplicaNodes) != 3 {
		t.Fatalf("placement lost: %+v", values.Placement)
	}
	cfg.InventoryNodes = []string{"server-a"}
	if _, err := productconfig.RenderValues([]byte("{}"), cfg); err == nil {
		t.Fatal("accepted undersized inventory")
	}
}

func TestCNPGRecoveryPolicyUsesAvailability(t *testing.T) {
	for _, availability := range []string{"standard", "ha"} {
		t.Run(availability, func(t *testing.T) {
			cfg := completeValuesConfig()
			var err error
			cfg.Deployment, err = deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"` + availability + `","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
			if err != nil {
				t.Fatal(err)
			}
			cfg.CNPG = &productconfig.CNPGValues{Instances: 3, StorageSize: "24Gi"}
			cfg.InventoryNodes = []string{"server-a", "server-b", "server-c"}
			data, err := productconfig.RenderValues([]byte("{}"), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var values struct {
				Database struct {
					Postgres struct {
						CNPG struct {
							FastRecovery bool `yaml:"fastRecovery"`
						} `yaml:"cnpg"`
					} `yaml:"postgres"`
				} `yaml:"database"`
			}
			if err := yaml.Unmarshal(data, &values); err != nil {
				t.Fatal(err)
			}
			if values.Database.Postgres.CNPG.FastRecovery != (availability == "ha") {
				t.Fatalf("unexpected recovery policy for %s", availability)
			}
		})
	}
}

func TestHAAvailabilityUsesEnabledWorkloadDefaults(t *testing.T) {
	config, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"},"workloads":{"ui-server":{"replicas":3}}}`)
	if err != nil {
		t.Fatal(err)
	}
	values, err := productconfig.DeploymentValues(config, "core", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if values["controlplane"].(map[string]any)["replicas"] != 2 || values["ui-server"].(map[string]any)["replicas"] != 3 {
		t.Fatalf("incorrect preset values: %+v", values)
	}
	if _, ok := values["provider-svc"]; ok {
		t.Fatalf("disabled provider workload enabled by preset: %+v", values)
	}
	if _, ok := values["channel-integration"]; ok {
		t.Fatalf("unqualified channel workload changed by preset: %+v", values)
	}
}

func TestGeoSnapshotPolicyUsesSharedProviderOnlyForEnabledGeo(t *testing.T) {
	standard, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, nil, true)
	if err != nil || standard.Enabled {
		t.Fatalf("standard singleton should use local snapshots: %+v %v", standard, err)
	}
	ha, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	managed, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, ha, true)
	if err != nil || !managed.Enabled || !managed.Managed || managed.Prefix != "geo/zones" {
		t.Fatalf("managed shared snapshot selection: %+v %v", managed, err)
	}
	disabled, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, ha, false)
	if err != nil || disabled.Enabled {
		t.Fatalf("disabled Geo was enabled: %+v %v", disabled, err)
	}
	external := productconfig.GeoSnapshotConfig{Enabled: true, Endpoint: "https://s3.site.test", Bucket: "snapshots", Region: "us-east-1", CredentialsSecret: "geo-snapshot-credentials"}
	selected, err := productconfig.ResolveGeoSnapshotPolicy(external, ha, true)
	if err != nil || selected.Managed || selected.Endpoint != external.Endpoint {
		t.Fatalf("external selection was replaced: %+v %v", selected, err)
	}
	geoOnly, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","workloads":{"geo-data-api":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, geoOnly, true); err == nil {
		t.Fatal("replicated Geo accepted node-local snapshots")
	}
	if _, err := productconfig.ResolveGeoSnapshotPolicy(external, geoOnly, true); err != nil {
		t.Fatal(err)
	}
}
