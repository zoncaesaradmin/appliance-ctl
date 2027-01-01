package productconfig_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	ha, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		schema    string
		config    *deploymentconfig.Config
		supported bool
		errorText string
	}{
		{`{"properties":{"replicaCount":{}}}`, config, false, "workload overrides"},
		{`{"properties":{"workloads":{"type":"object"}}}`, config, true, ""},
		{`{"properties":{"database":{"properties":{"postgres":{"properties":{"cnpg":{"properties":{"fastRecovery":{"type":"boolean"}}}}}}}}}`, ha, false, "HA availability recovery policy"},
		{`{"properties":{"availability":{"enum":["standard"]}}}`, ha, false, "HA availability recovery policy"},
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
		if err := productconfig.RequireDeploymentChartSupport(path, tc.config); (err == nil) != tc.supported || (err != nil && !strings.Contains(err.Error(), tc.errorText)) {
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

func TestChartRecoveryPolicyUsesAvailability(t *testing.T) {
	for _, tc := range []struct {
		availability string
		nodes        []string
	}{{"standard", []string{"server-a"}}, {"standard", []string{"server-a", "server-b", "server-c"}}, {"ha", []string{"server-a", "server-b", "server-c"}}} {
		t.Run(fmt.Sprintf("%s/%d", tc.availability, len(tc.nodes)), func(t *testing.T) {
			cfg := completeValuesConfig()
			selection := `{"profile":"cnpg-postgres-v1","availability":"standard"}`
			if tc.availability == "ha" {
				selection = `{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`
			}
			var err error
			cfg.Deployment, err = deploymentconfig.Parse(selection)
			if err != nil {
				t.Fatal(err)
			}
			cfg.CNPG = &productconfig.CNPGValues{Instances: len(tc.nodes), StorageSize: "24Gi"}
			cfg.InventoryNodes = tc.nodes
			// A base file cannot override the verified deployment's availability.
			data, err := productconfig.RenderValues([]byte("availability: ha"), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var values struct {
				Availability string `yaml:"availability"`
			}
			if err := yaml.Unmarshal(data, &values); err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.availability == "ha" {
				want = "ha"
			}
			if values.Availability != want {
				t.Fatalf("unexpected chart availability %q for %s", values.Availability, tc.availability)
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
	standard, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, nil, true, 1)
	if err != nil || standard.Enabled {
		t.Fatalf("standard singleton should use local snapshots: %+v %v", standard, err)
	}
	ha, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"ha","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
	if err != nil {
		t.Fatal(err)
	}
	managed, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, ha, true, 3)
	if err != nil || !managed.Enabled || !managed.Managed || managed.Prefix != "geo/zones" {
		t.Fatalf("managed shared snapshot selection: %+v %v", managed, err)
	}
	disabled, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, ha, false, 3)
	if err != nil || disabled.Enabled {
		t.Fatalf("disabled Geo was enabled: %+v %v", disabled, err)
	}
	external := productconfig.GeoSnapshotConfig{Enabled: true, Endpoint: "https://s3.site.test", Bucket: "snapshots", Region: "us-east-1", CredentialsSecret: "geo-snapshot-credentials"}
	selected, err := productconfig.ResolveGeoSnapshotPolicy(external, ha, true, 3)
	if err != nil || selected.Managed || selected.Endpoint != external.Endpoint {
		t.Fatalf("external selection was replaced: %+v %v", selected, err)
	}
	geoOnly, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","workloads":{"geo-data-api":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, geoOnly, true, 3); err == nil {
		t.Fatal("replicated Geo accepted node-local snapshots")
	}
	if _, err := productconfig.ResolveGeoSnapshotPolicy(external, geoOnly, true, 3); err != nil {
		t.Fatal(err)
	}
	retained, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","availability":"standard","messaging":{"mode":"standalone"},"blob_storage":{"mode":"standalone"}}`)
	if err != nil {
		t.Fatal(err)
	}
	local, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, retained, true, 1)
	if err != nil || local.Enabled {
		t.Fatalf("single-server retained blob storage must keep local Geo snapshots: %+v %v", local, err)
	}
	shared, err := productconfig.ResolveGeoSnapshotPolicy(productconfig.GeoSnapshotConfig{}, retained, true, 3)
	if err != nil || !shared.Managed {
		t.Fatalf("multi-server retained deployment must keep the shared destination: %+v %v", shared, err)
	}
	if !productconfig.CanRecoverLocalGeoSnapshots(managed, retained, 1) || productconfig.CanRecoverLocalGeoSnapshots(managed, retained, 3) ||
		productconfig.CanRecoverLocalGeoSnapshots(external, retained, 1) || productconfig.CanRecoverLocalGeoSnapshots(managed, ha, 3) {
		t.Fatal("local recovery must be restricted to an implicit managed singleton destination")
	}
	selected, err = productconfig.ResolveGeoSnapshotPolicy(external, retained, true, 1)
	if err != nil || selected.Managed || selected.Endpoint != external.Endpoint {
		t.Fatalf("an explicitly configured singleton S3 destination must be preserved: %+v %v", selected, err)
	}
}

func TestGeoPublishedConsumerUsesExistingProfilePolicy(t *testing.T) {
	cfg := productconfig.GeoSnapshotConfig{Consumer: true, Endpoint: "https://s3.example.test", Bucket: "zonities", Region: "ap-south-1", Prefix: "geo/zones", CredentialsSecret: "geo-snapshot-credentials"}
	policy, err := productconfig.ResolveGeoSnapshotPolicy(cfg, nil, true, 1)
	if err != nil || !policy.Enabled || !policy.Consumer || policy.Managed || policy.SyncInterval != "24h" {
		t.Fatalf("consumer policy: %+v %v", policy, err)
	}
	cfg.SyncInterval = "bad"
	if _, err := productconfig.ResolveGeoSnapshotPolicy(cfg, nil, true, 1); err == nil {
		t.Fatal("invalid interval accepted")
	}
	cfg.SyncInterval = "12h"
	cfg.Consumer = false
	if _, err := productconfig.ResolveGeoSnapshotPolicy(cfg, nil, true, 1); err == nil {
		t.Fatal("authoring accepted an automatic consumer interval")
	}
}
