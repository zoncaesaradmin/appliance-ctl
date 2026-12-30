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
	cfg.CNPG = &productconfig.CNPGValues{Instances: 3, NodeNames: []string{"server-a", "server-b", "server-c"}, StorageSize: "24Gi"}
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
	cfg.CNPG.NodeNames = []string{"server-a"}
	if _, err := productconfig.RenderValues([]byte("{}"), cfg); err == nil {
		t.Fatal("accepted undersized inventory")
	}
}
