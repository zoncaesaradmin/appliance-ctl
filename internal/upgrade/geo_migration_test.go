package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

func TestGeoMigrationReadsEveryServerSequentially(t *testing.T) {
	var applied []string
	var active bool
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get pod zon-geo-snapshot-migration --ignore-not-found"):
			return "", nil
		case strings.Contains(command, "apply -f"):
			if active {
				t.Fatal("migration pods overlapped")
			}
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return "", err
			}
			var manifest struct {
				Spec struct {
					NodeSelector map[string]string
					Containers   []struct{ Image string }
				}
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				return "", err
			}
			if manifest.Spec.Containers[0].Image != "signed/control-plane:fixture" ||
				!strings.Contains(string(data), `"readOnly":true`) || !strings.Contains(string(data), `"secretName":"fixture-credentials"`) {
				t.Fatal("migration manifest does not use protected signed inputs")
			}
			active = true
			applied = append(applied, manifest.Spec.NodeSelector["kubernetes.io/hostname"])
			return "", nil
		case strings.Contains(command, "jsonpath={.status.phase}"):
			if !active {
				t.Fatal("no active copy pod")
			}
			return "Succeeded", nil
		case strings.Contains(command, "delete pod"):
			active = false
			return "", nil
		default:
			return "", fmt.Errorf("unexpected command: %s", command)
		}
	}
	config := productconfig.GeoSnapshotConfig{Enabled: true, Endpoint: "https://snapshots.test", Bucket: "geo", Region: "us-east-1", Prefix: "geo/zones", CredentialsSecret: "fixture-credentials"}
	nodes := []string{"server-a", "server-b", "server-c"}
	if err := recoveryset.MigrateGeoSnapshots(context.Background(), run, "fixture", "signed/control-plane:fixture", nodes, config); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(applied, nodes) || active {
		t.Fatalf("incorrect copy order: %v", applied)
	}
}

func TestGeoMigrationRefusesForeignPod(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if !strings.Contains(strings.Join(args, " "), "get pod") {
			t.Fatalf("unexpected mutation: %v", args)
		}
		return `{"metadata":{"labels":{"app.kubernetes.io/name":"unrelated"}}}`, nil
	}
	if err := recoveryset.MigrateGeoSnapshots(context.Background(), run, "fixture", "signed/control-plane:fixture", []string{"a"}, productconfig.GeoSnapshotConfig{}); err == nil {
		t.Fatal("foreign copy pod accepted")
	}
}
