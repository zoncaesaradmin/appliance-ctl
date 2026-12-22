package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

func TestGeoSnapshotChecks(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                      string
		uid                       uint32
		mode                      os.FileMode
		missing, inventoryFailure bool
		want                      evidence.Status
	}{
		{"prepared", 10008, os.ModeDir | 0700, false, false, evidence.StatusPass},
		{"wrong owner", 0, os.ModeDir | 0700, false, false, evidence.StatusFail},
		{"host readable", 10008, os.ModeDir | 0755, false, false, evidence.StatusFail},
		{"missing directory", 10008, os.ModeDir | 0700, true, false, evidence.StatusFail},
		{"inventory unavailable", 10008, os.ModeDir | 0700, false, true, evidence.StatusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(_ context.Context, name string, args ...string) (string, error) {
				want := []string{"--kubeconfig", "test-kubeconfig", "get", "deployments", "--namespace", productconfig.GeoNamespace, "-o", "json"}
				if name != "kubectl" || !slices.Equal(args, want) {
					t.Fatalf("unexpected inventory command: %s %v", name, args)
				}
				if tt.inventoryFailure {
					return "", errors.New("failed")
				}
				return `{"items":[{"metadata":{"name":"geo-data-api"}}]}`, nil
			}
			stat := func(path string) (os.FileInfo, error) {
				if path != hostdirs.GeoSnapshotDir {
					t.Fatalf("unexpected stat %s", path)
				}
				if tt.missing {
					return nil, os.ErrNotExist
				}
				return applicationLogFileInfo{tt.uid, 10008, tt.mode}, nil
			}
			checks := geoSnapshotChecks(context.Background(), run, "test-kubeconfig", stat)
			if tt.inventoryFailure {
				if len(checks) != 1 || checks[0].Status != evidence.StatusFail {
					t.Fatalf("checks=%+v", checks)
				}
				return
			}
			if len(checks) != 1 || checks[0].Status != tt.want {
				t.Fatalf("checks=%+v", checks)
			}
		})
	}
}

func TestGeoSnapshotChecksSkipUndeployedGeo(t *testing.T) {
	checks := geoSnapshotChecks(context.Background(), func(context.Context, string, ...string) (string, error) {
		return `{"kind":"List","items":[]}`, nil
	}, "test-kubeconfig", func(string) (os.FileInfo, error) {
		t.Fatal("must not inspect snapshot storage when Geo is not deployed")
		return nil, nil
	})
	if len(checks) != 0 {
		t.Fatalf("unexpected checks: %v", checks)
	}
}
