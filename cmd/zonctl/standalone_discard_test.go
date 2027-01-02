package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func TestStandaloneDiscardRequiresSingleCompletedReceipt(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*state.InstalledState, *clustertopology.BootstrapState)
		want   bool
	}{
		{"single-server standalone", func(*state.InstalledState, *clustertopology.BootstrapState) {}, true},
		{"multiple servers", func(s *state.InstalledState, _ *clustertopology.BootstrapState) {
			s.Cluster.Nodes = append(s.Cluster.Nodes, state.ClusterNode{Name: "peer"})
		}, false},
		{"clustered messaging", func(s *state.InstalledState, _ *clustertopology.BootstrapState) {
			s.Deployment.Messaging.Mode = "clustered"
		}, false},
		{"distributed blob", func(s *state.InstalledState, _ *clustertopology.BootstrapState) {
			s.Deployment.BlobStorage.Mode = "distributed"
		}, false},
		{"HA availability", func(s *state.InstalledState, _ *clustertopology.BootstrapState) { s.Deployment.Availability = "ha" }, false},
		{"mismatched staged policy", func(_ *state.InstalledState, b *clustertopology.BootstrapState) {
			b.InfrastructurePolicy = "blob:100Gi"
		}, false},
		{"mismatched staged cluster", func(_ *state.InstalledState, b *clustertopology.BootstrapState) { b.ClusterID = "different" }, false},
		{"unfinished staging", func(_ *state.InstalledState, b *clustertopology.BootstrapState) {
			b.Phase = clustertopology.PhaseServerReady
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			installed := &state.InstalledState{Cluster: &state.Cluster{ID: "cluster", DeploymentTopology: state.DeploymentTopologyEmbeddedEtcdV1, ControlPlaneNode: "prime", Nodes: []state.ClusterNode{{Name: "prime"}}}, Deployment: &deploymentconfig.Config{Profile: deploymentconfig.CNPGProfile, Availability: "standard", Messaging: &deploymentconfig.Infrastructure{Mode: "standalone"}, BlobStorage: &deploymentconfig.Infrastructure{Mode: "standalone"}}}
			staged := &clustertopology.BootstrapState{ClusterID: "cluster", LocalNode: "prime", InfrastructurePolicy: installed.Deployment.InfrastructurePolicy(), Phase: clustertopology.PhaseFinalized}
			test.mutate(installed, staged)
			dirs, ok := standaloneDiscardDirs(installed, staged)
			if ok != test.want {
				t.Fatalf("eligible=%v, want %v", ok, test.want)
			}
			if !ok {
				return
			}
			paths := map[string]bool{}
			for _, dir := range dirs {
				paths[dir.Path] = true
			}
			for _, path := range []string{hostdirs.CNPGDatabaseDataDir, hostdirs.HAMessagingDataDir, hostdirs.HABlobStorageDataDir, hostdirs.BlobStorageDir, hostdirs.GeoSnapshotDir} {
				if !paths[path] {
					t.Errorf("missing retired volume %s", path)
				}
			}
		})
	}
	if _, ok := standaloneDiscardDirs(nil, &clustertopology.BootstrapState{InfrastructurePolicy: "nats:2Gi"}); ok {
		t.Fatal("prepared-only node eligible for uncoordinated discard")
	}
}

func TestValidateDiscardDirectoryChecksCanonicalPathAndOwner(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := hostdirs.OwnedDir{Path: root, UID: os.Getuid(), GID: os.Getgid()}
	if err = validateDiscardDirectory(dir); err != nil {
		t.Fatal(err)
	}
	dir.UID++
	if err = validateDiscardDirectory(dir); err == nil {
		t.Fatal("accepted unowned retained path")
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	dir.Path, dir.UID = link, os.Getuid()
	if err = validateDiscardDirectory(dir); err == nil {
		t.Fatal("accepted retained storage symlink")
	}
}
