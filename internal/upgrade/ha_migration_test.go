package upgrade

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func TestHAMigrationJournalResumesAndFencesCutover(t *testing.T) {
	old, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1"}`)
	if err != nil {
		t.Fatal(err)
	}
	target, err := deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"},"workloads":{"controlplane":{"replicas":2}}}`)
	if err != nil {
		t.Fatal(err)
	}
	installed := &state.InstalledState{Deployment: old, Cluster: &state.Cluster{ID: "cluster-id"}}
	opts := Options{InstalledStatePath: filepath.Join(t.TempDir(), "installed-state.json"), Deployment: target}
	journal := haMigration{ClusterID: installed.Cluster.ID, From: old.InfrastructurePolicy(), To: target.InfrastructurePolicy(), Phase: migrationBackedUp, Backup: "/protected/backup", Blob: true, Messaging: true, path: migrationPath(opts)}
	if err := journal.save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadMigration(opts, installed)
	if err != nil || loaded == nil || loaded.Backup != journal.Backup || loaded.Phase != migrationBackedUp {
		t.Fatalf("resume: %v %v", loaded, err)
	}
	wrong := opts
	wrong.Deployment = old
	if _, err := loadMigration(wrong, installed); err == nil {
		t.Fatal("allowed a different policy during migration")
	}
	journal.Phase = migrationRestored
	if err := journal.save(); err != nil {
		t.Fatal(err)
	}
	loaded, err = loadMigration(opts, installed)
	if err != nil || loaded.Phase != migrationRestored {
		t.Fatalf("cutover retry: %v", err)
	}
	installed.Deployment = target
	loaded, err = loadMigration(opts, installed)
	if err != nil || loaded != nil {
		t.Fatalf("committed cleanup: %v %v", loaded, err)
	}
	if _, err := os.Stat(journal.path); !os.IsNotExist(err) {
		t.Fatal("completed journal was retained as pending")
	}
}
