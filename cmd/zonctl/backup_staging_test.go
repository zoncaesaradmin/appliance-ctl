package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortableBackupStagingCleanupPinsExactDirectory(t *testing.T) {
	state := t.TempDir()
	destination := filepath.Join(t.TempDir(), "recovery-set")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := portableBackupStaging(state, destination)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "protected.dump"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := portableBackupStaging(state, destination); err == nil {
		t.Fatal("second plaintext stage admitted with existing journal")
	}
	original := root + "-displaced"
	if err := os.Rename(root, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cleanupPortableBackupStaging(state); err == nil {
		t.Fatal("replacement staging directory accepted")
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal("replacement directory was removed")
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, root); err != nil {
		t.Fatal(err)
	}
	if err := cleanupPortableBackupStaging(state); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("original protected staging retained")
	}
	if _, err := os.Stat(filepath.Join(state, backupStagingJournal)); !os.IsNotExist(err) {
		t.Fatal("completed stage journal retained")
	}
	if _, err := os.Stat(destination); err != nil {
		t.Fatal("encrypted destination changed")
	}
}
