package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPlannedResetFence(t *testing.T) {
	dir := t.TempDir()
	if id, err := plannedResetFence(dir); id != "" || err != nil {
		t.Fatalf("ordinary reset: %q, %v", id, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ha-backup.json"), []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := plannedResetFence(dir); err == nil {
		t.Fatal("interrupted ordinary backup accepted for reset")
	}
	if err := writeRecoveryJournal(filepath.Join(dir, portableCutoverJournal), "verified-set"); err != nil {
		t.Fatal(err)
	}
	if id, err := plannedResetFence(dir); id != "verified-set" || err != nil {
		t.Fatalf("portable cutover: %q, %v", id, err)
	}
	if err := os.Remove(filepath.Join(dir, "ha-backup.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := plannedResetFence(dir); err == nil {
		t.Fatal("missing writer fence accepted for planned reset")
	}
}
