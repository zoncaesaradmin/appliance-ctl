package k3s

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRetainedBlobMountGuardPinsExactFilesystem(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "k3s.service")
	const mount = "/data/zon/blob-storage-ha"
	const uuid = "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a"
	current := uuid + " xfs\n"
	reloads := 0
	failReload := false
	run := func(_ context.Context, command string, args ...string) (string, error) {
		if command == "systemctl" && strings.Join(args, " ") == "daemon-reload" {
			reloads++
			if failReload {
				return "", errors.New("systemd unavailable")
			}
			return "", nil
		}
		if command != "findmnt" || !strings.Contains(strings.Join(args, " "), "--mountpoint "+mount) {
			t.Fatalf("must inspect exact mount: %s %v", command, args)
		}
		return current, nil
	}
	if err := EnsureBlobMountGuard(context.Background(), run, unit, mount); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(BlobMountGuardPath(unit))
	if err != nil || !strings.Contains(string(original), "--source UUID="+uuid+" --types xfs") {
		t.Fatalf("guard not bound to original filesystem: %s %v", original, err)
	}
	for _, invalid := range []string{"", uuid + " ext4", "7dd1e231-950e-4aeb-a65f-aa4d54ffec0a xfs"} {
		current = invalid
		if err := EnsureBlobMountGuard(context.Background(), run, unit, mount); err == nil {
			t.Fatalf("invalid or changed mount accepted: %q", invalid)
		}
		if after, err := os.ReadFile(BlobMountGuardPath(unit)); err != nil || string(after) != string(original) {
			t.Fatal("failed validation overwrote the original guard")
		}
	}
	current = uuid + " xfs\n"
	failReload = true
	if err := EnsureBlobMountGuard(context.Background(), run, unit, mount); err == nil {
		t.Fatal("unloaded startup guard accepted")
	}
	failReload = false
	if err := EnsureBlobMountGuard(context.Background(), run, unit, mount); err != nil {
		t.Fatal(err)
	}
	if reloads != 3 {
		t.Fatalf("expected initial reload, failed reload, retry; got %d", reloads)
	}
}
