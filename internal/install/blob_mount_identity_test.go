package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
)

func TestBlobMountIdentitiesRequireDistinctEnrolledFilesystems(t *testing.T) {
	inventory := clustertopology.Inventory{Nodes: []clustertopology.Node{{Name: "server-a"}, {Name: "server-b"}, {Name: "server-c"}}}
	ids := map[string]string{
		"server-a": "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a",
		"server-b": "6dd1e231-950e-4aeb-a65f-aa4d54ffec0b",
		"server-c": "6dd1e231-950e-4aeb-a65f-aa4d54ffec0c",
	}
	var configMap map[string]any
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		for name, id := range ids {
			if strings.Contains(command, "get node "+name+" -o json") {
				return fmt.Sprintf(`{"metadata":{"name":%q,"uid":%q,"annotations":{"zonited.io/blob-filesystem-identity":%q}}}`, name, name+"-uid", id), nil
			}
		}
		if strings.Contains(command, "get configmap "+BlobMountIdentityConfigMap) {
			if configMap == nil {
				return "", nil
			}
			out, _ := json.Marshal(configMap)
			return string(out), nil
		}
		if strings.Contains(command, "create -f ") {
			if configMap != nil {
				t.Fatal("immutable mount identity map was recreated")
			}
			body, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(body, &configMap); err != nil {
				t.Fatal(err)
			}
			return "created", nil
		}
		t.Fatalf("unexpected command: %s", command)
		return "", nil
	}
	if err := prepareBlobMountIdentities(context.Background(), run, "fixture", inventory); err != nil {
		t.Fatal(err)
	}
	if configMap["immutable"] != true || configMap["data"].(map[string]any)["server-b"] != ids["server-b"] {
		t.Fatal("mount map is not immutable or exact")
	}
	if err := prepareBlobMountIdentities(context.Background(), run, "fixture", inventory); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", ids["server-a"], "6dd1e231-950e-4aeb-a65f-aa4d54ffec0d"} {
		ids["server-b"] = invalid
		if err := prepareBlobMountIdentities(context.Background(), run, "fixture", inventory); err == nil {
			t.Fatalf("accepted missing, duplicate, or changed filesystem %q", invalid)
		}
	}
}

func TestRecordBlobMountRequiresSameNodeAndFilesystem(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "k3s.service")
	mount := t.TempDir()
	filesystem := "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a"
	hostRun := func(_ context.Context, command string, args ...string) (string, error) {
		if command == "findmnt" {
			return filesystem + " xfs", nil
		}
		if command == "systemctl" && strings.Join(args, " ") == "daemon-reload" {
			return "", nil
		}
		t.Fatal("unexpected host command")
		return "", nil
	}
	annotation, uid := "", "expected-node"
	kubeRun := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, "get node server-a") {
			return fmt.Sprintf(`{"metadata":{"name":"server-a","uid":%q,"resourceVersion":"3","annotations":{"zonited.io/blob-filesystem-identity":%q}}}`, uid, annotation), nil
		}
		if !strings.Contains(command, "--resource-version=3") || annotation != "" {
			t.Fatal("annotation lacks precondition or changes existing filesystem identity")
		}
		annotation = filesystem
		return "annotated", nil
	}
	if err := recordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, mount, "server-a", uid); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(mount, blobMountMarker)
	if body, err := os.ReadFile(marker); err != nil || string(body) != filesystem+"\n" {
		t.Fatalf("retained filesystem marker: %q %v", body, err)
	}
	if err := recordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, mount, "server-a", uid); err != nil {
		t.Fatal("valid repeated staging:", err)
	}
	filesystem = "6dd1e231-950e-4aeb-a65f-aa4d54ffec0b"
	if err := recordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, mount, "server-a", uid); err == nil {
		t.Fatal("changed filesystem ID accepted")
	}
	filesystem, uid = "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a", "replacement-node"
	if err := recordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, mount, "server-a", "expected-node"); err == nil {
		t.Fatal("replacement node UID accepted")
	}
}

func TestBlobFilesystemMarkerRejectsWrongIdentityAndSymlink(t *testing.T) {
	const uuid = "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a"
	const other = "7dd1e231-950e-4aeb-a65f-aa4d54ffec0a"
	mount := t.TempDir()
	if err := ensureBlobFilesystemMarker(mount, uuid); err != nil {
		t.Fatal(err)
	}
	if err := ensureBlobFilesystemMarker(mount, other); err == nil {
		t.Fatal("marker from a different filesystem was accepted")
	}
	linkDir := t.TempDir()
	if err := os.Symlink(filepath.Join(mount, blobMountMarker), filepath.Join(linkDir, blobMountMarker)); err != nil {
		t.Fatal(err)
	}
	if err := ensureBlobFilesystemMarker(linkDir, uuid); err == nil {
		t.Fatal("symlink into a different filesystem was accepted")
	}
}

func TestBlobMarkerKubeletFSGroupPermissions(t *testing.T) {
	if !validBlobMarkerPermissions(0o664, hostdirs.ApplianceSharedFSGID) {
		t.Fatal("kubelet shared-filesystem ownership transition was rejected")
	}
	if validBlobMarkerPermissions(0o664, 1234) || validBlobMarkerPermissions(0o666, hostdirs.ApplianceSharedFSGID) {
		t.Fatal("unsafe group or world-writable marker was accepted")
	}
	mount := t.TempDir()
	const uuid = "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a"
	if err := ensureBlobFilesystemMarker(mount, uuid); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mount, blobMountMarker)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureBlobFilesystemMarker(mount, uuid); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("marker permission not normalized: %v %v", info, err)
	}
}
