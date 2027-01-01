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
)

func TestBlobMountIdentitiesRequireDistinctEnrolledFilesystems(t *testing.T) {
	inventory := clustertopology.Inventory{Nodes: []clustertopology.Node{{Name: "server-a"}, {Name: "server-b"}, {Name: "server-c"}}}
	ids := map[string]string{"server-a": "aa", "server-b": "bb", "server-c": "cc"}
	var configMap map[string]any
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		for name, id := range ids {
			if strings.Contains(command, "get node "+name+" -o json") {
				return fmt.Sprintf(`{"metadata":{"name":%q,"uid":%q,"annotations":{"zonited.io/blob-filesystem-id":%q}}}`, name, name+"-uid", id), nil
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
	if configMap["immutable"] != true || configMap["data"].(map[string]any)["server-b"] != "bb" {
		t.Fatal("mount map is not immutable or exact")
	}
	if err := prepareBlobMountIdentities(context.Background(), run, "fixture", inventory); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "aa", "dd"} {
		ids["server-b"] = invalid
		if err := prepareBlobMountIdentities(context.Background(), run, "fixture", inventory); err == nil {
			t.Fatalf("accepted missing, duplicate, or changed filesystem %q", invalid)
		}
	}
}

func TestRecordBlobMountRequiresSameNodeAndFilesystem(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "k3s.service")
	var filesystem = "aa"
	hostRun := func(_ context.Context, command string, args ...string) (string, error) {
		if command == "findmnt" {
			return "6dd1e231-950e-4aeb-a65f-aa4d54ffec0a xfs", nil
		}
		if command == "systemctl" && strings.Join(args, " ") == "daemon-reload" {
			return "", nil
		}
		if command == "stat" {
			return filesystem, nil
		}
		t.Fatal("unexpected host command")
		return "", nil
	}
	annotation, uid := "", "expected-node"
	kubeRun := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, "get node server-a") {
			return fmt.Sprintf(`{"metadata":{"name":"server-a","uid":%q,"resourceVersion":"3","annotations":{"zonited.io/blob-filesystem-id":%q}}}`, uid, annotation), nil
		}
		if !strings.Contains(command, "--resource-version=3") || annotation != "" {
			t.Fatal("annotation lacks precondition or changes existing filesystem identity")
		}
		annotation = filesystem
		return "annotated", nil
	}
	if err := RecordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, "server-a", uid); err != nil {
		t.Fatal(err)
	}
	filesystem = "bb"
	if err := RecordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, "server-a", uid); err == nil {
		t.Fatal("changed filesystem ID accepted")
	}
	filesystem, uid = "aa", "replacement-node"
	if err := RecordBlobFilesystemIdentity(context.Background(), hostRun, kubeRun, "fixture", unit, "server-a", "expected-node"); err == nil {
		t.Fatal("replacement node UID accepted")
	}
}
