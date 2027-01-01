package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const BlobMountIdentityAnnotation = "zonited.io/blob-filesystem-id"
const BlobMountIdentityConfigMap = "zon-blob-mount-identities"

var filesystemIDPattern = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

func validFilesystemID(id string) bool {
	return filesystemIDPattern.MatchString(id) && strings.Trim(id, "0") != ""
}

// RecordBlobFilesystemIdentity binds the host's already verified XFS mount to
// the actual enrolled Kubernetes node. Linux statfs exposes the same filesystem
// ID inside a local PV's bind mount. The chart consumes that node-specific ID
// to reject a missing or incorrect backing disk even while K3s is still active.
func RecordBlobFilesystemIdentity(ctx context.Context, hostRun, kubeRun cli.Runner, kubeconfig, unitPath, nodeName, expectedUID string) error {
	if err := k3s.EnsureBlobMountGuard(ctx, hostRun, unitPath, hostdirs.HABlobStorageDataDir); err != nil {
		return err
	}
	out, err := hostRun(ctx, "stat", "-f", "-c", "%i", hostdirs.HABlobStorageDataDir)
	id := strings.TrimSpace(out)
	if err != nil || !validFilesystemID(id) {
		return errors.New("could not prove the distributed blob filesystem ID")
	}
	if err := k3s.EnsureBlobMountGuard(ctx, hostRun, unitPath, hostdirs.HABlobStorageDataDir); err != nil {
		return err
	}
	base := []string{"--kubeconfig", kubeconfig}
	out, err = kubeRun(ctx, "kubectl", append(base, "get", "node", nodeName, "-o", "json")...)
	if err != nil {
		return err
	}
	var node struct {
		Metadata struct {
			Name, UID, ResourceVersion string
			Annotations                map[string]string
		}
	}
	if json.Unmarshal([]byte(out), &node) != nil || node.Metadata.Name != nodeName || node.Metadata.UID != expectedUID || expectedUID == "" || node.Metadata.ResourceVersion == "" {
		return errors.New("distributed blob mount identity requires the verified Kubernetes node UID")
	}
	if prior := node.Metadata.Annotations[BlobMountIdentityAnnotation]; prior != "" {
		if prior != id {
			return errors.New("distributed blob filesystem ID differs from the enrolled node; explicit member recovery required")
		}
		return nil
	}
	_, err = kubeRun(ctx, "kubectl", append(base, "annotate", "node", nodeName, BlobMountIdentityAnnotation+"="+id, "--resource-version="+node.Metadata.ResourceVersion)...)
	return err
}

func prepareBlobMountIdentities(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory) error {
	base := []string{"--kubeconfig", kubeconfig}
	data, seen := map[string]string{}, map[string]bool{}
	for _, member := range inventory.Nodes {
		out, err := run(ctx, "kubectl", append(base, "get", "node", member.Name, "-o", "json")...)
		if err != nil {
			return err
		}
		var node struct {
			Metadata struct {
				Name, UID   string
				Annotations map[string]string
			}
		}
		if json.Unmarshal([]byte(out), &node) != nil || node.Metadata.Name != member.Name || node.Metadata.UID == "" {
			return errors.New("cannot identify enrolled blob storage node")
		}
		id := node.Metadata.Annotations[BlobMountIdentityAnnotation]
		if !validFilesystemID(id) || seen[id] {
			return fmt.Errorf("node %s has no distinct verified blob filesystem; complete signed node staging first", member.Name)
		}
		data[member.Name], seen[id] = id, true
	}
	ns := productconfig.InfrastructureNamespace
	out, err := run(ctx, "kubectl", append(base, "-n", ns, "get", "configmap", BlobMountIdentityConfigMap, "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		var existing struct {
			Data      map[string]string
			Immutable bool
		}
		if json.Unmarshal([]byte(out), &existing) != nil || !existing.Immutable || !maps.Equal(existing.Data, data) {
			return errors.New("enrolled blob mount identity map differs; explicit member recovery required")
		}
		return nil
	}
	payload, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]string{"name": BlobMountIdentityConfigMap, "namespace": ns}, "immutable": true, "data": data})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("", "zon-blob-mount-identities-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	_, err = run(ctx, "kubectl", append(base, "create", "-f", file.Name())...)
	return err
}
