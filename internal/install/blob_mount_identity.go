package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const BlobMountIdentityAnnotation = "zonited.io/blob-filesystem-identity"
const BlobMountIdentityConfigMap = "zon-blob-mount-identities-v2"
const blobMountMarker = ".zon-blob-filesystem-uuid"

var blobFilesystemUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// RecordBlobFilesystemIdentity binds a verified host filesystem UUID to the
// enrolled node. Linux device numbers can coincide across machines or change
// after reboot. A marker on the mounted filesystem allows the unprivileged
// provider init container to check the expected UUID.
func RecordBlobFilesystemIdentity(ctx context.Context, hostRun, kubeRun cli.Runner, kubeconfig, unitPath, nodeName, expectedUID string) error {
	return recordBlobFilesystemIdentity(ctx, hostRun, kubeRun, kubeconfig, unitPath, hostdirs.HABlobStorageDataDir, nodeName, expectedUID)
}

func recordBlobFilesystemIdentity(ctx context.Context, hostRun, kubeRun cli.Runner, kubeconfig, unitPath, mountPath, nodeName, expectedUID string) error {
	if err := k3s.EnsureBlobMountGuard(ctx, hostRun, unitPath, mountPath); err != nil {
		return err
	}
	uuid, err := k3s.BlobMountUUID(ctx, hostRun, mountPath)
	if err != nil {
		return err
	}
	if err := ensureBlobFilesystemMarker(mountPath, uuid); err != nil {
		return err
	}
	// A mount change between the marker write and enrollment must fail closed.
	if err := k3s.EnsureBlobMountGuard(ctx, hostRun, unitPath, mountPath); err != nil {
		return err
	}
	actualUUID, err := k3s.BlobMountUUID(ctx, hostRun, mountPath)
	if err != nil || actualUUID != uuid {
		return errors.New("distributed blob filesystem changed before recording identity")
	}
	base := []string{"--kubeconfig", kubeconfig}
	out, err := kubeRun(ctx, "kubectl", append(base, "get", "node", nodeName, "-o", "json")...)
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
		if prior != uuid {
			return errors.New("distributed blob filesystem ID differs from the enrolled node; explicit member recovery required")
		}
		return nil
	}
	_, err = kubeRun(ctx, "kubectl", append(base, "annotate", "node", nodeName, BlobMountIdentityAnnotation+"="+uuid, "--resource-version="+node.Metadata.ResourceVersion)...)
	return err
}

// The marker is installer-owned and immutable across ordinary retries.
// It is removed only by an explicit storage retirement and recreated after
// the exact mount has been verified again.
func ensureBlobFilesystemMarker(mountPath, uuid string) error {
	path := filepath.Join(mountPath, blobMountMarker)
	expected := uuid + "\n"
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := lifecycle.WriteFileAtomic(path, []byte(expected), 0o444); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// Open without following a symlink and validate the actual inode.
	// Kubernetes may apply fsGroup to a local volume at first mount,
	// adding owner/group write permission and the fixed shared GID.
	// Accept only that known transition and normalize after verifying
	// ownership and the exact UUID; never rewrite a different marker.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(owner.Uid) != os.Geteuid() || !validBlobMarkerPermissions(info.Mode().Perm(), int(owner.Gid)) {
		return errors.New("distributed blob filesystem marker is not a protected installer-owned file")
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(len(expected)+1)))
	if err != nil || string(body) != expected {
		return errors.New("distributed blob filesystem marker differs from the retained UUID")
	}
	if info.Mode().Perm() != 0o444 {
		if err := file.Chmod(0o444); err != nil {
			return fmt.Errorf("normalize retained blob filesystem marker: %w", err)
		}
	}
	return nil
}

func validBlobMarkerPermissions(mode os.FileMode, gid int) bool {
	return mode == 0o444 || mode == 0o644 || (mode == 0o664 && gid == hostdirs.ApplianceSharedFSGID)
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
		uuid := node.Metadata.Annotations[BlobMountIdentityAnnotation]
		if !blobFilesystemUUIDPattern.MatchString(uuid) || seen[uuid] {
			return fmt.Errorf("node %s has no distinct verified blob filesystem UUID; complete signed node staging first", member.Name)
		}
		data[member.Name], seen[uuid] = uuid, true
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
