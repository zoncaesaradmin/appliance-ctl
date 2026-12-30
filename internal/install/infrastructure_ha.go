package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/host"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

// PrepareInfrastructureStorage provisions one retained volume on each enrolled
// server. Distinct classes isolate the three stateful providers.
func PrepareInfrastructureStorage(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory) error {
	if config.UsesClusteredMessaging() {
		if err := prepareRetainedLocalStorage(ctx, run, kubeconfig, inventory, deploymentconfig.MessagingStorageClass, "zon-nats-", "message-broker", hostdirs.HAMessagingDataDir, config.MessagingStorageSize()); err != nil {
			return err
		}
	}
	if config.UsesDistributedBlob() {
		if err := prepareRetainedLocalStorage(ctx, run, kubeconfig, inventory, deploymentconfig.BlobStorageClass, "zon-blob-", "blob-storage", hostdirs.HABlobStorageDataDir, config.BlobStorageSize()); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) prepareInfrastructureHostDirectories(ctx context.Context, config *deploymentconfig.Config) error {
	if config.UsesClusteredMessaging() {
		if err := validateLocalVolumeDirectory(hostdirs.HAMessagingDataDir); err != nil {
			return err
		}
		if err := o.EnsureOwnedDir(hostdirs.HAMessagingDataDir, hostdirs.MessageBrokerDirOwnerUID, hostdirs.MessageBrokerDirOwnerUID, hostdirs.PrivateServiceDirMode); err != nil {
			return err
		}
	}
	if config.UsesDistributedBlob() {
		if err := validateLocalVolumeDirectory(hostdirs.HABlobStorageDataDir); err != nil {
			return err
		}
		// Require a dedicated mounted XFS filesystem before creating or changing
		// ownership. A missing disk must never become a directory on the OS disk.
		output, err := cli.Exec(ctx, "findmnt", "--noheadings", "--output", "TARGET,FSTYPE", "--target", hostdirs.HABlobStorageDataDir)
		fields := strings.Fields(output)
		if err != nil || len(fields) != 2 || fields[0] != hostdirs.HABlobStorageDataDir || fields[1] != "xfs" {
			return fmt.Errorf("distributed blob storage requires a dedicated XFS mount at %s", hostdirs.HABlobStorageDataDir)
		}
		if err := o.EnsureOwnedDir(hostdirs.HABlobStorageDataDir, hostdirs.BlobStorageDirOwnerUID, hostdirs.ApplianceSharedFSGID, hostdirs.PrivateServiceDirMode); err != nil {
			return err
		}
	}
	return nil
}

// Refuse a symbolic link or non-directory at an installer-owned data path.
func validateLocalVolumeDirectory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("HA storage path %s is not a directory", path)
	}
	return nil
}

func BrokerRelease(resolved Resolved, config *deploymentconfig.Config, inventory clustertopology.Inventory) (helm.ChartRelease, func(), error) {
	rel := helm.ChartRelease{Name: messageBrokerReleaseName, ChartPath: resolved.MessageBrokerChartPath, Namespace: messageBrokerNamespace}
	if !config.UsesClusteredMessaging() {
		return rel, func() {}, nil
	}
	values := map[string]any{
		"clustered": true, "replicaCount": len(inventory.Nodes), "nodeNames": inventory.NodeNames(),
		"storage": map[string]any{"size": config.MessagingStorageSize(), "storageClassName": deploymentconfig.MessagingStorageClass},
		"image":   map[string]any{"repository": "registry.local/nats", "digest": strings.TrimPrefix(resolved.MessageBrokerImageReference, "registry.local/nats@")},
	}
	file, err := os.CreateTemp("", "zon-nats-values-*.json")
	if err != nil {
		return rel, nil, err
	}
	cleanup := func() { _ = os.Remove(file.Name()) }
	err = json.NewEncoder(file).Encode(values)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		cleanup()
		return rel, nil, err
	}
	rel.ValuesPath = file.Name()
	return rel, cleanup, nil
}

func WaitBlobProvider(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory) (evidence.Check, error) {
	if config.UsesDistributedBlob() {
		return helm.WaitStatefulSetReplicas(ctx, run, kubeconfig, productconfig.InfrastructureNamespace, "blob-storage", "appliance-blob-storage-ready", len(inventory.Nodes))
	}
	return helm.WaitDeploymentAvailable(ctx, run, kubeconfig, productconfig.InfrastructureNamespace, "blob-storage", "appliance-blob-storage-ready")
}

func WaitBrokerProvider(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory) (evidence.Check, error) {
	replicas := 1
	if config.UsesClusteredMessaging() {
		replicas = len(inventory.Nodes)
	}
	return helm.WaitStatefulSetReplicas(ctx, run, kubeconfig, messageBrokerNamespace, "message-broker", "message-broker-ready", replicas)
}

// PrepareInfrastructureUpgradeNode prepares only newly enabled local volumes
// and fences the staged receipt against incompatible future policies.
func (o *Orchestrator) PrepareInfrastructureUpgradeNode(ctx context.Context, config *deploymentconfig.Config, receiptPath string) error {
	staged, err := clustertopology.LoadBootstrapState(receiptPath)
	if err != nil {
		return err
	}
	if staged == nil {
		return fmt.Errorf("HA migration requires an enrolled server receipt")
	}
	previous, target := staged.InfrastructurePolicy, config.InfrastructurePolicy()
	merged, err := deploymentconfig.MergePreparedInfrastructurePolicy(previous, target)
	if err != nil {
		return err
	}
	// A prepared receipt must never authorize recreating a missing retained
	// path. Validate existing storage before ownership preparation.
	for _, volume := range []struct {
		enabled      bool
		policy, path string
	}{
		{config.UsesClusteredMessaging(), "nats:", hostdirs.HAMessagingDataDir},
		{config.UsesDistributedBlob(), "blob:", hostdirs.HABlobStorageDataDir},
	} {
		if volume.enabled && strings.Contains(previous, volume.policy) {
			if _, err := os.Stat(volume.path); err != nil {
				return fmt.Errorf("prepared volume %s is unavailable: %w", volume.path, err)
			}
		}
	}
	if err := o.prepareInfrastructureHostDirectories(ctx, config); err != nil {
		return err
	}
	if merged == previous {
		return nil
	}
	detect := o.DetectHost
	if detect == nil {
		detect = host.Detect
	}
	for _, volume := range []struct {
		enabled            bool
		prefix, path, size string
	}{
		{config.UsesClusteredMessaging(), "nats:", hostdirs.HAMessagingDataDir, config.MessagingStorageSize()},
		{config.UsesDistributedBlob(), "blob:", hostdirs.HABlobStorageDataDir, config.BlobStorageSize()},
	} {
		if !volume.enabled || strings.Contains(previous, volume.prefix) {
			continue
		}
		entries, err := os.ReadDir(volume.path)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return fmt.Errorf("HA migration target volume %s contains retained data", volume.path)
		}
		facts, err := detect(host.Options{DataDir: volume.path})
		size, parseErr := strconv.ParseUint(strings.TrimSuffix(volume.size, "Gi"), 10, 64)
		if err != nil || parseErr != nil || facts.DataDirFreeBytes < size*(1<<30) {
			return fmt.Errorf("HA migration %s requires %s free capacity", volume.path, volume.size)
		}
	}
	staged.InfrastructurePolicy = merged
	staged.UpdatedAt = time.Now().UTC()
	return clustertopology.SaveBootstrapState(receiptPath, *staged)
}
