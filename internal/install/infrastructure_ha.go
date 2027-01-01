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
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

// PrepareInfrastructureStorage provisions one retained volume on each enrolled
// server. Distinct classes isolate the three stateful providers.
func PrepareInfrastructureStorage(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory) error {
	if config.UsesRetainedMessaging() {
		if err := prepareRetainedLocalStorage(ctx, run, kubeconfig, inventory, deploymentconfig.MessagingStorageClass, "zon-nats-", "message-broker", hostdirs.HAMessagingDataDir, config.MessagingStorageSize()); err != nil {
			return err
		}
	}
	if config.UsesDistributedBlob() {
		if err := prepareBlobMountIdentities(ctx, run, kubeconfig, inventory); err != nil {
			return err
		}
	}
	if config.UsesRetainedBlob() {
		if err := prepareRetainedLocalStorage(ctx, run, kubeconfig, inventory, deploymentconfig.BlobStorageClass, "zon-blob-", "blob-storage", hostdirs.HABlobStorageDataDir, config.BlobStorageSize()); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) prepareInfrastructureHostDirectories(ctx context.Context, config *deploymentconfig.Config, unitPath string) error {
	for _, dir := range hostdirs.RetainedProviderDirs(false, config.UsesRetainedMessaging(), config.UsesRetainedBlob()) {
		if err := validateLocalVolumeDirectory(dir.Path); err != nil {
			return err
		}
		if dir.Path == hostdirs.HABlobStorageDataDir && config.UsesDistributedBlob() {
			if err := k3s.EnsureBlobMountGuard(ctx, cli.Exec, unitPath, dir.Path); err != nil {
				return err
			}
			if err := o.K3s.DaemonReload(); err != nil {
				return err
			}
		}
		if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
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

func BrokerRelease(resolved Resolved, config *deploymentconfig.Config, inventory clustertopology.Inventory, preparedValuesPath string) (helm.ChartRelease, func(), error) {
	rel := helm.ChartRelease{Name: messageBrokerReleaseName, ChartPath: resolved.MessageBrokerChartPath, Namespace: messageBrokerNamespace}
	if !config.UsesRetainedMessaging() {
		return rel, func() {}, nil
	}
	values := map[string]any{
		"clustered": config.UsesClusteredMessaging(), "retainedStorage": true, "replicaCount": config.MessagingReplicas(len(inventory.Nodes)), "nodeNames": inventory.NodeNames(),
		"storage": map[string]any{"size": config.MessagingStorageSize(), "storageClassName": deploymentconfig.MessagingStorageClass},
		"image":   map[string]any{"repository": "registry.local/nats", "digest": strings.TrimPrefix(resolved.MessageBrokerImageReference, "registry.local/nats@")},
	}
	if config.UsesClusteredMessaging() {
		image, err := SignedControlPlaneImage(resolved, preparedValuesPath)
		if err != nil {
			return rel, nil, fmt.Errorf("broker recovery image: %w", err)
		}
		values["recovery"] = map[string]any{"image": image}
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
	if config.UsesRetainedBlob() {
		want := config.BlobReplicas(len(inventory.Nodes))
		check, err := helm.WaitStatefulSetReplicas(ctx, run, kubeconfig, productconfig.InfrastructureNamespace, "blob-storage", "appliance-blob-storage-ready", want)
		if err != nil || !config.UsesDistributedBlob() {
			return check, err
		}
		if err := verifyDistributedBlobRevision(ctx, run, kubeconfig, want); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
		return check, nil
	}
	return helm.WaitDeploymentAvailable(ctx, run, kubeconfig, productconfig.InfrastructureNamespace, "blob-storage", "appliance-blob-storage-ready")
}

// OnDelete protects storage members from automatic sequential restarts.
// Require the controller to have observed the desired generation and every
// member to be ready on the desired revision before accepting an update.
func verifyDistributedBlobRevision(ctx context.Context, run cli.Runner, kubeconfig string, want int) error {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", productconfig.InfrastructureNamespace, "get", "statefulset", "blob-storage", "-o", "json")
	if err != nil {
		return err
	}
	var provider struct {
		Metadata struct{ Generation int64 }
		Spec     struct {
			Replicas       int
			UpdateStrategy struct{ Type string }
		}
		Status struct {
			ObservedGeneration                       int64
			CurrentRevision, UpdateRevision          string
			Replicas, ReadyReplicas, UpdatedReplicas int
		}
	}
	if err := json.Unmarshal([]byte(out), &provider); err != nil {
		return fmt.Errorf("read distributed blob StatefulSet status: %w", err)
	}
	if provider.Spec.UpdateStrategy.Type != "OnDelete" ||
		provider.Metadata.Generation <= 0 ||
		provider.Status.ObservedGeneration != provider.Metadata.Generation ||
		provider.Spec.Replicas != want || provider.Status.Replicas != want ||
		provider.Status.ReadyReplicas != want || provider.Status.UpdatedReplicas != want ||
		provider.Status.CurrentRevision == "" || provider.Status.CurrentRevision != provider.Status.UpdateRevision {
		return fmt.Errorf("distributed blob provider has a pending or unverified member revision; explicit redundancy-qualified maintenance is required")
	}
	return nil
}

func WaitBrokerProvider(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory) (evidence.Check, error) {
	replicas := config.MessagingReplicas(len(inventory.Nodes))
	check, err := helm.WaitStatefulSetReplicas(ctx, run, kubeconfig, messageBrokerNamespace, "message-broker", "message-broker-ready", replicas)
	if err != nil || !config.UsesClusteredMessaging() {
		return check, err
	}
	err = recoveryset.WaitBrokerReplicationCurrent(ctx, run, kubeconfig, replicas)
	if err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, err
	}
	check.Message = "Message broker members and JetStream replication are current"
	return check, nil
}

// PrepareInfrastructureUpgradeNode prepares only newly enabled local volumes
// and fences the staged receipt against incompatible future policies.
func (o *Orchestrator) PrepareInfrastructureUpgradeNode(ctx context.Context, config *deploymentconfig.Config, receiptPath, unitPath string) error {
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
		{config.UsesRetainedMessaging(), "nats:", hostdirs.HAMessagingDataDir},
		{config.UsesRetainedBlob(), "blob:", hostdirs.HABlobStorageDataDir},
	} {
		if volume.enabled && strings.Contains(previous, volume.policy) {
			if _, err := os.Stat(volume.path); err != nil {
				return fmt.Errorf("prepared volume %s is unavailable: %w", volume.path, err)
			}
		}
	}
	if err := o.prepareInfrastructureHostDirectories(ctx, config, unitPath); err != nil {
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
		{config.UsesRetainedMessaging(), "nats:", hostdirs.HAMessagingDataDir, config.MessagingStorageSize()},
		{config.UsesRetainedBlob(), "blob:", hostdirs.HABlobStorageDataDir, config.BlobStorageSize()},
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
