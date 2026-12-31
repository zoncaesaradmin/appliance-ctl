package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

// FinalizeEmbeddedEtcd is the only path that turns a staged embedded-etcd
// substrate into an installed appliance. It deploys product charts once from
// the bootstrap server only after Kubernetes reports every planned
// control-plane and embedded-etcd node Ready and every direct API address
// accepts the trusted credential.
func (o *Orchestrator) FinalizeEmbeddedEtcd(ctx context.Context, source Source, opts Options) (*state.InstalledState, []evidence.Check, error) {
	resolved, checks, err := source.Resolve(ctx, opts.ApplianceProfile)
	if err != nil {
		return nil, checks, err
	}
	if resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 {
		return nil, checks, errors.New("cluster finalize: signed bundle does not require embedded etcd")
	}
	existing, err := state.Load(opts.InstalledStatePath)
	if err != nil {
		return nil, checks, err
	}
	if existing == nil {
		opts.Deployment = FreshDeployment(resolved, opts.Deployment)
	} else {
		opts.Deployment = DeploymentForReceipt(resolved, opts.Deployment, existing.Deployment)
	}
	if _, err := productconfig.DeploymentValues(opts.Deployment, resolved.EffectiveProfile, resolved.ProfileCatalog, resolved.Modules); err != nil {
		return nil, checks, err
	}
	if err := productconfig.RequireDeploymentChartSupport(resolved.ChartPath, opts.Deployment, productconfig.DeploymentChartFeatures{AutomationSharedState: resolved.AutomationsEnabled && resolved.PostgresImageReference != "", InventoryHostAgents: resolved.HostEnabled && opts.ClusterInventoryPath != ""}); err != nil {
		return nil, checks, err
	}
	inventory, err := clustertopology.Load(opts.ClusterInventoryPath)
	if err != nil {
		return nil, checks, err
	}
	if opts.NodeName != inventory.BootstrapNode {
		return nil, checks, errors.New("cluster finalize: product charts may only be deployed from the bootstrap server")
	}
	identity, err := productconfig.ResolveApplianceIdentity(opts.ApplianceName, opts.DNSZone)
	if err != nil {
		return nil, checks, err
	}
	localAddresses := o.LocalAddresses
	if localAddresses == nil {
		localAddresses = clustertopology.LocalAddresses
	}
	addresses, err := localAddresses()
	if err != nil {
		return nil, checks, err
	}
	if err := inventory.ValidateLocalAddress(opts.NodeName, addresses); err != nil {
		return nil, checks, err
	}
	stagePath := filepath.Join(filepath.Dir(opts.InstalledStatePath), "cluster-bootstrap-state.json")
	staged, err := clustertopology.LoadBootstrapState(stagePath)
	if err != nil {
		return nil, checks, err
	}
	if staged == nil || (staged.Phase != clustertopology.PhaseServerReady && staged.Phase != clustertopology.PhaseFinalized) {
		return nil, checks, errors.New("cluster finalize: bootstrap server has not completed the staged K3s phase")
	}
	if staged.Phase == clustertopology.PhaseFinalized {
		if err := staged.MatchesSubstrate(inventory, resolved.Compatibility.K3sVersion, opts.NodeName, identity.Name, resolved.EffectiveProfile, identity.Zone); err != nil {
			return nil, checks, err
		}
	} else {
		// A server-ready stage has not deployed product charts yet. A retry may
		// therefore use a rebuilt bundle of the same version, whose release ID
		// is intentionally new. Keep the immutable substrate fence, but let the
		// stage adopt that same-version candidate before finalization.
		if err := staged.MatchesSubstrate(inventory, resolved.Compatibility.K3sVersion, opts.NodeName, identity.Name, resolved.EffectiveProfile, identity.Zone); err != nil {
			return nil, checks, err
		}
		if staged.BundleVersion != resolved.BundleVersion {
			return nil, checks, fmt.Errorf("cluster finalize: staged bundle version %s differs from requested bundle version %s", staged.BundleVersion, resolved.BundleVersion)
		}
	}
	if strings.TrimSpace(staged.EnrollmentSignerFingerprint) == "" {
		return nil, checks, errors.New("cluster finalize: staged enrollment signer is missing")
	}
	signal, err := o.K3s.DetectService(opts.K3sUnitName)
	if err != nil || !signal.Active {
		return nil, checks, errors.New("cluster finalize: staged K3s server is not active")
	}
	if current, err := o.K3s.Version(opts.K3sBinaryDestPath); err != nil || current != resolved.Compatibility.K3sVersion {
		return nil, checks, errors.New("cluster finalize: local K3s binary differs from the signed release")
	}
	nodes := cluster.ValidateEmbeddedEtcdNodeReadiness(ctx, o.HelmRun, opts.KubeconfigPath, inventory, resolved.Compatibility.K3sVersion, nil)
	apis := cluster.ValidateEmbeddedEtcdAPIEndpoints(ctx, o.HelmRun, opts.KubeconfigPath, inventory)
	if !nodes.Healthy || !apis.Healthy {
		return nil, checks, fmt.Errorf("cluster finalize: substrate not ready: Kubernetes=%s; direct APIs=%s", nodes.Message, apis.Message)
	}
	if opts.Deployment.UsesHAAvailability() {
		for _, node := range inventory.Nodes {
			lease, err := readNodeLease(ctx, o.HelmRun, opts.KubeconfigPath, node.Name)
			if err != nil {
				return nil, checks, fmt.Errorf("cluster finalize: read node %s lease: %w", node.Name, err)
			}
			if lease.DurationSeconds != k3s.RecoveryNodeLeaseSeconds {
				return nil, checks, fmt.Errorf("cluster finalize: node %s lease duration is %d seconds, expected %d", node.Name, lease.DurationSeconds, k3s.RecoveryNodeLeaseSeconds)
			}
		}
	}
	// Install writes installed-state before this bootstrap receipt is advanced
	// to finalized. If that final receipt write was the only step that failed,
	// the appliance is already installed and finalization must reconcile the
	// durable installed receipt instead of trying to deploy the product again.
	if staged.Phase == clustertopology.PhaseServerReady {
		installed, loadErr := state.Load(opts.InstalledStatePath)
		if loadErr != nil {
			return nil, checks, loadErr
		}
		if embeddedEtcdInstallMatchesServerReadyStage(installed, staged, resolved.BundleVersion) {
			if err := verifyPortableCompletion(opts, installed, staged.ClusterID); err != nil {
				return nil, checks, err
			}
			if opts.Deployment != nil && !reflect.DeepEqual(opts.Deployment, installed.Deployment) {
				return nil, checks, errors.New("cluster finalize: deployment policy changed; use a coordinated application refresh")
			}
			uid, uidErr := cluster.NodeUID(ctx, o.HelmRun, opts.KubeconfigPath, inventory.BootstrapNode)
			if uidErr != nil {
				return nil, checks, uidErr
			}
			staged.Phase = clustertopology.PhaseFinalized
			staged.NodeUID = uid
			staged.UpdatedAt = time.Now().UTC()
			if saveErr := clustertopology.SaveBootstrapState(stagePath, *staged); saveErr != nil {
				return nil, checks, fmt.Errorf("cluster finalize: reconcile completion: %w", saveErr)
			}
			return installed, checks, nil
		}
	}
	if staged.Phase == clustertopology.PhaseFinalized {
		installed, err := state.Load(opts.InstalledStatePath)
		if err != nil {
			return nil, checks, err
		}
		if !embeddedEtcdInstallMatchesFinalizedStage(installed, staged, resolved.BundleVersion) {
			return nil, checks, errors.New("cluster finalize: finalized bootstrap receipt does not match the installed appliance")
		}
		if err := verifyPortableCompletion(opts, installed, staged.ClusterID); err != nil {
			return nil, checks, err
		}
		if opts.Deployment != nil && !reflect.DeepEqual(opts.Deployment, installed.Deployment) {
			return nil, checks, errors.New("cluster finalize: deployment policy changed; use a coordinated application refresh")
		}
		return installed, checks, nil
	}
	cleanupChecks, err := o.cleanupTerminatingProductNamespaces(ctx, opts.KubeconfigPath, opts.ChartNamespace)
	checks = append(checks, cleanupChecks...)
	if err != nil {
		return nil, checks, err
	}
	members := make([]state.ClusterNode, 0, len(inventory.Nodes))
	bootstrapUID := ""
	for _, node := range inventory.Nodes {
		uid, err := cluster.NodeUID(ctx, o.HelmRun, opts.KubeconfigPath, node.Name)
		if err != nil {
			return nil, checks, err
		}
		if node.Name == inventory.BootstrapNode {
			bootstrapUID = uid
		}
		members = append(members, embeddedEtcdClusterNode(node.Name, uid))
	}
	caHash, err := serverCAHash(opts.K3sDataDir)
	if err != nil {
		return nil, checks, err
	}
	finalization := &EmbeddedEtcdFinalization{
		ClusterID: staged.ClusterID, ControlPlaneNode: inventory.BootstrapNode,
		ControlEndpoint: inventory.BootstrapAPIEndpoint(), ControlEndpoints: inventory.APIEndpoints(),
		ClusterCAHash: caHash, EnrollmentSignerFingerprint: staged.EnrollmentSignerFingerprint, Nodes: members,
	}
	finalOpts := opts
	finalOpts.EmbeddedEtcdFinalization = finalization
	finalOpts.TLSSANs = appendUniqueStrings(inventory.APISANs(), opts.TLSSANs...)
	installed, installChecks, err := o.Install(ctx, source, finalOpts)
	checks = append(checks, installChecks...)
	if err != nil {
		return nil, checks, err
	}
	// Persist a successor release ID only after product installation succeeds;
	// a failed retry must remain resumable without rewriting the staged receipt.
	staged.ReleaseID = resolved.ReleaseID
	staged.Phase = clustertopology.PhaseFinalized
	staged.NodeUID = bootstrapUID
	staged.UpdatedAt = time.Now().UTC()
	if err := clustertopology.SaveBootstrapState(stagePath, *staged); err != nil {
		return nil, checks, fmt.Errorf("cluster finalize: record completion: %w", err)
	}
	return installed, checks, nil
}

type namespaceMetadata struct {
	Metadata struct {
		DeletionTimestamp string            `json:"deletionTimestamp"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
	} `json:"metadata"`
}

// cleanupTerminatingProductNamespaces removes only pod/PVC objects in
// namespaces that Kubernetes is already deleting and that carry the chart's
// Zon ownership markers. A failed release can leave a postStart hook or PVC
// protection finalizer blocking namespace deletion; embedded-etcd finalization
// must be able to retry without asking an operator to perform cluster surgery.
// The retained hostPath/PV data is not touched by this cleanup.
func (o *Orchestrator) cleanupTerminatingProductNamespaces(ctx context.Context, kubeconfig, chartNamespace string) ([]evidence.Check, error) {
	var checks []evidence.Check
	for _, namespace := range productconfig.ProductNamespaces(chartNamespace) {
		output, err := o.HelmRun(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "namespace", namespace, "-o", "json")
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "notfound") || strings.Contains(strings.ToLower(err.Error()), "not found") {
				continue
			}
			return checks, fmt.Errorf("cluster finalize: inspect product namespace %s: %w", namespace, err)
		}
		var metadata namespaceMetadata
		if err := json.Unmarshal([]byte(output), &metadata); err != nil {
			return checks, fmt.Errorf("cluster finalize: decode product namespace %s: %w", namespace, err)
		}
		if strings.TrimSpace(metadata.Metadata.DeletionTimestamp) == "" {
			continue
		}
		if metadata.Metadata.Labels["app.kubernetes.io/part-of"] != "zon-appliance" && metadata.Metadata.Annotations["meta.helm.sh/release-name"] == "" {
			return checks, fmt.Errorf("cluster finalize: refusing cleanup of terminating unowned namespace %s", namespace)
		}
		if _, err := o.HelmRun(ctx, "kubectl", "--kubeconfig", kubeconfig, "delete", "pod", "--all", "--namespace", namespace, "--force", "--grace-period=0", "--ignore-not-found"); err != nil {
			return checks, fmt.Errorf("cluster finalize: remove terminating pods in %s: %w", namespace, err)
		}
		if _, err := o.HelmRun(ctx, "kubectl", "--kubeconfig", kubeconfig, "delete", "pvc", "--all", "--namespace", namespace, "--wait=false", "--ignore-not-found"); err != nil {
			return checks, fmt.Errorf("cluster finalize: remove terminating PVCs in %s: %w", namespace, err)
		}
		deadline := time.Now().Add(2 * time.Minute)
		for {
			remaining, err := o.HelmRun(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "namespace", namespace, "-o", "jsonpath={.metadata.deletionTimestamp}")
			if err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "notfound") || strings.Contains(strings.ToLower(err.Error()), "not found") {
					break
				}
				return checks, fmt.Errorf("cluster finalize: wait for product namespace %s deletion: %w", namespace, err)
			}
			if strings.TrimSpace(remaining) == "" {
				break
			}
			if time.Now().After(deadline) {
				return checks, fmt.Errorf("cluster finalize: product namespace %s remains terminating after cleanup", namespace)
			}
			select {
			case <-ctx.Done():
				return checks, fmt.Errorf("cluster finalize: wait for product namespace %s deletion: %w", namespace, ctx.Err())
			case <-time.After(time.Second):
			}
		}
		checks = append(checks, evidence.Check{ID: "terminating-product-namespace-cleaned-" + namespace, Category: "k3s", Status: evidence.StatusPass, Message: fmt.Sprintf("removed stale resources from installer-owned terminating namespace %s; retained host data was not modified", namespace), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	}
	return checks, nil
}

// embeddedEtcdClusterNode records one planned server on the installed-state
// receipt. Product roles are control-plane, worker, and inference. Etcd
// membership is not one of those roles: deploymentTopology embedded-etcd-v1
// already means every inventory server runs etcd, and the substrate gate
// checks the Kubernetes etcd label before this receipt is written.
// resumeFinalizedEmbeddedEtcdStage is the only installed-receipt case stage
// may rerun. The bootstrap must already be finalized for this inventory, and
// the installed receipt must be that same deployment at this bundle version.
func resumeFinalizedEmbeddedEtcdStage(installed *state.InstalledState, staged *clustertopology.BootstrapState, inventory clustertopology.Inventory, k3sVersion, nodeName, applianceName, applianceProfile, dnsZone, bundleVersion string) bool {
	if installed == nil || staged == nil {
		return false
	}
	if err := staged.MatchesSubstrate(inventory, k3sVersion, nodeName, applianceName, applianceProfile, dnsZone); err != nil {
		return false
	}
	return embeddedEtcdInstallMatchesFinalizedStage(installed, staged, bundleVersion)
}

// embeddedEtcdInstallMatchesFinalizedStage proves the installed receipt is the
// product recorded by a finalized bootstrap. Release ID is compared to the
// staged receipt, not to the bundle being rerun: a rebuilt bundle of the same
// version carries a new release ID and must not be treated as a new install.
func embeddedEtcdInstallMatchesFinalizedStage(installed *state.InstalledState, staged *clustertopology.BootstrapState, bundleVersion string) bool {
	if installed == nil || staged == nil || staged.Phase != clustertopology.PhaseFinalized {
		return false
	}
	return embeddedEtcdInstallMatchesStage(installed, staged, bundleVersion)
}

// A server-ready receipt may be paired with an installed receipt written by a
// previous attempt after product deployment succeeded but before the bootstrap
// receipt was advanced to finalized. That attempt can have a different
// release ID from the current staged receipt, so compare the durable substrate
// identity and bundle version without treating the release ID as a boundary.
func embeddedEtcdInstallMatchesServerReadyStage(installed *state.InstalledState, staged *clustertopology.BootstrapState, bundleVersion string) bool {
	if installed == nil || staged == nil || installed.Cluster == nil {
		return false
	}
	if installed.Cluster.DeploymentTopology != state.DeploymentTopologyEmbeddedEtcdV1 {
		return false
	}
	return installed.Cluster.ID == staged.ClusterID &&
		installed.InstalledVersion == bundleVersion &&
		installed.ApplianceName == staged.ApplianceName &&
		installed.ApplianceProfile == staged.ApplianceProfile &&
		installed.DNSZone == staged.DNSZone
}

func embeddedEtcdInstallMatchesStage(installed *state.InstalledState, staged *clustertopology.BootstrapState, bundleVersion string) bool {
	if installed == nil || staged == nil || installed.Cluster == nil {
		return false
	}
	if installed.Cluster.DeploymentTopology != state.DeploymentTopologyEmbeddedEtcdV1 {
		return false
	}
	return installed.Cluster.ID == staged.ClusterID &&
		installed.InstalledReleaseID == staged.ReleaseID &&
		installed.InstalledVersion == bundleVersion &&
		installed.ApplianceName == staged.ApplianceName &&
		installed.ApplianceProfile == staged.ApplianceProfile &&
		installed.DNSZone == staged.DNSZone
}

func embeddedEtcdClusterNode(name, uid string) state.ClusterNode {
	return state.ClusterNode{
		ID: name, Name: name, NodeUID: uid,
		Role:  state.NodeRoleControlPlane,
		Roles: []string{state.NodeRoleControlPlane},
	}
}

func serverCAHash(k3sDataDir string) (string, error) {
	ca, err := os.ReadFile(filepath.Join(k3sDataDir, "server", "tls", "server-ca.crt"))
	if err != nil {
		return "", fmt.Errorf("cluster finalize: read K3s server CA: %w", err)
	}
	digest := sha256.Sum256(ca)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func appendUniqueStrings(first []string, rest ...string) []string {
	result := make([]string, 0, len(first)+len(rest))
	seen := map[string]struct{}{}
	for _, value := range append(append([]string(nil), first...), rest...) {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, found := seen[value]; !found {
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	return result
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftSeen, rightSeen := map[string]struct{}{}, map[string]struct{}{}
	for _, value := range left {
		leftSeen[value] = struct{}{}
	}
	for _, value := range right {
		rightSeen[value] = struct{}{}
	}
	if len(leftSeen) != len(rightSeen) {
		return false
	}
	for value := range leftSeen {
		if _, found := rightSeen[value]; !found {
			return false
		}
	}
	return true
}
