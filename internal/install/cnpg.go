package install

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const CNPGNamespace = "cnpg-system"
const CNPGReleaseName = "appliance-cnpg"
const CNPGClusterName = "platform-postgres-ha"
const cnpgOperatorDeployment = "cnpg-controller-manager"
const cnpgLocalAPIPort = "6443"
const cnpgHAPrimaryLeaseSeconds = 10
const cnpgHAWALRetrieveRetryInterval = "2s"

type CNPGSelection struct {
	Inventory     clustertopology.Inventory
	FastRecovery  bool
	StorageSize   string
	Image         string
	OperatorImage string
	OperatorChart string
}

// FreshDeployment resolves the common embedded-etcd provider policy for
// signed candidates carrying CNPG. Older signed artifact sets retain their
// original contract. An installed receipt is authoritative on refresh.
func FreshDeployment(resolved Resolved, requested *deploymentconfig.Config) *deploymentconfig.Config {
	if resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 || resolved.Compatibility.K3sVersion != deploymentconfig.CNPGK3sVersion {
		return requested
	}
	config := deploymentconfig.Config{}
	if requested != nil {
		config = *requested
	}
	config.Profile = deploymentconfig.CNPGProfile
	if config.Availability == "" {
		config.Availability = "standard"
	}
	if config.Messaging == nil {
		config.Messaging = &deploymentconfig.Infrastructure{Mode: "standalone"}
	}
	if config.BlobStorage == nil {
		config.BlobStorage = &deploymentconfig.Infrastructure{Mode: "standalone"}
	}
	return &config
}

// DeploymentForReceipt fills common-provider defaults for already managed
// installations. Older receipts bind upgrades to their actual provider policy.
func DeploymentForReceipt(resolved Resolved, requested, installed *deploymentconfig.Config) *deploymentconfig.Config {
	if requested == nil {
		return installed
	}
	if installed.UsesRetainedBlob() && installed.UsesRetainedMessaging() {
		return FreshDeployment(resolved, requested)
	}
	return requested
}

// SelectCNPG validates the signed artifacts and inventory at every lifecycle
// entry point, before host or cluster changes.
func SelectCNPG(resolved *Resolved, config *deploymentconfig.Config, inventoryPath string) (*CNPGSelection, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if !config.UsesCNPG() {
		return nil, nil
	}
	if resolved.Compatibility.K3sVersion != deploymentconfig.CNPGK3sVersion ||
		resolved.Compatibility.DeploymentTopology != clustertopology.EmbeddedEtcdV1 {
		return nil, fmt.Errorf("CNPG requires the signed %s embedded-etcd candidate", deploymentconfig.CNPGK3sVersion)
	}
	if resolved.CNPGOperatorChartPath == "" || resolved.CNPGOperatorImageReference == "" || resolved.CNPGPostgresImageReference == "" {
		return nil, fmt.Errorf("CNPG deployment requires the signed operator chart, operator image, and PostGIS operand")
	}
	inventory, err := clustertopology.Load(inventoryPath)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateReplicaCapacity(len(inventory.Nodes)); err != nil {
		return nil, err
	}
	if config.UsesRetainedMessaging() {
		if !isMessageBrokerImageReference(resolved.MessageBrokerImageReference) {
			return nil, fmt.Errorf("clustered NATS requires a signed broker image")
		}
		if err := productconfig.RequireBrokerHA(resolved.MessageBrokerChartPath, !config.UsesClusteredMessaging()); err != nil {
			return nil, err
		}
	}
	resolved.CNPGEnabled = true
	return &CNPGSelection{Inventory: inventory, StorageSize: config.DatabaseStorageSize(), FastRecovery: config.UsesHAAvailability(),
		Image: resolved.CNPGPostgresImageReference, OperatorImage: resolved.CNPGOperatorImageReference,
		OperatorChart: resolved.CNPGOperatorChartPath}, nil
}

func (c *CNPGSelection) Values() *productconfig.CNPGValues {
	if c == nil {
		return nil
	}
	// K3s config is inventory-bound and uses the fixed service CIDR.
	apiCIDRs := []string{netip.MustParsePrefix(k3s.DefaultServiceCIDR).Addr().Next().String() + "/32"}
	for _, node := range c.Inventory.Nodes {
		apiCIDRs = append(apiCIDRs, node.Address+"/32")
	}
	return &productconfig.CNPGValues{ImageReference: c.Image, Instances: len(c.Inventory.Nodes), StorageSize: c.StorageSize, APIServerCIDRs: apiCIDRs}
}

func (c *CNPGSelection) StorageSizeOrEmpty() string {
	if c == nil {
		return ""
	}
	return c.StorageSize
}

func (o *Orchestrator) prepareCNPGHostDirectory() error {
	for _, dir := range hostdirs.RetainedProviderDirs(true, false, false) {
		if err := validateLocalVolumeDirectory(dir.Path); err != nil {
			return err
		}
		if err := o.EnsureOwnedDir(dir.Path, dir.UID, dir.GID, dir.Mode); err != nil {
			return err
		}
	}
	return nil
}

// prepareCNPGStorage creates retained, node-affine local PVs. Stage prepares the
// corresponding owned directory on each server. Kubernetes binds each instance
// to the volume on its scheduled node; no shared hostPath or dynamic deletion.
func PrepareCNPGStorage(ctx context.Context, run cli.Runner, kubeconfig string, c *CNPGSelection) error {
	return prepareRetainedLocalStorage(ctx, run, kubeconfig, c.Inventory, deploymentconfig.CNPGStorageClass, "zon-cnpg-", CNPGClusterName, hostdirs.CNPGDatabaseDataDir, c.StorageSize)
}

func prepareRetainedLocalStorage(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory, storageClass, prefix, label, path, size string) error {
	items := []any{map[string]any{
		"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
		"metadata":    map[string]any{"name": storageClass},
		"provisioner": "kubernetes.io/no-provisioner", "volumeBindingMode": "WaitForFirstConsumer", "reclaimPolicy": "Retain",
	}}
	for _, node := range inventory.Nodes {
		items = append(items, map[string]any{
			"apiVersion": "v1", "kind": "PersistentVolume",
			"metadata": map[string]any{"name": prefix + node.Name, "labels": map[string]string{"app.kubernetes.io/name": label}},
			"spec": map[string]any{"capacity": map[string]string{"storage": size},
				"accessModes": []string{"ReadWriteOnce"}, "persistentVolumeReclaimPolicy": "Retain", "storageClassName": storageClass,
				"local": map[string]string{"path": path},
				"nodeAffinity": map[string]any{"required": map[string]any{"nodeSelectorTerms": []any{
					map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": []string{node.Name}}}},
				}}},
			},
		})
	}
	payload, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("", "zon-local-storage-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(payload); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	_, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", file.Name())
	return err
}

// CNPGOperatorRelease returns the signed upstream chart with the pinned local
// image identity. The operator itself is replicated for the multi-node
// candidate; its leader election handles controller failover. Each controller
// uses its own server's API so a partitioned server cannot keep renewing the
// controller lease through a reachable peer's API service endpoint.
func CNPGOperatorRelease(c *CNPGSelection) (helm.ChartRelease, func(), error) {
	digest := strings.TrimPrefix(c.OperatorImage, "registry.local/cnpg-operator@")
	replicas := deploymentconfig.RedundantReplicas(len(c.Inventory.Nodes))
	values := map[string]any{
		"fullnameOverride": cnpgOperatorDeployment, "replicaCount": replicas,
		"image":                    map[string]any{"repository": "registry.local/cnpg-operator", "tag": "bundled@" + digest, "pullPolicy": "IfNotPresent"},
		"containerSecurityContext": map[string]any{"runAsUser": 10031, "runAsGroup": 10031},
		"podSecurityContext":       map[string]any{"runAsNonRoot": true, "runAsUser": 10031, "runAsGroup": 10031, "fsGroup": 10031, "fsGroupChangePolicy": "OnRootMismatch"},
		"additionalEnv": []any{
			map[string]any{"name": "KUBERNETES_SERVICE_HOST", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "status.hostIP"}}},
			map[string]string{"name": "KUBERNETES_SERVICE_PORT", "value": cnpgLocalAPIPort},
		},
		// Required anti-affinity can fill every eligible node. Roll one
		// controller at a time without requiring a spare placement slot.
		"updateStrategy": map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]int{"maxSurge": 0, "maxUnavailable": 1}},
		"affinity": map[string]any{
			"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{"nodeSelectorTerms": []any{
				map[string]any{"matchExpressions": []any{
					map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": c.Inventory.NodeNames()},
				}},
			}}},
			"podAntiAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": []any{
				map[string]any{"labelSelector": map[string]any{"matchLabels": map[string]string{"app.kubernetes.io/name": "cloudnative-pg"}}, "topologyKey": "kubernetes.io/hostname"},
			}},
		},
	}
	payload, err := json.Marshal(values)
	if err != nil {
		return helm.ChartRelease{}, nil, err
	}
	file, err := os.CreateTemp(filepath.Dir(c.OperatorChart), "zon-cnpg-values-*.json")
	if err != nil {
		return helm.ChartRelease{}, nil, err
	}
	cleanup := func() { _ = os.Remove(file.Name()) }
	if _, err = file.Write(payload); err != nil {
		file.Close()
		cleanup()
		return helm.ChartRelease{}, nil, err
	}
	if err = file.Close(); err != nil {
		cleanup()
		return helm.ChartRelease{}, nil, err
	}
	return helm.ChartRelease{Name: CNPGReleaseName, ChartPath: c.OperatorChart, Namespace: CNPGNamespace, ValuesPath: file.Name(), NamespaceLabels: helm.RestrictedNamespaceLabels()}, cleanup, nil
}

// VerifyApplicationReplicaPlacement proves the requested application count and
// distinct ready hosts after the rollout. The ordinary readiness gate still
// applies to singleton workloads and to infrastructure.
func VerifyApplicationReplicaPlacement(ctx context.Context, run cli.Runner, kubeconfig string, config *deploymentconfig.Config, inventory clustertopology.Inventory, resolved Resolved) ([]evidence.Check, error) {
	hostChecks, err := verifyInventoryHostAgents(ctx, run, kubeconfig, inventory, resolved.HostEnabled)
	if err != nil {
		return hostChecks, err
	}
	if !config.UsesInventoryPlacement() && !config.UsesMultipleReplicas() && !config.UsesClusteredMessaging() && !config.UsesDistributedBlob() {
		return hostChecks, nil
	}
	if len(inventory.Nodes) == 0 {
		return nil, fmt.Errorf("application replica verification requires the validated server inventory")
	}
	allowed := map[string]bool{}
	for _, node := range inventory.Nodes {
		allowed[node.Name] = true
	}
	type workloadPlacement struct {
		name, deployment, namespace, kind string
	}
	var workloads []workloadPlacement
	values, err := productconfig.DeploymentValues(config, resolved.EffectiveProfile, resolved.ProfileCatalog, resolved.Modules)
	if err != nil {
		return nil, err
	}
	for _, workload := range productconfig.ApplicationWorkloads() {
		if _, configured := values[workload.Name]; !configured {
			continue
		}
		workloads = append(workloads, workloadPlacement{workload.Name, workload.Deployment, workload.Namespace, "deployment"})
	}
	if config.UsesRetainedMessaging() {
		workloads = append(workloads, workloadPlacement{"message-broker", "message-broker", productconfig.InfrastructureNamespace, "statefulset"})
	}
	if config.UsesRetainedBlob() {
		workloads = append(workloads, workloadPlacement{"blob-storage", "blob-storage", productconfig.InfrastructureNamespace, "statefulset"})
	}

	miniAppCounts := make(map[string]int, len(resolved.MiniApps.Apps))
	for _, app := range resolved.MiniApps.Apps {
		name := "mini-app-" + app.ID
		miniAppCounts[name] = config.DefaultApplicationReplicas()
		workloads = append(workloads, workloadPlacement{name, app.ID, productconfig.MiniAppsNamespace, "deployment"})
	}
	checks := hostChecks
	for _, workload := range workloads {
		count := config.Replicas(workload.name)
		if miniAppCount, ok := miniAppCounts[workload.name]; ok {
			count = miniAppCount
		}
		if workload.name == "message-broker" && config.UsesRetainedMessaging() {
			count = config.MessagingReplicas(len(inventory.Nodes))
		}
		if workload.name == "blob-storage" && config.UsesRetainedBlob() {
			count = config.BlobReplicas(len(inventory.Nodes))
		}
		if count == 1 && !config.UsesInventoryPlacement() {
			continue
		}
		check := evidence.Check{ID: workload.name + "-replica-placement", Category: "chart", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
		verify := func() error {
			base := []string{"--kubeconfig", kubeconfig, "--namespace", workload.namespace}
			if workload.name == "blob-storage" && config.UsesDistributedBlob() {
				if err := verifyDistributedBlobRevision(ctx, run, kubeconfig, count); err != nil {
					return err
				}
			} else if _, err := run(ctx, "kubectl", append(append([]string{}, base...), "rollout", "status", workload.kind+"/"+workload.deployment, "--timeout=120s")...); err != nil {
				return err
			}
			actual, err := run(ctx, "kubectl", append(append([]string{}, base...), "get", workload.kind, workload.deployment, "-o", "jsonpath={.spec.replicas}")...)
			if err != nil {
				return err
			}
			if strings.TrimSpace(actual) != fmt.Sprint(count) {
				return fmt.Errorf("deployment requests %q replicas (expected %d)", actual, count)
			}
			out, err := run(ctx, "kubectl", append(append([]string{}, base...), "get", "pods", "-l", "app.kubernetes.io/name="+workload.deployment, "-o", "json")...)
			if err != nil {
				return err
			}
			var pods struct {
				Items []struct {
					Metadata struct {
						DeletionTimestamp *string `json:"deletionTimestamp"`
					} `json:"metadata"`
					Spec struct {
						NodeName string `json:"nodeName"`
					} `json:"spec"`
					Status struct {
						Conditions []struct{ Type, Status string } `json:"conditions"`
					} `json:"status"`
				} `json:"items"`
			}
			if err := json.Unmarshal([]byte(out), &pods); err != nil {
				return err
			}
			seen := map[string]bool{}
			for _, pod := range pods.Items {
				if pod.Metadata.DeletionTimestamp != nil {
					continue
				}
				ready := false
				for _, condition := range pod.Status.Conditions {
					if condition.Type == "Ready" && condition.Status == "True" {
						ready = true
					}
				}
				if !ready {
					continue
				}
				if !allowed[pod.Spec.NodeName] || seen[pod.Spec.NodeName] {
					return fmt.Errorf("ready replicas are not on distinct verified servers")
				}
				seen[pod.Spec.NodeName] = true
			}
			if len(seen) != count {
				return fmt.Errorf("%d ready replicas on distinct servers (expected %d)", len(seen), count)
			}
			return nil
		}
		if err := verify(); err != nil {
			check.Status, check.Message = evidence.StatusFail, err.Error()
			return append(checks, check), fmt.Errorf("verify %s replica placement: %w", workload.name, err)
		}
		check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("%d ready replicas on distinct verified servers", count)
		checks = append(checks, check)
	}
	return checks, nil
}

// EnsureInventoryCoreDNS gives the cluster a DNS endpoint on every
// inventory server. The pinned K3s CoreDNS addon leaves replicas unspecified
// and spreads its pods by hostname, so the scale subresource survives normal
// addon reconciliation without replacing the bundled manifest or image.
func EnsureInventoryCoreDNS(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory) ([]evidence.Check, error) {
	if len(inventory.Nodes) == 0 {
		return nil, nil
	}
	check := evidence.Check{ID: "cluster-coredns-placement", Category: "k3s", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	fail := func(err error) ([]evidence.Check, error) {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return []evidence.Check{check}, err
	}
	base := []string{"--kubeconfig", kubeconfig, "--namespace", "kube-system"}
	if _, err := run(ctx, "kubectl", append(append([]string{}, base...), "scale", "deployment/coredns", fmt.Sprintf("--replicas=%d", len(inventory.Nodes)))...); err != nil {
		return fail(fmt.Errorf("scale CoreDNS for inventory: %w", err))
	}
	if _, err := run(ctx, "kubectl", append(append([]string{}, base...), "rollout", "status", "deployment/coredns", "--timeout=120s")...); err != nil {
		return fail(fmt.Errorf("wait for all CoreDNS replicas: %w", err))
	}
	out, err := run(ctx, "kubectl", append(append([]string{}, base...), "get", "pods", "-l", "k8s-app=kube-dns", "-o", `jsonpath={range .items[*]}{.spec.nodeName}{" "}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}`)...)
	if err != nil {
		return fail(fmt.Errorf("check CoreDNS placement: %w", err))
	}
	nodes := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == "True" && inventory.HasNode(fields[0]) {
			nodes[fields[0]] = true
		}
	}
	if len(nodes) != len(inventory.Nodes) {
		return fail(fmt.Errorf("CoreDNS has ready pods on %d of %d inventory nodes", len(nodes), len(inventory.Nodes)))
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("CoreDNS has ready pods on all %d inventory nodes", len(nodes))
	return []evidence.Check{check}, nil
}

func WaitCNPGOperator(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory) ([]evidence.Check, error) {
	check := evidence.Check{ID: "cnpg-operator-ready", Category: "chart", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	fail := func(err error) ([]evidence.Check, error) {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		return []evidence.Check{check}, err
	}
	// Available replicas can still refer to the previous revision during an
	// upgrade. Wait for the rollout before accepting the new API routing policy.
	base := []string{"--kubeconfig", kubeconfig, "--namespace", CNPGNamespace}
	if _, err := run(ctx, "kubectl", append(append([]string{}, base...), "rollout", "status", "deployment/"+cnpgOperatorDeployment, "--timeout=120s")...); err != nil {
		return fail(fmt.Errorf("CNPG operator rollout: %w", err))
	}
	out, err := run(ctx, "kubectl", append(append([]string{}, base...), "get", "pods", "-l", "app.kubernetes.io/name=cloudnative-pg,app.kubernetes.io/instance="+CNPGReleaseName, "-o", "json")...)
	if err != nil {
		return fail(fmt.Errorf("CNPG operator pods: %w", err))
	}
	if _, err := verifyCNPGLocalAPIPods(out, inventory, "manager", deploymentconfig.RedundantReplicas(len(inventory.Nodes))); err != nil {
		return fail(err)
	}
	for _, crd := range []string{"clusters", "databases", "imagecatalogs"} {
		if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "wait", "--for=condition=Established", "crd/"+crd+".postgresql.cnpg.io", "--timeout=120s"); err != nil {
			return fail(fmt.Errorf("CNPG API %s not established: %w", crd, err))
		}
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("CNPG has %d ready controllers on distinct inventory servers using their local authenticated API endpoints", deploymentconfig.RedundantReplicas(len(inventory.Nodes)))
	return []evidence.Check{check}, nil
}

// verifyCNPGLocalAPIPods confirms the effective pod revision for both the
// controller lease owner and each PostgreSQL instance manager.
func verifyCNPGLocalAPIPods(raw string, inventory clustertopology.Inventory, containerName string, want int) ([]string, error) {
	var pods struct {
		Items []struct {
			Metadata struct {
				Name              string
				DeletionTimestamp *time.Time
			}
			Spec struct {
				NodeName    string
				HostNetwork bool
				Containers  []struct {
					Name string
					Env  []struct {
						Name, Value string
						ValueFrom   *struct {
							FieldRef *struct{ FieldPath string }
						}
					}
				}
			}
			Status struct {
				HostIP     string
				Conditions []struct{ Type, Status string }
			}
		}
	}
	if err := json.Unmarshal([]byte(raw), &pods); err != nil {
		return nil, fmt.Errorf("decode CNPG pods: %w", err)
	}
	addresses := make(map[string]string, len(inventory.Nodes))
	for _, node := range inventory.Nodes {
		addresses[node.Name] = node.Address
	}
	seen := make(map[string]bool)
	var readyPods []string
	for _, pod := range pods.Items {
		if pod.Metadata.DeletionTimestamp != nil {
			continue
		}
		address, enrolled := addresses[pod.Spec.NodeName]
		if !enrolled || seen[pod.Spec.NodeName] || pod.Status.HostIP != address || pod.Spec.HostNetwork {
			return nil, fmt.Errorf("CNPG pod %s is not on a distinct verified server with the expected local API address", pod.Metadata.Name)
		}
		ready := false
		for _, condition := range pod.Status.Conditions {
			ready = ready || (condition.Type == "Ready" && condition.Status == "True")
		}
		if !ready {
			return nil, fmt.Errorf("CNPG pod %s is not ready", pod.Metadata.Name)
		}
		hostBindings, portBindings := 0, 0
		for _, container := range pod.Spec.Containers {
			if container.Name != containerName {
				continue
			}
			for _, env := range container.Env {
				switch env.Name {
				case "KUBERNETES_SERVICE_HOST":
					if env.Value != "" || env.ValueFrom == nil || env.ValueFrom.FieldRef == nil || env.ValueFrom.FieldRef.FieldPath != "status.hostIP" {
						return nil, fmt.Errorf("CNPG pod %s does not use its host IP for the API", pod.Metadata.Name)
					}
					hostBindings++
				case "KUBERNETES_SERVICE_PORT":
					if env.Value != cnpgLocalAPIPort || env.ValueFrom != nil {
						return nil, fmt.Errorf("CNPG pod %s does not use the server API port", pod.Metadata.Name)
					}
					portBindings++
				}
			}
		}
		if hostBindings != 1 || portBindings != 1 {
			return nil, fmt.Errorf("CNPG pod %s is missing an unambiguous local API binding", pod.Metadata.Name)
		}
		seen[pod.Spec.NodeName] = true
		readyPods = append(readyPods, pod.Metadata.Name)
	}
	if len(seen) != want {
		return nil, fmt.Errorf("CNPG has %d ready %s pods on distinct verified servers, expected %d", len(seen), containerName, want)
	}
	return readyPods, nil
}

func WaitPostgresProvider(ctx context.Context, run cli.Runner, kubeconfig string, resolved Resolved, c *CNPGSelection) (evidence.Check, error) {
	if c == nil {
		return helm.WaitStatefulSetAvailable(ctx, run, kubeconfig, productconfig.InfrastructureNamespace, "platform-postgres", "platform-postgres-ready")
	}
	check := evidence.Check{ID: "platform-postgres-ready", Category: "chart", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	base := []string{"--kubeconfig", kubeconfig, "--namespace", productconfig.InfrastructureNamespace}
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	args := append(append([]string{}, base...), "wait", "--for=condition=Ready", "cluster.postgresql.cnpg.io/"+CNPGClusterName, "--timeout=10m")
	if _, err := run(waitCtx, "kubectl", args...); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, err
	}
	if c.FastRecovery {
		// The primary lease is named after the CNPG Cluster. Wait for the
		// active instance to acquire the revised lease before accepting
		// Ready status that may still refer to the previous pod revision.
		args := append(append([]string{}, base...), "wait", fmt.Sprintf("--for=jsonpath={.spec.leaseDurationSeconds}=%d", cnpgHAPrimaryLeaseSeconds), "lease/"+CNPGClusterName, "--timeout=10m")
		if _, err := run(waitCtx, "kubectl", args...); err != nil {
			check.Status = evidence.StatusFail
			check.Message = "CNPG primary lease has not applied the HA recovery timing: " + err.Error()
			return check, fmt.Errorf("%s", check.Message)
		}
	}
	args = append(append([]string{}, base...), "wait", fmt.Sprintf("--for=jsonpath={.status.readyInstances}=%d", len(c.Inventory.Nodes)), "cluster.postgresql.cnpg.io/"+CNPGClusterName, "--timeout=10m")
	if _, err := run(waitCtx, "kubectl", args...); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, err
	}
	// Wait for every declared database (roles and extensions bind asynchronously).
	var databases []string
	if resolved.GeoEnabled {
		databases = append(databases, "geodata")
	}
	if resolved.ProviderManagementEnabled {
		databases = append(databases, "provider")
	}
	if resolved.OfferingEnabled() {
		databases = append(databases, "offering")
	}
	for _, database := range databases {
		args = append(append([]string{}, base...), "wait", "--for=jsonpath={.status.applied}=true", "database.postgresql.cnpg.io/"+CNPGClusterName+"-"+database, "--timeout=10m")
		if _, err := run(waitCtx, "kubectl", args...); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
	}
	// Applying the Cluster environment can trigger a rolling reconciliation.
	// Observe the current primary and every effective ready pod together;
	// a Ready condition from the previous revision is insufficient.
	if err := waitRecoveryPolicyReady(waitCtx, func(ctx context.Context) error {
		out, err := run(ctx, "kubectl", append(append([]string{}, base...), "get", "cluster.postgresql.cnpg.io/"+CNPGClusterName, "-o", "json")...)
		if err != nil {
			return err
		}
		var cluster struct {
			Spec   struct{ Instances int }
			Status struct {
				ReadyInstances int
				CurrentPrimary string
				Conditions     []struct{ Type, Status string }
			}
		}
		if err := json.Unmarshal([]byte(out), &cluster); err != nil {
			return err
		}
		want := len(c.Inventory.Nodes)
		clusterReady := false
		for _, condition := range cluster.Status.Conditions {
			clusterReady = clusterReady || (condition.Type == "Ready" && condition.Status == "True")
		}
		if !clusterReady || cluster.Spec.Instances != want || cluster.Status.ReadyInstances != want || cluster.Status.CurrentPrimary == "" {
			return fmt.Errorf("CNPG instance count or primary does not match the validated inventory")
		}
		out, err = run(ctx, "kubectl", append(append([]string{}, base...), "get", "pods", "-l", "cnpg.io/cluster="+CNPGClusterName+",cnpg.io/podRole=instance", "-o", "json")...)
		if err != nil {
			return err
		}
		readyPods, err := verifyCNPGLocalAPIPods(out, c.Inventory, "postgres", want)
		if err != nil {
			return err
		}
		if !slices.Contains(readyPods, cluster.Status.CurrentPrimary) {
			return fmt.Errorf("CNPG current primary is not among the verified ready instances")
		}
		if c.FastRecovery {
			// A Ready condition can precede the configuration reload. Check
			// the running PostgreSQL setting on each effective instance.
			for _, pod := range readyPods {
				args := append(append([]string{}, base...), "exec", pod, "-c", "postgres", "--",
					"env", "PGHOST=/controller/run", "psql", "-U", "postgres", "-d", "postgres", "-qAt", "-c", "SHOW wal_retrieve_retry_interval")
				out, err := run(ctx, "kubectl", args...)
				if err != nil {
					return fmt.Errorf("read WAL retry interval on %s: %w", pod, err)
				}
				if got := strings.TrimSpace(out); got != cnpgHAWALRetrieveRetryInterval {
					return fmt.Errorf("CNPG instance %s WAL retry interval is %q, expected %s", pod, got, cnpgHAWALRetrieveRetryInterval)
				}
			}
		}
		return nil
	}); err != nil {
		check.Status = evidence.StatusFail
		check.Message = fmt.Sprintf("CNPG instance recovery policy: %v", err)
		return check, fmt.Errorf("%s", check.Message)
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("CNPG has %d ready instances using their local authenticated API endpoints on distinct inventory nodes and a ready primary", len(c.Inventory.Nodes))
	return check, nil
}

func (c *CNPGSelection) PostgresReference() string {
	if c == nil {
		return ""
	}
	return c.Image
}

func (c *CNPGSelection) OperatorReference() string {
	if c == nil {
		return ""
	}
	return c.OperatorImage
}

// verifyInventoryHostAgents checks every adapter against its enrolled host.
// A healthy adapter on a different host cannot satisfy this gate.
func verifyInventoryHostAgents(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory, enabled bool) ([]evidence.Check, error) {
	if !enabled || len(inventory.Nodes) == 0 {
		return nil, nil
	}
	var checks []evidence.Check
	for _, node := range inventory.Nodes {
		name := "host-agent"
		if node.Name != inventory.BootstrapNode {
			sum := sha256.Sum256([]byte(node.Name))
			name = fmt.Sprintf("host-agent-%x", sum[:6])
		}
		check := evidence.Check{ID: name + "-node-placement", Category: "chart", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
		verify := func() error {
			base := []string{"--kubeconfig", kubeconfig, "--namespace", productconfig.ControlPlaneAppsNamespace}
			if _, err := run(ctx, "kubectl", append(base, "rollout", "status", "deployment/"+name, "--timeout=120s")...); err != nil {
				return err
			}
			actual, err := run(ctx, "kubectl", append(base, "get", "pods", "-l", "app.kubernetes.io/name="+name, "-o", "json")...)
			if err != nil {
				return err
			}
			var pods struct {
				Items []struct {
					Metadata struct{ DeletionTimestamp *string }
					Spec     struct{ NodeName string }
					Status   struct {
						Conditions []struct{ Type, Status string }
					}
				}
			}
			if err := json.Unmarshal([]byte(actual), &pods); err != nil {
				return err
			}
			count := 0
			for _, pod := range pods.Items {
				if pod.Metadata.DeletionTimestamp != nil {
					continue
				}
				for _, condition := range pod.Status.Conditions {
					if condition.Type == "Ready" && condition.Status == "True" {
						if pod.Spec.NodeName != node.Name {
							return fmt.Errorf("%s is ready on %s, expected %s", name, pod.Spec.NodeName, node.Name)
						}
						count++
					}
				}
			}
			if count != 1 {
				return fmt.Errorf("%s requires one ready adapter on %s, got %d", name, node.Name, count)
			}
			actual, err = run(ctx, "kubectl", append(base, "get", "service", name, "-o", "json")...)
			if err != nil {
				return err
			}
			var service struct {
				Spec struct{ Selector map[string]string }
			}
			if err := json.Unmarshal([]byte(actual), &service); err != nil {
				return err
			}
			if service.Spec.Selector["app.kubernetes.io/name"] != name {
				return fmt.Errorf("%s service does not select its node-specific adapter", name)
			}
			return nil
		}
		if err := verify(); err != nil {
			check.Status, check.Message = evidence.StatusFail, err.Error()
			return append(checks, check), err
		}
		check.Status, check.Message = evidence.StatusPass, "host adapter and service ready on "+node.Name
		checks = append(checks, check)
	}
	return checks, nil
}
