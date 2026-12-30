package helm

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
)

const (
	clusterReadyTimeout      = 2 * time.Minute
	clusterReadyPollInterval = 2 * time.Second
)

// EnsureClusterBaseline waits for the local K3s control plane and the
// bundle-declared chart dependencies to become usable before Helm apply.
// This avoids racing a freshly started K3s instance where containerd is
// up but the API server, node readiness, or storage provisioner are not
// yet ready for workload rollout.
func EnsureClusterBaseline(ctx context.Context, run cli.Runner, kubeconfig, valuesPath string) ([]evidence.Check, error) {
	values, err := loadChartValues(valuesPath)
	if err != nil {
		return nil, err
	}

	var checks []evidence.Check

	nodeCheck, err := waitNodesReady(ctx, run, kubeconfig)
	checks = append(checks, nodeCheck)
	if err != nil {
		return checks, err
	}

	// CoreDNS Ready is the practical signal that kube-proxy / CNI service
	// routing works after a K3s (re)start. Without this, a split-brain
	// leftover shim set can leave ClusterIP unreachable while the node
	// still reports Ready and helm --wait later times out on PVCs.
	corednsCheck, err := WaitDeploymentAvailable(ctx, run, kubeconfig, "kube-system", "coredns", "k3s-coredns-ready")
	checks = append(checks, corednsCheck)
	if err != nil {
		return checks, err
	}

	if values.Persistence.Enabled && values.Persistence.StorageClassName != "" {
		storageCheck, err := waitStorageClassReady(ctx, run, kubeconfig, values.Persistence.StorageClassName)
		checks = append(checks, storageCheck)
		if err != nil {
			return checks, err
		}
		if values.Persistence.StorageClassName == "local-path" {
			provisionerCheck, err := WaitDeploymentAvailable(ctx, run, kubeconfig, "kube-system", "local-path-provisioner", "k3s-local-path-provisioner-ready")
			checks = append(checks, provisionerCheck)
			if err != nil {
				return checks, err
			}
		}
	}

	return checks, nil
}

func waitNodesReady(ctx context.Context, run cli.Runner, kubeconfig string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              "k3s-cluster-nodes-ready",
		Category:        "k3s",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	deadline := time.Now().Add(clusterReadyTimeout)
	var lastState string
	for {
		out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "nodes", "--no-headers")
		if err == nil {
			if ready, state := nodesReady(strings.TrimSpace(out)); ready {
				check.Status = evidence.StatusPass
				check.Message = state
				return check, nil
			} else if state != "" {
				lastState = state
			}
		} else if !isTransientKubeError(err) {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, fmt.Errorf("helm: wait for ready cluster nodes: %w", err)
		} else {
			lastState = err.Error()
		}

		if time.Now().After(deadline) {
			if lastState == "" {
				lastState = "cluster nodes did not become Ready before timeout"
			}
			check.Status = evidence.StatusFail
			check.Message = lastState
			return check, fmt.Errorf("helm: wait for ready cluster nodes: %s", lastState)
		}
		if err := waitClusterRetry(ctx); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
	}
}

func nodesReady(out string) (bool, string) {
	lines := strings.Split(out, "\n")
	readyNames := make([]string, 0, len(lines))
	pendingStates := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			pendingStates = append(pendingStates, line)
			continue
		}
		name := fields[0]
		status := fields[1]
		if strings.HasPrefix(status, "Ready") {
			readyNames = append(readyNames, name)
			continue
		}
		pendingStates = append(pendingStates, fmt.Sprintf("%s=%s", name, status))
	}
	if len(readyNames) == 0 && len(pendingStates) == 0 {
		return false, "cluster API is reachable but no nodes are registered yet"
	}
	if len(pendingStates) > 0 {
		return false, "waiting for Ready nodes: " + strings.Join(pendingStates, ", ")
	}
	return true, fmt.Sprintf("cluster nodes are Ready: %s", strings.Join(readyNames, ", "))
}

func waitStorageClassReady(ctx context.Context, run cli.Runner, kubeconfig, storageClass string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              "k3s-storage-class-" + evidence.SanitizeIDSegment(storageClass),
		Category:        "storage",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	deadline := time.Now().Add(clusterReadyTimeout)
	var lastState string
	for {
		out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "storageclass", storageClass, "-o", "name")
		if err == nil {
			name := strings.TrimSpace(out)
			if name == "" {
				name = storageClass
			}
			check.Status = evidence.StatusPass
			check.Message = fmt.Sprintf("storage class %s is available", name)
			return check, nil
		}
		if !namespaceNotFound(err) && !isTransientKubeError(err) {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, fmt.Errorf("helm: wait for storage class %s: %w", storageClass, err)
		}
		lastState = err.Error()
		if time.Now().After(deadline) {
			check.Status = evidence.StatusFail
			check.Message = lastState
			return check, fmt.Errorf("helm: wait for storage class %s: %s", storageClass, lastState)
		}
		if err := waitClusterRetry(ctx); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
	}
}

// WaitDeploymentAvailable polls until the named Deployment has its desired
// available replicas. Used for K3s baseline components and appliance-dns so
// later steps (for example management Wi-Fi AP) see host :53 already owned.
func WaitDeploymentAvailable(ctx context.Context, run cli.Runner, kubeconfig, namespace, deployment, checkID string) (evidence.Check, error) {
	return waitDeploymentAvailable(ctx, run, kubeconfig, namespace, deployment, checkID)
}

// RestartDeployment explicitly rolls a workload after an application-only
// refresh. Helm may see identical tag-based control-plane values even when
// the signed bundle was intentionally re-applied, so the refresh must not
// depend on a chart diff to restart the deployment.
func RestartDeployment(ctx context.Context, run cli.Runner, kubeconfig, namespace, deployment, checkID string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              checkID,
		Category:        "chart",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "rollout", "restart", "deployment/"+deployment); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: restart deployment %s/%s: %w", namespace, deployment, err)
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("restarted %s/%s", namespace, deployment)
	return check, nil
}

// RestartDeployments explicitly rolls every application Deployment in a
// namespace after an application-only refresh. Application releases can add
// optional workloads over time, so restarting the namespace as a set keeps
// the refresh contract complete without hardcoding individual services.
func RestartDeployments(ctx context.Context, run cli.Runner, kubeconfig, namespace, checkID string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              checkID,
		Category:        "chart",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "deployment", "-o", "name")
	if err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: list application deployments in %s: %w", namespace, err)
	}
	deployments := strings.Fields(out)
	for _, deployment := range deployments {
		deploymentName := deployment
		if slash := strings.LastIndexByte(deploymentName, '/'); slash >= 0 {
			deploymentName = deploymentName[slash+1:]
		}
		if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "rollout", "restart", "deployment/"+deploymentName); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, fmt.Errorf("helm: restart application deployment %s/%s: %w", namespace, deploymentName, err)
		}
	}
	for _, deployment := range deployments {
		deploymentName := deployment
		if slash := strings.LastIndexByte(deploymentName, '/'); slash >= 0 {
			deploymentName = deploymentName[slash+1:]
		}
		ready, err := waitDeploymentAvailable(ctx, run, kubeconfig, namespace, deploymentName, checkID+"-"+evidence.SanitizeIDSegment(deploymentName)+"-ready")
		if err != nil {
			check.Status = evidence.StatusFail
			check.Message = ready.Message
			return check, fmt.Errorf("helm: wait for restarted application deployment %s/%s: %w", namespace, deploymentName, err)
		}
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("restarted and waited for %d application deployment(s) in %s", len(deployments), namespace)
	return check, nil
}

// WaitStatefulSetAvailable polls until the named StatefulSet has at least one
// ready replica.
func WaitStatefulSetAvailable(ctx context.Context, run cli.Runner, kubeconfig, namespace, statefulSet, checkID string) (evidence.Check, error) {
	return WaitStatefulSetReplicas(ctx, run, kubeconfig, namespace, statefulSet, checkID, 1)
}

func WaitStatefulSetReplicas(ctx context.Context, run cli.Runner, kubeconfig, namespace, statefulSet, checkID string, minimum int) (evidence.Check, error) {
	check := evidence.Check{
		ID:              checkID,
		Category:        "k3s",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	deadline := time.Now().Add(clusterReadyTimeout)
	var lastState string
	for {
		out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "statefulset", statefulSet, "-o", "jsonpath={.status.readyReplicas}")
		if err == nil {
			value := strings.TrimSpace(out)
			if value == "" {
				lastState = fmt.Sprintf("%s/%s statefulset exists but has no ready replicas yet", namespace, statefulSet)
			} else if replicas, convErr := strconv.Atoi(value); convErr == nil && replicas >= minimum {
				check.Status = evidence.StatusPass
				check.Message = fmt.Sprintf("%s/%s is ready with %d replica(s)", namespace, statefulSet, replicas)
				return check, nil
			} else {
				lastState = fmt.Sprintf("%s/%s has %q ready replicas", namespace, statefulSet, value)
			}
		} else if !namespaceNotFound(err) && !isTransientKubeError(err) {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, fmt.Errorf("helm: wait for %s/%s: %w", namespace, statefulSet, err)
		} else {
			lastState = err.Error()
		}

		if time.Now().After(deadline) {
			snapshot := collectWaitFailureSnapshot(ctx, run, kubeconfig, namespace, "statefulset", statefulSet)
			if snapshot != "" {
				lastState = lastState + "\n" + snapshot
			}
			check.Status = evidence.StatusFail
			check.Message = lastState
			return check, fmt.Errorf("helm: wait for %s/%s: %s", namespace, statefulSet, lastState)
		}
		if err := waitClusterRetry(ctx); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
	}
}

func waitDeploymentAvailable(ctx context.Context, run cli.Runner, kubeconfig, namespace, deployment, checkID string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              checkID,
		Category:        "k3s",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	deadline := time.Now().Add(clusterReadyTimeout)
	var lastState string
	for {
		out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "deployment", deployment, "-o", `jsonpath={.spec.replicas}{" "}{.status.availableReplicas}`)
		if err == nil {
			counts := strings.Fields(out)
			if len(counts) == 2 {
				desired, desiredErr := strconv.Atoi(counts[0])
				available, availableErr := strconv.Atoi(counts[1])
				if desiredErr == nil && availableErr == nil && desired > 0 && available >= desired {
					check.Status = evidence.StatusPass
					check.Message = fmt.Sprintf("%s/%s is available with %d/%d desired replica(s)", namespace, deployment, available, desired)
					return check, nil
				}
			}
			lastState = fmt.Sprintf("%s/%s desired and available replicas: %q", namespace, deployment, strings.TrimSpace(out))
		} else if !namespaceNotFound(err) && !isTransientKubeError(err) {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, fmt.Errorf("helm: wait for %s/%s: %w", namespace, deployment, err)
		} else {
			lastState = err.Error()
		}

		if time.Now().After(deadline) {
			snapshot := collectWaitFailureSnapshot(ctx, run, kubeconfig, namespace, "deployment", deployment)
			if snapshot != "" {
				lastState = lastState + "\n" + snapshot
			}
			check.Status = evidence.StatusFail
			check.Message = lastState
			return check, fmt.Errorf("helm: wait for %s/%s: %s", namespace, deployment, lastState)
		}
		if err := waitClusterRetry(ctx); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return check, err
		}
	}
}

func collectWaitFailureSnapshot(ctx context.Context, run cli.Runner, kubeconfig, namespace, kind, name string) string {
	type snap struct {
		label string
		args  []string
	}
	snaps := []snap{
		{
			label: "pods/pvc",
			args:  []string{"--kubeconfig", kubeconfig, "--namespace", namespace, "get", "pods,pvc", "-o", "wide"},
		},
		{
			// The current container can still be waiting in a restart backoff;
			// put the prior instance first so its startup failure survives the
			// bounded snapshot even when describe output is large.
			label: "workload previous logs",
			args: []string{
				"--kubeconfig", kubeconfig, "--namespace", namespace,
				"logs", "--previous", "--all-containers=true", "--tail=200",
				"-l", "app.kubernetes.io/name=" + name,
			},
		},
		{
			label: "workload logs",
			args: []string{
				"--kubeconfig", kubeconfig, "--namespace", namespace,
				"logs", "--all-containers=true", "--tail=200",
				"-l", "app.kubernetes.io/name=" + name,
			},
		},
		{
			label: kind,
			args:  []string{"--kubeconfig", kubeconfig, "--namespace", namespace, "describe", kind, name},
		},
		{
			label: "events",
			args:  []string{"--kubeconfig", kubeconfig, "--namespace", namespace, "get", "events", "--sort-by=.lastTimestamp"},
		},
	}
	var parts []string
	for _, s := range snaps {
		out, err := run(ctx, "kubectl", s.args...)
		msg := strings.TrimSpace(out)
		if err != nil {
			if msg == "" {
				msg = err.Error()
			} else {
				msg = fmt.Sprintf("%s\n%s", msg, err)
			}
		}
		if msg == "" {
			msg = "no output"
		}
		parts = append(parts, fmt.Sprintf("--- %s ---\n%s", s.label, msg))
	}
	return truncateDiagnostic(strings.Join(parts, "\n"))
}

func waitClusterRetry(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("helm: waiting for cluster readiness: %w", ctx.Err())
	case <-time.After(clusterReadyPollInterval):
		return nil
	}
}
