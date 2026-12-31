package helm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
)

// traefikTransferTimeout is the entrypoint responding timeout for large
// /api/v1/files uploads and downloads (appliance bundles). Keep aligned with
// control-plane FilesTransferTimeout / WriteTimeout (30m).
const traefikTransferTimeout = "30m"

const traefikHelmChartConfigPrefix = `apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: traefik
  namespace: kube-system
spec:
  valuesContent: |-
    # UI/host-agent live in ace-apps while the main IngressRoute stays with
    # controlplane in ace-control. Traefik must resolve cross-namespace Service
    # references on that IngressRoute.
    providers:
      kubernetesCRD:
        allowCrossNamespace: true
    # Both bundled chart generations support additionalArguments. Their default
    # web entrypoint has no redirect; TLS policy lives in the application chart.
    additionalArguments:
      # Bound connection establishment to a failed backend without changing
      # response/transfer timeouts or retrying potentially committed writes.
      - "--serversTransport.forwardingTimeouts.dialTimeout=%s"
      - "--entrypoints.web.transport.respondingTimeouts.readTimeout=` + traefikTransferTimeout + `"
      - "--entrypoints.web.transport.respondingTimeouts.writeTimeout=` + traefikTransferTimeout + `"
      - "--entrypoints.web.transport.respondingTimeouts.idleTimeout=` + traefikTransferTimeout + `"
      - "--entrypoints.websecure.transport.respondingTimeouts.readTimeout=` + traefikTransferTimeout + `"
      - "--entrypoints.websecure.transport.respondingTimeouts.writeTimeout=` + traefikTransferTimeout + `"
      - "--entrypoints.websecure.transport.respondingTimeouts.idleTimeout=` + traefikTransferTimeout + `"
`

// TraefikPlacement is populated from the independently verified server inventory.
// A singleton retains the bootstrap-node placement used by existing installs.
type TraefikPlacement struct {
	BootstrapNode   string
	Nodes           []string
	Replicas        int
	VerifySingleton bool
}

func traefikHelmChartConfigManifest(placement TraefikPlacement) string {
	dialTimeout := "3s"
	if len(placement.Nodes) > 1 {
		// Leave time for a replicated read to retry a reachable backend even
		// when a failed node remains in the endpoint inventory.
		dialTimeout = "750ms"
	}
	manifest := fmt.Sprintf(traefikHelmChartConfigPrefix, dialTimeout)
	count := placement.Replicas
	if count == 0 {
		count = 1
	}
	// With complete ingress placement, a healthy node can serve its own
	// LAN/EC2 ingress without traversing another node. Sparse placement
	// retains cluster routing for direct addresses on nodes without ingress.
	trafficPolicy := "Cluster"
	if count == len(placement.Nodes) {
		trafficPolicy = "Local"
	}
	manifest += fmt.Sprintf("    service:\n      spec:\n        externalTrafficPolicy: %s\n        internalTrafficPolicy: %s\n    deployment:\n      replicas: %d\n", trafficPolicy, trafficPolicy, count)
	if count == 1 {
		if name := strings.TrimSpace(placement.BootstrapNode); name != "" {
			manifest += "    nodeSelector:\n      kubernetes.io/hostname: " + name + "\n"
		}
		manifest += "    affinity: {}\n    podDisruptionBudget:\n      enabled: false\n    updateStrategy:\n      type: RollingUpdate\n      rollingUpdate:\n        maxSurge: 1\n        maxUnavailable: 0\n"
		return manifest
	}
	nodes, _ := json.Marshal(placement.Nodes)
	// Only eligible servers may host Traefik. A rolling update must release
	// one placement slot before creating the replacement at full capacity.
	manifest += fmt.Sprintf(`    nodeSelector: {}
    affinity:
      nodeAffinity:
        requiredDuringSchedulingIgnoredDuringExecution:
          nodeSelectorTerms:
            - matchExpressions:
                - key: kubernetes.io/hostname
                  operator: In
                  values: %s
      podAntiAffinity:
        requiredDuringSchedulingIgnoredDuringExecution:
          - topologyKey: kubernetes.io/hostname
            labelSelector:
              matchLabels:
                app.kubernetes.io/name: traefik
    updateStrategy:
      type: RollingUpdate
      rollingUpdate:
        maxSurge: 0
        maxUnavailable: 1
    podDisruptionBudget:
      enabled: true
      maxUnavailable: 1
`, nodes)
	return manifest
}

// EnsureTraefikTransferTimeouts applies a HelmChartConfig so K3s Traefik does
// not cut multi-GB /api/v1/files transfers with default entrypoint timeouts
// (client often sees curl HTTP/2 PROTOCOL_ERROR / 502) and can route
// IngressRoutes to Services outside the IngressRoute namespace (ui-server in
// ace-apps while the route lives in ace-control). When plaintextHTTP is true,
// Traefik must not redirect the web entrypoint away from application routes.
func EnsureTraefikTransferTimeouts(ctx context.Context, run cli.Runner, kubeconfig string, plaintextHTTP bool, placement TraefikPlacement) (evidence.Check, error) {
	check := evidence.Check{
		ID:              "traefik-transfer-timeouts",
		Category:        "k3s",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
	if run == nil {
		check.Status = evidence.StatusFail
		check.Message = "kubectl runner is nil"
		return check, fmt.Errorf("helm: traefik transfer timeouts: runner is nil")
	}

	tmp, err := os.CreateTemp("", "zon-traefik-timeouts-*.yaml")
	if err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: traefik transfer timeouts: create temp: %w", err)
	}
	path := tmp.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := tmp.WriteString(traefikHelmChartConfigManifest(placement)); err != nil {
		_ = tmp.Close()
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: traefik transfer timeouts: write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: traefik transfer timeouts: close temp: %w", err)
	}

	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", path); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: apply traefik transfer timeouts: %w", err)
	}
	if placement.Replicas > 1 || placement.VerifySingleton {
		if err := waitTraefikPlacement(ctx, run, kubeconfig, placement); err != nil {
			check.Status, check.Message = evidence.StatusFail, err.Error()
			return check, err
		}
	}
	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("traefik entrypoint respondingTimeouts set to %s; allowCrossNamespace enabled", traefikTransferTimeout)
	if plaintextHTTP {
		check.Message += "; web entrypoint plaintext HTTP enabled"
	}
	if placement.Replicas > 1 {
		check.Message += fmt.Sprintf("; %d ready Traefik replicas and ServiceLB on %d enrolled servers", placement.Replicas, len(placement.Nodes))
	}
	return check, nil
}

// VerifyTraefikPlacement observes the installed ingress policy without modifying it.
func VerifyTraefikPlacement(ctx context.Context, run cli.Runner, kubeconfig string, placement TraefikPlacement) (evidence.Check, error) {
	check := evidence.Check{ID: "traefik-replica-placement", Category: "k3s", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	if err := waitTraefikPlacement(ctx, run, kubeconfig, placement); err != nil {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		return check, err
	}
	check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("%d ready Traefik replicas on distinct enrolled servers; ServiceLB ready on all %d servers", placement.Replicas, len(placement.Nodes))
	return check, nil
}

func waitTraefikPlacement(ctx context.Context, run cli.Runner, kubeconfig string, placement TraefikPlacement) error {
	if placement.Replicas < 1 || placement.Replicas > len(placement.Nodes) {
		return fmt.Errorf("invalid replicated Traefik placement")
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var lastErr error
	for {
		lastErr = checkTraefikPlacement(waitCtx, run, kubeconfig, placement)
		if lastErr == nil {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("Traefik placement did not converge: %w", lastErr)
		case <-time.After(time.Second):
		}
	}
}

func checkTraefikPlacement(ctx context.Context, run cli.Runner, kubeconfig string, placement TraefikPlacement) error {
	base := []string{"--kubeconfig", kubeconfig, "-n", "kube-system"}
	out, err := run(ctx, "kubectl", append(base, "get", "deployment", "traefik", "-o", "json")...)
	if err != nil {
		return err
	}
	var deployment struct {
		Metadata struct{ Generation int64 }
		Spec     struct {
			Replicas int
			Template struct {
				Spec struct {
					NodeSelector map[string]string
					Affinity     struct {
						NodeAffinity    map[string]any
						PodAntiAffinity map[string]any
					}
				}
			}
		}
		Status struct {
			ObservedGeneration                                int64
			UpdatedReplicas, ReadyReplicas, AvailableReplicas int
		}
	}
	if err := json.Unmarshal([]byte(out), &deployment); err != nil {
		return err
	}
	spec := deployment.Spec.Template.Spec
	if deployment.Spec.Replicas != placement.Replicas || deployment.Metadata.Generation != deployment.Status.ObservedGeneration ||
		deployment.Status.UpdatedReplicas != placement.Replicas || deployment.Status.ReadyReplicas != placement.Replicas ||
		deployment.Status.AvailableReplicas != placement.Replicas {
		return fmt.Errorf("Traefik deployment has not reconciled the requested replica policy")
	}
	if placement.Replicas == 1 && spec.NodeSelector["kubernetes.io/hostname"] != placement.BootstrapNode {
		return fmt.Errorf("Traefik singleton has not reconciled its bootstrap placement")
	}
	if placement.Replicas > 1 && (spec.NodeSelector["kubernetes.io/hostname"] != "" || spec.Affinity.NodeAffinity["requiredDuringSchedulingIgnoredDuringExecution"] == nil || spec.Affinity.PodAntiAffinity["requiredDuringSchedulingIgnoredDuringExecution"] == nil) {
		return fmt.Errorf("Traefik replica affinity has not reconciled")
	}
	allowed := map[string]bool{}
	for _, node := range placement.Nodes {
		allowed[node] = true
	}
	for _, workload := range []struct {
		selector string
		replicas int
	}{
		{"app.kubernetes.io/name=traefik", placement.Replicas},
		{"svccontroller.k3s.cattle.io/svcname=traefik", len(placement.Nodes)},
	} {
		output, err := run(ctx, "kubectl", append(base, "get", "pods", "-l", workload.selector, "-o", "json")...)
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
		if err := json.Unmarshal([]byte(output), &pods); err != nil {
			return err
		}
		ready := map[string]bool{}
		for _, pod := range pods.Items {
			if pod.Metadata.DeletionTimestamp != nil {
				continue
			}
			for _, condition := range pod.Status.Conditions {
				if condition.Type == "Ready" && condition.Status == "True" {
					if !allowed[pod.Spec.NodeName] || ready[pod.Spec.NodeName] {
						return fmt.Errorf("%s ready pods are not on distinct enrolled servers", workload.selector)
					}
					ready[pod.Spec.NodeName] = true
				}
			}
		}
		if len(ready) != workload.replicas {
			return fmt.Errorf("%s has %d ready placements, expected %d", workload.selector, len(ready), workload.replicas)
		}
	}
	return nil
}
