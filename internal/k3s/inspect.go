package k3s

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
)

// systemNamespaces are never treated as foreign workloads: they belong
// to K3s itself, not to any workload owner.
var systemNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"traefik":         true,
}

// platformNamespaces are product-owned namespaces that install places
// alongside the control-plane ChartNamespace (default ace-control). The
// apps package (ui, host-agent, automation-runtime) lives in ace-apps;
// message broker also uses ace-control; registry/DNS/inference
// each have fixed names.
var platformNamespaces = map[string]bool{
	"ace-apps":    true,
	"ace-control": true,
	"artifacts":   true,
	"dns":         true,
	"inference":   true,
	"ace-app-geo": true,
	// Retain the former Geo namespace as appliance-owned for read-only
	// adoption inspection. The chart migration guard prevents deleting it.
	"geo":   true,
	"video": true,
}

// InspectCluster queries an already-active K3s cluster via kubectl for
// node health and any foreign (non-system, non-Zon) workload
// namespaces. It never mutates the cluster — this is read-only
// diagnostic input to DecideOwnership. ownedNamespace is the platform's
// controlplane namespace (e.g. "ace-control"); other product namespaces
// listed in platformNamespaces are also excluded from the foreign result.
// stagedNamespaces may be supplied by the verified staged finalizer.
func InspectCluster(ctx context.Context, run cli.Runner, kubeconfig, ownedNamespace string, stagedNamespaces ...string) (healthy bool, foreignNamespaces []string, err error) {
	nodesOut, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "nodes", "--no-headers")
	if err != nil {
		return false, nil, fmt.Errorf("k3s: inspect cluster nodes: %w", err)
	}
	healthy = allNodesReady(nodesOut)

	podsOut, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "pods", "--all-namespaces",
		"-o", `jsonpath={range .items[*]}{.metadata.namespace}{"\n"}{end}`)
	if err != nil {
		return healthy, nil, fmt.Errorf("k3s: inspect cluster workloads: %w", err)
	}
	foreignNamespaces = foreignNamespacesFrom(podsOut, ownedNamespace, stagedNamespaces...)

	return healthy, foreignNamespaces, nil
}

// allNodesReady parses `kubectl get nodes --no-headers` output (columns:
// NAME STATUS ROLES AGE VERSION) and requires at least one node, all
// reporting STATUS "Ready".
func allNodesReady(output string) bool {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return false
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != "Ready" {
			return false
		}
	}
	return true
}

// IngressRouteExists reports whether at least one Traefik IngressRoute
// object exists in namespace. A false result with a nil error is exactly
// the "chart says healthy but nothing routes traffic here" gap this
// check exists to catch.
//
// Query ingressroutes.traefik.io explicitly. K3s Traefik also registers the
// legacy short name ingressroute → traefik.containo.us, which is empty when
// the chart creates traefik.io/v1alpha1 routes and would falsely fail status.
func IngressRouteExists(ctx context.Context, run cli.Runner, kubeconfig, namespace string) (bool, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "get", "ingressroutes.traefik.io",
		"-o", `jsonpath={.items[*].metadata.name}`)
	if err != nil {
		return false, fmt.Errorf("k3s: list ingressroutes: %w", err)
	}
	return strings.TrimSpace(out) != "", nil
}

func foreignNamespacesFrom(output, ownedNamespace string, stagedNamespaces ...string) []string {
	seen := map[string]bool{}
	for _, ns := range strings.Fields(output) {
		if ns == "" || systemNamespaces[ns] || platformNamespaces[ns] || ns == ownedNamespace || slices.Contains(stagedNamespaces, ns) {
			continue
		}
		seen[ns] = true
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}
