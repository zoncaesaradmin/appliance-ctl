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

const lanVIPName = "zon-ingress-vip"
const lanVIPClass = "zonited.com/lan-ingress"

type LANIngressVIP struct {
	Address, Interface, ImageReference string
	Nodes                              []string
}

// EnsureLANIngressVIP manages a separate LoadBalancer Service for a reserved
// LAN address. K3s's existing ServiceLB continues to expose each node, while
// the class-scoped kube-vip controller advertises only the additional Service.
func EnsureLANIngressVIP(ctx context.Context, run cli.Runner, kubeconfig string, vip LANIngressVIP) (evidence.Check, error) {
	check := evidence.Check{ID: "lan-ingress-vip", Category: "k3s", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true}
	fail := func(err error) (evidence.Check, error) {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		return check, err
	}
	base := []string{"--kubeconfig", kubeconfig, "-n", "kube-system"}
	if vip.Address == "" {
		// Only reconcile resources created by this provider. This also
		// retires a partially applied VIP when a failed install is retried
		// with the singleton/default policy.
		owned := "app.kubernetes.io/name=" + lanVIPName + ",app.kubernetes.io/managed-by=zonctl"
		output, err := run(ctx, "kubectl", append(base, "get", "service,daemonset,serviceaccount,clusterrolebinding,clusterrole", "-l", owned, "-o", "name")...)
		if err != nil {
			return fail(err)
		}
		if strings.Contains(output, "/"+lanVIPName) {
			for _, kind := range []string{"service", "daemonset", "clusterrolebinding", "clusterrole", "serviceaccount"} {
				if _, err := run(ctx, "kubectl", append(base, "delete", kind, "-l", owned, "--ignore-not-found")...); err != nil {
					return fail(err)
				}
			}
		}
		check.Status, check.Message = evidence.StatusPass, "LAN VIP is not selected"
		return check, nil
	}
	if vip.ImageReference == "" || len(vip.Nodes) == 0 {
		return fail(fmt.Errorf("LAN VIP requires a verified image and server inventory"))
	}
	// Refuse to take over unrelated resources using the reserved name.
	existing, err := run(ctx, "kubectl", append(base, "get",
		"service/"+lanVIPName, "daemonset/"+lanVIPName, "serviceaccount/"+lanVIPName,
		"clusterrole/"+lanVIPName, "clusterrolebinding/"+lanVIPName, "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return fail(err)
	}
	var resources struct {
		Items []struct {
			Metadata struct{ Labels map[string]string }
		}
	}
	if err := json.Unmarshal([]byte(existing), &resources); err != nil {
		return fail(err)
	}
	for _, resource := range resources.Items {
		if resource.Metadata.Labels["app.kubernetes.io/managed-by"] != "zonctl" ||
			resource.Metadata.Labels["app.kubernetes.io/name"] != lanVIPName {
			return fail(fmt.Errorf("LAN VIP resource name is already in use"))
		}
	}
	// Read the actual signed K3s add-on's Service selectors/target ports. This
	// avoids repeating the upstream chart's labels or container-port defaults.
	output, err := run(ctx, "kubectl", append(base, "get", "service", "traefik", "-o", "json")...)
	if err != nil {
		return fail(err)
	}
	var traefik struct {
		Spec struct {
			Selector    map[string]string
			ExternalIPs []string
			Ports       []struct {
				Name, Protocol string
				Port           int
				TargetPort     any
			}
		}
	}
	if err := json.Unmarshal([]byte(output), &traefik); err != nil {
		return fail(err)
	}
	for _, ip := range traefik.Spec.ExternalIPs {
		if ip == vip.Address {
			return fail(fmt.Errorf("LAN VIP address already belongs to Traefik externalIPs"))
		}
	}
	var ports []map[string]any
	for _, port := range traefik.Spec.Ports {
		if port.Port == 80 || port.Port == 443 {
			ports = append(ports, map[string]any{"name": port.Name, "protocol": port.Protocol, "port": port.Port, "targetPort": port.TargetPort})
		}
	}
	if len(ports) != 2 || len(traefik.Spec.Selector) == 0 {
		return fail(fmt.Errorf("cannot resolve the existing Traefik HTTP and HTTPS Service ports"))
	}
	manifest, err := renderLANIngressVIP(vip, traefik.Spec.Selector, ports)
	if err != nil {
		return fail(err)
	}
	file, err := os.CreateTemp("", "zon-lan-vip-*.json")
	if err != nil {
		return fail(err)
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(manifest); err != nil {
		file.Close()
		return fail(err)
	}
	if err = file.Close(); err != nil {
		return fail(err)
	}
	if _, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", file.Name()); err != nil {
		return fail(err)
	}
	if _, err = run(ctx, "kubectl", append(base, "rollout", "status", "daemonset/"+lanVIPName, "--timeout=180s")...); err != nil {
		return fail(err)
	}
	if err := VerifyLANIngressVIP(ctx, run, kubeconfig, vip); err != nil {
		return fail(err)
	}
	check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("LAN VIP %s configured on the dedicated ingress Service", vip.Address)
	return check, nil
}

func renderLANIngressVIP(vip LANIngressVIP, selector map[string]string, ports []map[string]any) ([]byte, error) {
	labels := map[string]string{"app.kubernetes.io/name": lanVIPName, "app.kubernetes.io/managed-by": "zonctl"}
	metadata := func(namespaced bool) map[string]any {
		result := map[string]any{"name": lanVIPName, "labels": labels}
		if namespaced {
			result["namespace"] = "kube-system"
		}
		return result
	}
	env := []map[string]any{
		{"name": "vip_arp", "value": "true"},
		{"name": "cp_enable", "value": "false"},
		{"name": "svc_enable", "value": "true"},
		{"name": "svc_namespace", "value": "kube-system"},
		{"name": "vip_leaderelection", "value": "true"},
		{"name": "svc_election", "value": "true"},
		{"name": "vip_loseleadership", "value": "true"},
		{"name": "lb_class_only", "value": "true"},
		{"name": "lb_class_name", "value": lanVIPClass},
		{"name": "lb_class_legacy_handling", "value": "true"},
		{"name": "vip_nodename", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "spec.nodeName"}}},
		{"name": "prometheus_server", "value": "127.0.0.1:49313"},
	}
	if vip.Interface != "" {
		env = append(env, map[string]any{"name": "vip_interface", "value": vip.Interface})
	}
	objects := []any{
		map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata(true)},
		// The pinned upstream controller reconciles Services, endpoint data and
		// election leases. Keep this separate from any application credentials.
		map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": metadata(false),
			"rules": []any{
				map[string]any{"apiGroups": []string{""}, "resources": []string{"services/status"}, "verbs": []string{"update", "patch"}},
				map[string]any{"apiGroups": []string{""}, "resources": []string{"services", "endpoints"}, "verbs": []string{"list", "get", "watch", "update"}},
				map[string]any{"apiGroups": []string{""}, "resources": []string{"nodes"}, "verbs": []string{"list", "get", "watch", "update", "patch"}},
				map[string]any{"apiGroups": []string{""}, "resources": []string{"pods"}, "verbs": []string{"list"}},
				map[string]any{"apiGroups": []string{"coordination.k8s.io"}, "resources": []string{"leases"}, "verbs": []string{"list", "get", "watch", "update", "create", "patch"}},
				map[string]any{"apiGroups": []string{"discovery.k8s.io"}, "resources": []string{"endpointslices"}, "verbs": []string{"list", "get", "watch", "update"}},
			}},
		map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": metadata(false),
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": lanVIPName},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": lanVIPName, "namespace": "kube-system"}}},
		map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": metadata(true),
			"spec": map[string]any{
				"selector": map[string]any{"matchLabels": labels},
				"template": map[string]any{"metadata": map[string]any{"labels": labels}, "spec": map[string]any{
					"serviceAccountName": lanVIPName, "hostNetwork": true, "dnsPolicy": "ClusterFirstWithHostNet",
					"affinity": map[string]any{"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
						"nodeSelectorTerms": []any{map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": vip.Nodes}}}},
					}}},
					"securityContext": map[string]any{"runAsUser": 0, "runAsGroup": 0, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
					"containers": []any{map[string]any{"name": "kube-vip", "image": vip.ImageReference, "imagePullPolicy": "IfNotPresent", "args": []string{"manager"}, "env": env,
						"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": map[string]any{"drop": []string{"ALL"}, "add": []string{"NET_ADMIN", "NET_RAW"}}},
						"resources":       map[string]any{"requests": map[string]string{"cpu": "25m", "memory": "64Mi"}, "limits": map[string]string{"cpu": "250m", "memory": "128Mi"}},
					}},
				}},
			}},
		map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": lanVIPName, "namespace": "kube-system", "labels": labels, "annotations": map[string]string{"kube-vip.io/loadbalancerIPs": vip.Address}},
			"spec": map[string]any{"type": "LoadBalancer", "loadBalancerClass": lanVIPClass, "externalTrafficPolicy": "Local", "allocateLoadBalancerNodePorts": false, "externalIPs": []string{vip.Address}, "selector": selector, "ports": ports}},
	}
	return json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": objects})
}

// VerifyLANIngressVIP verifies the enrolled controller rollout and the
// dedicated Service's address and class. K3s ServiceLB reconciles status on
// EndpointSlice changes even for class-scoped Services; the explicit externalIP
// keeps kube-proxy forwarding independent of competing status writers. The
// actual address holder and HTTPS route are checked by release verification.
func VerifyLANIngressVIP(ctx context.Context, run cli.Runner, kubeconfig string, vip LANIngressVIP) error {
	base := []string{"--kubeconfig", kubeconfig, "-n", "kube-system"}
	output, err := run(ctx, "kubectl", append(base, "get", "daemonset", lanVIPName, "-o", "json")...)
	if err != nil {
		return err
	}
	var ds struct {
		Status struct{ NumberReady, DesiredNumberScheduled, UpdatedNumberScheduled int }
	}
	if err := json.Unmarshal([]byte(output), &ds); err != nil {
		return err
	}
	if ds.Status.DesiredNumberScheduled != len(vip.Nodes) || ds.Status.NumberReady != len(vip.Nodes) || ds.Status.UpdatedNumberScheduled != len(vip.Nodes) {
		return fmt.Errorf("LAN VIP controller has not reconciled every enrolled node")
	}
	serviceJSON, err := run(ctx, "kubectl", append(base, "get", "service", lanVIPName, "-o", "json")...)
	if err != nil {
		return err
	}
	var service struct {
		Metadata struct{ Annotations map[string]string }
		Spec     struct {
			LoadBalancerClass     string
			ExternalIPs           []string
			ExternalTrafficPolicy string
		}
	}
	if err := json.Unmarshal([]byte(serviceJSON), &service); err != nil {
		return err
	}
	if service.Spec.LoadBalancerClass != lanVIPClass || service.Spec.ExternalTrafficPolicy != "Local" ||
		len(service.Spec.ExternalIPs) != 1 || service.Spec.ExternalIPs[0] != vip.Address ||
		service.Metadata.Annotations["kube-vip.io/loadbalancerIPs"] != vip.Address {
		return fmt.Errorf("LAN VIP Service has not reconciled its configured address and class")
	}
	return nil
}
