package helm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
)

// EnsureTraefikServiceLB checks the host-local ServiceLB endpoints against
// the enrolled nodes' current PodCIDRs. A server that was re-enrolled during
// staging can retain a Running DaemonSet pod with its former PodCIDR. Recycle
// only that stale Traefik-owned pod, then wait for its replacement to be ready.
func EnsureTraefikServiceLB(ctx context.Context, run cli.Runner, kubeconfig string, nodes []string) error {
	if len(nodes) == 0 {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, traefikLBReadyTimeout)
	defer cancel()
	base := []string{"--kubeconfig", kubeconfig}
	for {
		out, err := run(waitCtx, "kubectl", append(base, "get", "nodes", "-o", "json")...)
		if err != nil {
			return err
		}
		var inventory struct {
			Items []struct {
				Metadata struct{ Name string }
				Spec     struct{ PodCIDR string }
			}
		}
		if err := json.Unmarshal([]byte(out), &inventory); err != nil {
			return err
		}
		cidrs := map[string]netip.Prefix{}
		for _, node := range inventory.Items {
			if slices.Contains(nodes, node.Metadata.Name) {
				cidr, err := netip.ParsePrefix(node.Spec.PodCIDR)
				if err != nil {
					return fmt.Errorf("Traefik ServiceLB: invalid PodCIDR for %s: %w", node.Metadata.Name, err)
				}
				cidrs[node.Metadata.Name] = cidr
			}
		}
		out, err = run(waitCtx, "kubectl", append(base, "-n", traefikServiceNamespace, "get", "pods", "-l", "svccontroller.k3s.cattle.io/svcname=traefik", "-o", "json")...)
		if err != nil {
			return err
		}
		var pods struct {
			Items []struct {
				Metadata struct {
					Name, DeletionTimestamp string
					OwnerReferences         []struct {
						Kind, Name string
						Controller bool
					}
				}
				Spec   struct{ NodeName string }
				Status struct {
					PodIP, Phase string
					Conditions   []struct{ Type, Status string }
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &pods); err != nil {
			return err
		}
		ready := map[string]bool{}
		for _, pod := range pods.Items {
			cidr, enrolled := cidrs[pod.Spec.NodeName]
			if !enrolled || pod.Metadata.DeletionTimestamp != "" || pod.Status.Phase != "Running" {
				continue
			}
			owned := false
			for _, owner := range pod.Metadata.OwnerReferences {
				owned = owned || (owner.Controller && owner.Kind == "DaemonSet" && strings.HasPrefix(owner.Name, "svclb-traefik-"))
			}
			if !owned {
				return fmt.Errorf("Traefik ServiceLB: unexpected owner for %s", pod.Metadata.Name)
			}
			address, err := netip.ParseAddr(pod.Status.PodIP)
			if err != nil {
				continue
			}
			if !cidr.Contains(address) {
				if _, err := run(waitCtx, "kubectl", append(base, "-n", traefikServiceNamespace, "delete", "pod", pod.Metadata.Name, "--wait=true")...); err != nil {
					return fmt.Errorf("Traefik ServiceLB: recycle stale pod %s: %w", pod.Metadata.Name, err)
				}
				continue
			}
			for _, condition := range pod.Status.Conditions {
				if condition.Type == "Ready" && condition.Status == "True" {
					ready[pod.Spec.NodeName] = true
				}
			}
		}
		if len(ready) == len(nodes) {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("Traefik ServiceLB: ready endpoints on %d of %d enrolled servers: %w", len(ready), len(nodes), waitCtx.Err())
		case <-time.After(traefikLBReadyPollInterval):
		}
	}
}

const (
	traefikServiceNamespace = "kube-system"
	traefikServiceName      = "traefik"

	traefikLBReadyTimeout      = 2 * time.Minute
	traefikLBReadyPollInterval = 2 * time.Second
)

// EnsureTraefikManagementExternalIPs adds fixed management addresses (the
// WiFi AP control plane IP https://10.42.0.1/) to the K3s Traefik LoadBalancer
// Service as externalIPs. Loopback is intentionally not included: Kubernetes
// rejects all 127.0.0.0/8 addresses in Service.spec.externalIPs. The local
// Cloudflare connector uses a release-owned host redirect to the ready local Traefik endpoint
// while keeping its configured origin at 127.0.0.1:80.
//
// K3s ServiceLB only advertises the node's primary ethernet address as the
// Traefik VIP. Without an externalIP for the AP address, packets to
// 10.42.0.1:443 fall through to leftover CNI hostPort DNAT rules and never
// reach the UI—even when hostapd is up and phones can associate.
func EnsureTraefikManagementExternalIPs(ctx context.Context, run cli.Runner, kubeconfig string, extraIPs ...string) (evidence.Check, error) {
	check := evidence.Check{
		ID:              "traefik-management-external-ips",
		Category:        "k3s",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
	if run == nil {
		check.Status = evidence.StatusFail
		check.Message = "kubectl runner is nil"
		return check, fmt.Errorf("helm: traefik management external IPs: runner is nil")
	}

	want := uniqueIPs(append([]string{hostagent.WifiAPManagementAddress}, extraIPs...))
	if len(want) == 0 {
		check.Status = evidence.StatusPass
		check.Message = "no management external IPs required"
		return check, nil
	}

	deadline := time.Now().Add(traefikLBReadyTimeout)
	var lastErr error
	for {
		current, err := traefikExternalIPs(ctx, run, kubeconfig)
		if err != nil {
			lastErr = err
		} else {
			merged := uniqueIPs(append(current, want...))
			if sameStringSet(current, merged) {
				check.Status = evidence.StatusPass
				check.Message = fmt.Sprintf("traefik externalIPs already include %s", strings.Join(want, ", "))
				return check, nil
			}
			if err := patchTraefikExternalIPs(ctx, run, kubeconfig, merged); err != nil {
				lastErr = err
			} else {
				check.Status = evidence.StatusPass
				check.Message = fmt.Sprintf("traefik externalIPs set to %s", strings.Join(merged, ", "))
				return check, nil
			}
		}
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = fmt.Errorf("timed out waiting for traefik service")
			}
			check.Status = evidence.StatusFail
			check.Message = lastErr.Error()
			return check, fmt.Errorf("helm: ensure traefik management external IPs: %w", lastErr)
		}
		select {
		case <-ctx.Done():
			check.Status = evidence.StatusFail
			check.Message = ctx.Err().Error()
			return check, ctx.Err()
		case <-time.After(traefikLBReadyPollInterval):
		}
	}
}

func traefikExternalIPs(ctx context.Context, run cli.Runner, kubeconfig string) ([]string, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", traefikServiceNamespace,
		"get", "svc", traefikServiceName, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("get traefik service: %w", err)
	}
	var doc struct {
		Spec struct {
			ExternalIPs []string `json:"externalIPs"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("parse traefik service: %w", err)
	}
	return doc.Spec.ExternalIPs, nil
}

func patchTraefikExternalIPs(ctx context.Context, run cli.Runner, kubeconfig string, ips []string) error {
	payload, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"externalIPs": ips,
		},
	})
	if err != nil {
		return err
	}
	_, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", traefikServiceNamespace,
		"patch", "svc", traefikServiceName, "--type=merge", "-p", string(payload))
	if err != nil {
		return fmt.Errorf("patch traefik externalIPs: %w", err)
	}
	return nil
}

func uniqueIPs(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, v := range a {
		counts[v]++
	}
	for _, v := range b {
		if counts[v] == 0 {
			return false
		}
		counts[v]--
	}
	return true
}
