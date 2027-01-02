package helm_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostagent"
)

func TestEnsureTraefikServiceLBRecyclesFormerPodCIDR(t *testing.T) {
	deleted := false
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get nodes"):
			return `{"items":[{"metadata":{"name":"node-a"},"spec":{"podCIDR":"10.44.3.0/24"}}]}`, nil
		case strings.Contains(command, "get pods"):
			ip := "10.44.2.2"
			if deleted {
				ip = "10.44.3.2"
			}
			return fmt.Sprintf(`{"items":[{"metadata":{"name":"svclb-traefik-pod","ownerReferences":[{"kind":"DaemonSet","name":"svclb-traefik-owner","controller":true}]},"spec":{"nodeName":"node-a"},"status":{"podIP":%q,"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}`, ip), nil
		case strings.Contains(command, "delete pod svclb-traefik-pod"):
			if deleted {
				t.Fatal("recycled the replacement pod")
			}
			deleted = true
			return "", nil
		default:
			t.Fatalf("unexpected command: %s", command)
			return "", nil
		}
	}
	if err := helm.EnsureTraefikServiceLB(context.Background(), run, "/tmp/kubeconfig", []string{"node-a"}); err != nil || !deleted {
		t.Fatalf("stale ServiceLB was not repaired: deleted=%t err=%v", deleted, err)
	}
}

func TestEnsureTraefikManagementExternalIPs_AddsMissingIP(t *testing.T) {
	var patched string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected binary %q", name)
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "get svc traefik") {
			return `{"spec":{"externalIPs":null}}`, nil
		}
		if strings.Contains(joined, "patch svc traefik") {
			patched = joined
			return `service/traefik patched`, nil
		}
		t.Fatalf("unexpected kubectl args: %v", args)
		return "", nil
	}

	check, err := helm.EnsureTraefikManagementExternalIPs(context.Background(), run, "/tmp/kubeconfig")
	if err != nil {
		t.Fatalf("EnsureTraefikManagementExternalIPs: %v", err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("check status = %q message=%q, want pass", check.Status, check.Message)
	}
	if !strings.Contains(patched, hostagent.WifiAPManagementAddress) {
		t.Fatalf("patch did not include management IP: %q", patched)
	}
	if !strings.Contains(patched, `"externalIPs"`) {
		t.Fatalf("patch missing externalIPs field: %q", patched)
	}
}

func TestEnsureTraefikManagementExternalIPs_AddsPrimeLANIPs(t *testing.T) {
	var patched string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "get svc traefik") {
			return `{"spec":{"externalIPs":["` + hostagent.WifiAPManagementAddress + `"]}}`, nil
		}
		if strings.Contains(joined, "patch svc traefik") {
			patched = joined
			return `service/traefik patched`, nil
		}
		t.Fatalf("unexpected kubectl args: %v", args)
		return "", nil
	}

	_, err := helm.EnsureTraefikManagementExternalIPs(context.Background(), run, "/tmp/kubeconfig", "192.168.1.155", "192.168.1.153")
	if err != nil {
		t.Fatalf("EnsureTraefikManagementExternalIPs: %v", err)
	}
	if !strings.Contains(patched, "192.168.1.155") || !strings.Contains(patched, "192.168.1.153") {
		t.Fatalf("patch missing prime LAN IPs: %q", patched)
	}
	if !strings.Contains(patched, hostagent.WifiAPManagementAddress) {
		t.Fatalf("patch dropped management IP: %q", patched)
	}
}

func TestEnsureTraefikManagementExternalIPs_IdempotentWhenPresent(t *testing.T) {
	patchCount := 0
	run := func(_ context.Context, name string, args ...string) (string, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected binary %q", name)
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "get svc traefik") {
			return `{"spec":{"externalIPs":["` + hostagent.WifiAPManagementAddress + `"]}}`, nil
		}
		if strings.Contains(joined, "patch svc traefik") {
			patchCount++
			return `service/traefik patched`, nil
		}
		t.Fatalf("unexpected kubectl args: %v", args)
		return "", nil
	}

	check, err := helm.EnsureTraefikManagementExternalIPs(context.Background(), run, "/tmp/kubeconfig")
	if err != nil {
		t.Fatalf("EnsureTraefikManagementExternalIPs: %v", err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("check status = %q, want pass", check.Status)
	}
	if patchCount != 0 {
		t.Fatalf("expected no patch when IP already present, got %d", patchCount)
	}
}
