package helm

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLANIngressVIPReconciliation(t *testing.T) {
	vip := LANIngressVIP{Address: "192.0.2.100", Interface: "eth1", ImageReference: "registry.local/kube-vip@sha256:" + strings.Repeat("a", 64), Nodes: []string{"a", "b", "c"}}
	var applied []byte
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get service/zon-ingress-vip"):
			return `{"items":[]}`, nil
		case strings.Contains(command, "get service traefik "):
			return `{"spec":{"selector":{"app":"traefik"},"ports":[{"name":"web","protocol":"TCP","port":80,"targetPort":"web"},{"name":"websecure","protocol":"TCP","port":443,"targetPort":"websecure"}]}}`, nil
		case strings.Contains(command, "apply -f"):
			var err error
			applied, err = os.ReadFile(args[len(args)-1])
			return "", err
		case strings.Contains(command, "rollout status"):
			return "", nil
		case strings.Contains(command, "get daemonset zon-ingress-vip"):
			return `{"status":{"numberReady":3,"desiredNumberScheduled":3,"updatedNumberScheduled":3}}`, nil
		case strings.Contains(command, "get service zon-ingress-vip"):
			return `{"metadata":{"annotations":{"kube-vip.io/loadbalancerIPs":"192.0.2.100"}},"spec":{"loadBalancerClass":"zonited.com/lan-ingress","externalIPs":["192.0.2.100"],"externalTrafficPolicy":"Local"}}`, nil
		default:
			t.Fatalf("unexpected command: %s", command)
			return "", nil
		}
	}
	if _, err := EnsureLANIngressVIP(context.Background(), run, "fixture", vip); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(applied) {
		t.Fatal("invalid rendered Kubernetes manifest")
	}
	for _, want := range []string{`"loadBalancerClass":"zonited.com/lan-ingress"`, `"externalTrafficPolicy":"Local"`, `"hostNetwork":true`, `"values":["a","b","c"]`, `"targetPort":"websecure"`, `"selector":{"app":"traefik"}`, `"kube-vip.io/loadbalancerIPs":"192.0.2.100"`, vip.ImageReference, `"name":"vip_interface","value":"eth1"`} {
		if !strings.Contains(string(applied), want) {
			t.Fatalf("missing %s", want)
		}
	}
}

func TestUnselectedLANIngressVIPNoMutation(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if !strings.Contains(strings.Join(args, " "), "get service,daemonset,serviceaccount,clusterrolebinding,clusterrole -l") {
			t.Fatalf("unexpected mutation: %v", args)
		}
		return "", nil
	}
	if _, err := EnsureLANIngressVIP(context.Background(), run, "fixture", LANIngressVIP{}); err != nil {
		t.Fatal(err)
	}
}
