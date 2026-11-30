package helm_test

import (
	"context"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
)

func TestEnsureHelmNamespaceOwnershipAdoptsPreflightOnlyNamespace(t *testing.T) {
	var calls []string
	run := cli.Runner(func(_ context.Context, name string, args ...string) (string, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		if strings.Contains(call, "get namespace ace-app-geo -o json") {
			return `{"metadata":{"labels":{},"annotations":{}}}`, nil
		}
		if strings.Contains(call, "get all,pvc,configmap,secret,serviceaccount,role,rolebinding,networkpolicy") {
			return "serviceaccount/default\nconfigmap/kube-root-ca.crt\nsecret/appliance-image-pull\nsecret/geo-database-connection\nsecret/application-identity-sync\n", nil
		}
		return "", nil
	})

	if err := helm.EnsureHelmNamespaceOwnership(context.Background(), run, "/kubeconfig", "ace-app-geo", "appliance-ace-apps", "ace-control"); err != nil {
		t.Fatalf("EnsureHelmNamespaceOwnership: %v", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "label namespace ace-app-geo app.kubernetes.io/managed-by=Helm") {
		t.Fatalf("missing Helm ownership label: %s", joined)
	}
	if !strings.Contains(joined, "annotate namespace ace-app-geo meta.helm.sh/release-name=appliance-ace-apps meta.helm.sh/release-namespace=ace-control") {
		t.Fatalf("missing Helm ownership annotations: %s", joined)
	}
}

func TestEnsureHelmNamespaceOwnershipRefusesUnrelatedResource(t *testing.T) {
	run := cli.Runner(func(_ context.Context, name string, args ...string) (string, error) {
		call := name + " " + strings.Join(args, " ")
		if strings.Contains(call, "get namespace ace-app-geo -o json") {
			return `{"metadata":{"labels":{},"annotations":{}}}`, nil
		}
		if strings.Contains(call, "get all,pvc,configmap,secret,serviceaccount,role,rolebinding,networkpolicy") {
			return "deployment/foreign-workload\n", nil
		}
		return "", nil
	})

	if err := helm.EnsureHelmNamespaceOwnership(context.Background(), run, "/kubeconfig", "ace-app-geo", "appliance-ace-apps", "ace-control"); err == nil || !strings.Contains(err.Error(), "unrelated resource") {
		t.Fatalf("expected unrelated-resource refusal, got %v", err)
	}
}
