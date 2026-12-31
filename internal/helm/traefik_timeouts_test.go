package helm

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"gopkg.in/yaml.v3"
)

func TestEnsureTraefikTransferTimeoutsAppliesManifest(t *testing.T) {
	var gotArgs []string
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected binary %q", name)
		}
		gotArgs = append([]string{name}, args...)
		for i, a := range args {
			if a == "-f" && i+1 < len(args) {
				body, err := os.ReadFile(args[i+1])
				if err != nil {
					t.Fatalf("read applied manifest: %v", err)
				}
				text := string(body)
				for _, want := range []string{
					"kind: HelmChartConfig",
					"name: traefik",
					"writeTimeout=30m",
					"readTimeout=30m",
					"entrypoints.websecure.transport",
					"allowCrossNamespace: true",
					"kubernetesCRD:",
					"dialTimeout=3s",
					"kubernetes.io/hostname: 192-168-1-151",
				} {
					if !strings.Contains(text, want) {
						t.Fatalf("manifest missing %q:\n%s", want, text)
					}
				}
				if strings.Contains(text, "redirectTo:") || strings.Contains(text, "redirections:") {
					t.Fatalf("default Traefik config must not disable web redirects:\n%s", text)
				}
			}
		}
		return "helmchartconfig.helm.cattle.io/traefik configured", nil
	}

	check, err := EnsureTraefikTransferTimeouts(context.Background(), run, "/tmp/kubeconfig", false, TraefikPlacement{BootstrapNode: "192-168-1-151"})
	if err != nil {
		t.Fatalf("EnsureTraefikTransferTimeouts: %v", err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("status = %q message = %q", check.Status, check.Message)
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "apply") || !strings.Contains(joined, "--kubeconfig /tmp/kubeconfig") {
		t.Fatalf("unexpected kubectl invocation: %v", gotArgs)
	}
	for i, a := range gotArgs {
		if a == "-f" && i+1 < len(gotArgs) {
			if _, err := os.Stat(gotArgs[i+1]); !os.IsNotExist(err) {
				t.Fatalf("expected temp manifest removed, stat err=%v path=%s", err, gotArgs[i+1])
			}
			if filepath.Base(gotArgs[i+1]) == "." || gotArgs[i+1] == "" {
				t.Fatal("empty apply path")
			}
		}
	}
}

func TestEnsureTraefikTransferTimeoutsNilRunner(t *testing.T) {
	check, err := EnsureTraefikTransferTimeouts(context.Background(), nil, "/tmp/kubeconfig", false, TraefikPlacement{})
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
	if check.Status != evidence.StatusFail {
		t.Fatalf("status = %q, want fail", check.Status)
	}
}

func TestEnsureTraefikTransferTimeoutsEnablesPlaintextHTTP(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		for i, a := range args {
			if a == "-f" && i+1 < len(args) {
				body, err := os.ReadFile(args[i+1])
				if err != nil {
					t.Fatalf("read applied manifest: %v", err)
				}
				text := string(body)
				for _, want := range []string{
					"writeTimeout=30m",
					"entrypoints.websecure.transport",
				} {
					if !strings.Contains(text, want) {
						t.Fatalf("plaintext HTTP manifest missing %q:\n%s", want, text)
					}
				}
			}
		}
		return "helmchartconfig.helm.cattle.io/traefik configured", nil
	}

	check, err := EnsureTraefikTransferTimeouts(context.Background(), run, "/tmp/kubeconfig", true, TraefikPlacement{})
	if err != nil {
		t.Fatalf("EnsureTraefikTransferTimeouts: %v", err)
	}
	if check.Status != evidence.StatusPass {
		t.Fatalf("status = %q message = %q", check.Status, check.Message)
	}
	if !strings.Contains(check.Message, "plaintext HTTP") {
		t.Fatalf("message = %q, want plaintext HTTP noted", check.Message)
	}
}

func TestReplicatedTraefikPlacement(t *testing.T) {
	placement := TraefikPlacement{BootstrapNode: "a", Nodes: []string{"a", "b", "c"}, Replicas: 3}
	manifest := traefikHelmChartConfigManifest(placement)
	for _, expected := range []string{"replicas: 3", "nodeSelector: {}", `values: ["a","b","c"]`, "requiredDuringSchedulingIgnoredDuringExecution:", "maxSurge: 0", "podDisruptionBudget:", "allowCrossNamespace: true", "externalTrafficPolicy: Local", "internalTrafficPolicy: Local", "dialTimeout=750ms"} {
		if !strings.Contains(manifest, expected) {
			t.Fatalf("missing %q: %s", expected, manifest)
		}
	}
	if strings.Contains(manifest, "kubernetes.io/hostname: a") {
		t.Fatal("replicated ingress still pinned to bootstrap")
	}
	singleton := traefikHelmChartConfigManifest(TraefikPlacement{BootstrapNode: "a", Nodes: []string{"a"}, Replicas: 1})
	if !strings.Contains(singleton, "replicas: 1") || !strings.Contains(singleton, "kubernetes.io/hostname: a") || !strings.Contains(singleton, "dialTimeout=3s") {
		t.Fatalf("incorrect singleton configuration: %s", singleton)
	}

	ready := func(node string) string {
		return `{"spec":{"nodeName":"` + node + `"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`
	}
	for _, scenario := range []struct {
		name, ingress, serviceLB string
		wantErr                  bool
	}{
		{"distinct", ready("a") + "," + ready("b") + "," + ready("c"), ready("a") + "," + ready("b") + "," + ready("c"), false},
		{"colocated", ready("a") + "," + ready("a") + "," + ready("c"), ready("a") + "," + ready("b") + "," + ready("c"), true},
		{"missing service LB", ready("a") + "," + ready("b") + "," + ready("c"), ready("a") + "," + ready("b"), true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) (string, error) {
				command := strings.Join(args, " ")
				switch {
				case strings.Contains(command, "get deployment traefik"):
					return `{"metadata":{"generation":2},"spec":{"replicas":3,"template":{"spec":{"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{}},"podAntiAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":[]}}}}},"status":{"observedGeneration":2,"updatedReplicas":3,"readyReplicas":3,"availableReplicas":3}}`, nil
				case strings.Contains(command, "app.kubernetes.io/name=traefik"):
					return `{"items":[` + scenario.ingress + `]}`, nil
				case strings.Contains(command, "svccontroller.k3s.cattle.io/svcname=traefik"):
					return `{"items":[` + scenario.serviceLB + `]}`, nil
				default:
					t.Fatalf("unexpected kubectl invocation: %s", command)
					return "", nil
				}
			}
			err := checkTraefikPlacement(context.Background(), run, "fixture", placement)
			if (err != nil) != scenario.wantErr {
				t.Fatalf("expected error=%t, got %v", scenario.wantErr, err)
			}
		})
	}
}

func TestPinnedTraefikChartRendering(t *testing.T) {
	chart := os.Getenv("ZON_TEST_TRAEFIK_CHART")
	if chart == "" {
		t.Skip("set ZON_TEST_TRAEFIK_CHART to the bundled upstream chart archive")
	}
	for _, placement := range []TraefikPlacement{
		{BootstrapNode: "a", Nodes: []string{"a"}, Replicas: 1},
		{BootstrapNode: "a", Nodes: []string{"a", "b", "c"}, Replicas: 1},
		{BootstrapNode: "a", Nodes: []string{"a", "b", "c"}, Replicas: 2},
		{BootstrapNode: "a", Nodes: []string{"a", "b", "c"}, Replicas: 3},
	} {
		count := placement.Replicas
		var config struct {
			Spec struct {
				ValuesContent string `yaml:"valuesContent"`
			}
		}
		err := yaml.Unmarshal([]byte(traefikHelmChartConfigManifest(placement)), &config)
		if err != nil {
			t.Fatal(err)
		}
		values := filepath.Join(t.TempDir(), "values.yaml")
		if err := os.WriteFile(values, []byte(config.Spec.ValuesContent), 0600); err != nil {
			t.Fatal(err)
		}
		rendered, err := exec.Command("helm", "template", "traefik", chart, "--namespace", "kube-system", "-f", values).CombinedOutput()
		if err != nil {
			t.Fatalf("helm template: %v: %s", err, rendered)
		}
		body := string(rendered)
		for _, entrypoint := range []string{"web", "websecure"} {
			for _, timeout := range []string{"readTimeout", "writeTimeout", "idleTimeout"} {
				flag := "--entrypoints." + entrypoint + ".transport.respondingTimeouts." + timeout + "=30m"
				if strings.Count(body, flag) != 1 {
					t.Fatalf("expected exactly one %s", flag)
				}
			}
		}
		if strings.Contains(body, ".http.redirections.entryPoint.to=") {
			t.Fatal("unexpected redirect in bundled chart")
		}
		policy := "Cluster"
		if count == len(placement.Nodes) {
			policy = "Local"
		}
		dialTimeout := "3s"
		if len(placement.Nodes) > 1 {
			dialTimeout = "750ms"
		}
		for _, want := range []string{"externalTrafficPolicy: " + policy, "internalTrafficPolicy: " + policy, "--serversTransport.forwardingTimeouts.dialTimeout=" + dialTimeout} {
			if !strings.Contains(body, want) {
				t.Fatalf("missing %q from rendered chart for %d/%d replicas", want, count, len(placement.Nodes))
			}
		}
		if count > 1 {
			for _, want := range []string{fmt.Sprintf("replicas: %d", count), "kind: PodDisruptionBudget", "maxSurge: 0", "podAntiAffinity:", "kubernetes.io/hostname"} {
				if !strings.Contains(body, want) {
					t.Fatalf("missing %q from rendered chart", want)
				}
			}
		} else if !strings.Contains(body, "replicas: 1") || !strings.Contains(body, "kubernetes.io/hostname: a") || strings.Contains(body, "kind: PodDisruptionBudget") {
			t.Fatalf("singleton chart has wrong placement")
		}
	}
}
