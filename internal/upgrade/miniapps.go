package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/rolloutsets"
)

type pausedMiniApp struct {
	name      string
	namespace string
	replicas  int
}

// Older bundles may have used either namespace for the prefixed workload.
func pauseLegacyMiniApps(ctx context.Context, run cli.Runner, kubeconfig, releaseNamespace string, names []string) ([]pausedMiniApp, error) {
	var paused []pausedMiniApp
	for _, namespace := range []string{productconfig.ControlPlaneAppsNamespace, productconfig.MiniAppsNamespace} {
		workloads, err := pauseMiniApps(ctx, run, kubeconfig, namespace, releaseNamespace, names)
		paused = append(paused, workloads...)
		if err != nil {
			return paused, err
		}
	}
	return paused, nil
}

// Stop source pods before Helm starts a replacement using the same host data.
func pauseMiniApps(ctx context.Context, run cli.Runner, kubeconfig, namespace, releaseNamespace string, names []string) ([]pausedMiniApp, error) {
	var paused []pausedMiniApp
	for _, name := range names {
		base := []string{"--kubeconfig", kubeconfig, "--namespace", namespace}
		output, err := run(ctx, "kubectl", append(base, "get", "deployment", name, "--ignore-not-found", "-o", "json")...)
		if err != nil {
			return paused, fmt.Errorf("inspect %s/%s: %w", namespace, name, err)
		}
		if strings.TrimSpace(output) == "" {
			continue
		}
		var deployment struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
		}
		if err := json.Unmarshal([]byte(output), &deployment); err != nil {
			return paused, fmt.Errorf("read %s/%s: %w", namespace, name, err)
		}
		annotations := deployment.Metadata.Annotations
		if annotations["meta.helm.sh/release-name"] != rolloutsets.AceAppsReleaseName ||
			annotations["meta.helm.sh/release-namespace"] != releaseNamespace {
			return paused, fmt.Errorf("%s/%s is not owned by the application Helm release", namespace, name)
		}
		paused = append(paused, pausedMiniApp{name: name, namespace: namespace, replicas: deployment.Spec.Replicas})
		if err := scaleMiniApp(ctx, run, kubeconfig, namespace, name, 0); err != nil {
			return paused, err
		}
		if err := waitMiniAppPodsGone(ctx, run, base, name); err != nil {
			return paused, fmt.Errorf("wait for %s/%s to release its storage: %w", namespace, name, err)
		}
	}
	return paused, nil
}

func waitMiniAppPodsGone(ctx context.Context, run cli.Runner, base []string, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	args := append(base, "get", "pods", "-l", "app.kubernetes.io/name="+name, "-o", "name")
	for {
		pods, err := run(ctx, "kubectl", args...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(pods) == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func scaleMiniApp(ctx context.Context, run cli.Runner, kubeconfig, namespace, name string, replicas int) error {
	_, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace,
		"scale", "deployment", name, "--replicas="+strconv.Itoa(replicas))
	if err != nil {
		return fmt.Errorf("scale %s/%s to %d replicas: %w", namespace, name, replicas, err)
	}
	return nil
}

func restoreMiniApps(ctx context.Context, run cli.Runner, kubeconfig string, paused []pausedMiniApp) error {
	var errs []error
	for _, app := range paused {
		if err := scaleMiniApp(ctx, run, kubeconfig, app.namespace, app.name, app.replicas); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
