package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

// Verify from the install receipt so removing an expected workload is a failure.
// The checks read workload metadata and directory ownership only.
func miniAppChecks(ctx context.Context, run cli.Runner, kubeconfig string, apps []state.MiniAppComponent, stat func(string) (os.FileInfo, error)) []evidence.Check {
	var checks []evidence.Check
	now := time.Now().UTC()
	check := func(id, category, message string, pass bool) evidence.Check {
		status := evidence.StatusPass
		if !pass {
			status = evidence.StatusFail
		}
		return evidence.Check{ID: id, Category: category, Status: status, Message: message, Timestamp: now, Idempotent: true, SecretsRedacted: true}
	}
	namespace := productconfig.ControlPlaneAppsNamespace
	for _, app := range apps {
		name := "mini-app-" + app.ID
		ready, message := miniAppDeploymentHealth(ctx, run, kubeconfig, namespace, name, app.ImageReference)
		checks = append(checks, check(name+"-workload", "chart", message, ready))
		output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "ingressroute.traefik.io", name, "-o", "name")
		routed := err == nil && strings.TrimSpace(output) != ""
		message = "mini-app ingress route is missing or cannot be inspected"
		if routed {
			message = "mini-app ingress route is present"
		}
		checks = append(checks, check(name+"-ingress", "chart", message, routed))
		bound, message, err := helm.CheckPVCBound(ctx, run, kubeconfig, namespace, name)
		if err != nil {
			message = "could not inspect the mini-app storage claim"
		}
		checks = append(checks, check(name+"-storage-claim", "storage", message, bound && err == nil))
		for _, dir := range hostdirs.MiniAppDirs(app.ID, app.RunAsUser) {
			info, err := stat(dir.Path)
			owned := err == nil && matchesOwnedDir(info, dir)
			message := fmt.Sprintf("%s must be a directory owned by %d:%d with setgid and permissions %04o", dir.Path, dir.UID, dir.GID, dir.Mode.Perm())
			if owned {
				message = dir.Path + " has the required ownership and permissions"
			}
			checks = append(checks, check(dir.CheckID, "storage", message, owned))
		}
	}
	return checks
}

func miniAppDeploymentHealth(ctx context.Context, run cli.Runner, kubeconfig, namespace, name, image string) (bool, string) {
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "deployment", name, "-o", "json")
	if err != nil {
		return false, "mini-app deployment is missing or cannot be inspected"
	}
	var deployment struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name  string `json:"name"`
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration int64 `json:"observedGeneration"`
			AvailableReplicas  int   `json:"availableReplicas"`
			UpdatedReplicas    int   `json:"updatedReplicas"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(output), &deployment); err != nil {
		return false, "could not read mini-app deployment status"
	}
	if deployment.Metadata.Generation < 1 || deployment.Status.ObservedGeneration != deployment.Metadata.Generation ||
		deployment.Status.AvailableReplicas != 1 || deployment.Status.UpdatedReplicas != 1 {
		return false, "current mini-app deployment is not available"
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name == "app" && container.Image == image {
			return true, "mini-app deployment is available and uses its pinned image"
		}
	}
	return false, "mini-app deployment image differs from the installed pin"
}
