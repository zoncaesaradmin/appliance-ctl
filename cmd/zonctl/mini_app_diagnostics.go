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
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

// Verify from the install receipt so removing an expected workload is a failure.
// The checks read workload metadata and directory ownership only.
func miniAppChecks(ctx context.Context, run cli.Runner, kubeconfig string, apps []state.MiniAppComponent, replicas int, stat func(string) (os.FileInfo, error)) []evidence.Check {
	var checks []evidence.Check
	now := time.Now().UTC()
	check := func(id, category, message string, pass bool) evidence.Check {
		status := evidence.StatusPass
		if !pass {
			status = evidence.StatusFail
		}
		return evidence.Check{ID: id, Category: category, Status: status, Message: message, Timestamp: now, Idempotent: true, SecretsRedacted: true}
	}
	namespace := productconfig.MiniAppsNamespace
	for _, app := range apps {
		name := "mini-app-" + app.ID
		descriptor := miniapp.App{ID: app.ID, Storage: app.Storage, ReplicaSafe: app.ReplicaSafe}
		ready, message := miniAppDeploymentHealth(ctx, run, kubeconfig, namespace, app, replicas)
		checks = append(checks, check(name+"-workload", "chart", message, ready))
		output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "ingressroute.traefik.io", name, "-o", "name")
		routed := err == nil && strings.TrimSpace(output) != ""
		message = "mini-app ingress route is missing or cannot be inspected"
		if routed {
			message = "mini-app ingress route is present"
		}
		checks = append(checks, check(name+"-ingress", "chart", message, routed))
		if app.Storage == "postgres" {
			output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", descriptor.DatabaseSecretName(), "-o", "name")
			present := err == nil && strings.TrimSpace(output) != ""
			message := "mini-app database connection Secret is missing"
			if present {
				message = "mini-app database connection Secret is present"
			}
			checks = append(checks, check(name+"-database-connection", "storage", message, present))
		}
		dirs := []hostdirs.OwnedDir{hostdirs.MiniAppLogDir(app.ID, app.RunAsUser)}
		for _, dir := range dirs {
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

func miniAppDeploymentHealth(ctx context.Context, run cli.Runner, kubeconfig, namespace string, app state.MiniAppComponent, replicas int) (bool, string) {
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "deployment", app.ID, "-o", "json")
	if err != nil {
		return false, "mini-app deployment is missing or cannot be inspected"
	}
	var deployment struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Spec struct {
			Replicas int `json:"replicas"`
			Template struct {
				Spec struct {
					Containers []struct {
						Name  string `json:"name"`
						Image string `json:"image"`
						Env   []struct {
							Name      string
							ValueFrom struct{ SecretKeyRef struct{ Name, Key string } }
						}
					} `json:"containers"`
					Volumes []struct{ PersistentVolumeClaim *struct{ ClaimName string } } `json:"volumes"`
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
		deployment.Spec.Replicas != replicas || deployment.Status.AvailableReplicas != replicas || deployment.Status.UpdatedReplicas != replicas {
		return false, "current mini-app deployment is not available"
	}
	for _, volume := range deployment.Spec.Template.Spec.Volumes {
		if volume.PersistentVolumeClaim != nil {
			return false, "mini-app unexpectedly attaches a persistent volume claim"
		}
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name != "app" || container.Image != app.ImageReference {
			continue
		}
		if app.Storage == "postgres" {
			found := false
			for _, env := range container.Env {
				if env.Name == "ZONAPP_DATABASE_DSN" && env.ValueFrom.SecretKeyRef.Name == (miniapp.App{ID: app.ID}).DatabaseSecretName() && env.ValueFrom.SecretKeyRef.Key == "dsn" {
					found = true
				}
			}
			if !found {
				return false, "managed mini-app database connection does not match the signed contract"
			}
		}
		return true, fmt.Sprintf("mini-app deployment has %d available replicas and uses its pinned image", replicas)
	}
	return false, "mini-app deployment image differs from the installed pin"
}
