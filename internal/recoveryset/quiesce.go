package recoveryset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/rolloutsets"
)

type DeploymentScale struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
	Replicas  int    `json:"replicas"`
}

func appNamespace(ns string) bool {
	return slices.Contains(productconfig.ApplicationNamespaces(""), ns)
}

// CaptureApplicationScales records the exact application writer fence before
// scaling anything. The caller durably journals it before invoking Quiesce.
func CaptureApplicationScales(ctx context.Context, run cli.Runner, kubeconfig string, portable ...bool) ([]DeploymentScale, error) {
	includeOptional := len(portable) > 0 && portable[0]
	writerNamespace := func(ns string) bool {
		return appNamespace(ns) || (includeOptional && (ns == productconfig.ArtifactsNamespace || ns == productconfig.InferenceNamespace || ns == productconfig.DNSNamespace))
	}
	// Unexpected reconcilers could restart stopped writers during an export.
	controllers, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "hpa,cronjobs,statefulsets,daemonsets,jobs", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var controllerList struct {
		Items []struct {
			Kind     string
			Metadata struct{ Name, Namespace string }
			Spec     struct{ Suspend bool }
			Status   struct {
				Conditions []struct{ Type, Status string }
			}
		}
	}
	if err := json.Unmarshal([]byte(controllers), &controllerList); err != nil {
		return nil, err
	}
	for _, item := range controllerList.Items {
		if !writerNamespace(item.Metadata.Namespace) || (item.Kind == "CronJob" && item.Spec.Suspend) {
			continue
		}
		complete := false
		if item.Kind == "Job" {
			for _, condition := range item.Status.Conditions {
				if (condition.Type == "Complete" || condition.Type == "Failed") && condition.Status == "True" {
					complete = true
				}
			}
		}
		if !complete {
			return nil, fmt.Errorf("application writer fence requires %s %s/%s to be inactive", item.Kind, item.Metadata.Namespace, item.Metadata.Name)
		}
	}
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "deployments", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name, Namespace, UID string
				Annotations          map[string]string
			}
			Spec struct{ Replicas *int }
		}
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return nil, err
	}
	var scales []DeploymentScale
	for _, item := range list.Items {
		if writerNamespace(item.Metadata.Namespace) {
			release := item.Metadata.Annotations["meta.helm.sh/release-name"]
			releaseNamespace := item.Metadata.Annotations["meta.helm.sh/release-namespace"]
			owned := releaseNamespace == productconfig.DefaultControlPlaneNamespace && (release == "appliance" || release == rolloutsets.AceAppCoreReleaseName || release == rolloutsets.AceAppsReleaseName)
			if includeOptional && releaseNamespace == item.Metadata.Namespace {
				owned = owned || (item.Metadata.Namespace == productconfig.ArtifactsNamespace && release == "appliance-registry") || (item.Metadata.Namespace == productconfig.InferenceNamespace && release == "appliance-inference") || (item.Metadata.Namespace == productconfig.DNSNamespace && release == "appliance-dns")
			}
			if !owned {
				return nil, fmt.Errorf("application writer fence found an unmanaged deployment %s/%s", item.Metadata.Namespace, item.Metadata.Name)
			}
			replicas := 1
			if item.Spec.Replicas != nil {
				replicas = *item.Spec.Replicas
			}
			scales = append(scales, DeploymentScale{Namespace: item.Metadata.Namespace, Name: item.Metadata.Name, UID: item.Metadata.UID, Replicas: replicas})
		}
	}
	pods, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var podList struct {
		Items []struct {
			Metadata struct {
				Name, Namespace string
				OwnerReferences []struct{ Kind string }
			}
			Status struct{ Phase string }
		}
	}
	if err := json.Unmarshal([]byte(pods), &podList); err != nil {
		return nil, err
	}
	for _, pod := range podList.Items {
		if !writerNamespace(pod.Metadata.Namespace) || pod.Status.Phase == "Succeeded" || pod.Status.Phase == "Failed" {
			continue
		}
		owned := false
		for _, owner := range pod.Metadata.OwnerReferences {
			if owner.Kind == "ReplicaSet" {
				owned = true
			}
		}
		if !owned {
			return nil, fmt.Errorf("application writer fence found an unmanaged active pod %s/%s", pod.Metadata.Namespace, pod.Metadata.Name)
		}
	}
	if len(scales) == 0 {
		return nil, fmt.Errorf("no installed application deployments found")
	}
	return scales, nil
}

func QuiesceApplications(ctx context.Context, run cli.Runner, kubeconfig string, scales []DeploymentScale) error {
	writerNamespaces := map[string]bool{}
	for _, scale := range scales {
		writerNamespaces[scale.Namespace] = true
	}
	for _, deployment := range scales {
		if err := setApplicationScale(ctx, run, kubeconfig, deployment, 0); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		remaining, err := activeApplicationPod(ctx, run, kubeconfig, writerNamespaces)
		if err != nil {
			return err
		}
		if remaining == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("application writer fence blocked by active pod %s", remaining)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// VerifyApplicationFence checks the existing portable backup fence without
// mutating the cluster. A planned reset may only proceed with no active writers.
func VerifyApplicationFence(ctx context.Context, run cli.Runner, kubeconfig string) error {
	scales, err := CaptureApplicationScales(ctx, run, kubeconfig, true)
	if err != nil {
		return err
	}
	namespaces := map[string]bool{}
	for _, scale := range scales {
		if scale.Replicas != 0 {
			return fmt.Errorf("planned reset found active deployment %s/%s", scale.Namespace, scale.Name)
		}
		namespaces[scale.Namespace] = true
	}
	active, err := activeApplicationPod(ctx, run, kubeconfig, namespaces)
	if err != nil {
		return err
	}
	if active != "" {
		return fmt.Errorf("planned reset found active pod %s", active)
	}
	return nil
}

func activeApplicationPod(ctx context.Context, run cli.Runner, kubeconfig string, writerNamespaces map[string]bool) (string, error) {
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return "", err
	}
	var list struct {
		Items []struct {
			Metadata struct{ Namespace, Name string }
			Status   struct{ Phase string }
		}
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return "", err
	}
	remaining := ""
	for _, pod := range list.Items {
		if (appNamespace(pod.Metadata.Namespace) || writerNamespaces[pod.Metadata.Namespace]) && pod.Status.Phase != "Succeeded" && pod.Status.Phase != "Failed" {
			remaining = pod.Metadata.Namespace + "/" + pod.Metadata.Name
			break
		}
	}
	return remaining, nil
}

func ResumeApplications(ctx context.Context, run cli.Runner, kubeconfig string, scales []DeploymentScale) error {
	var failures []error
	for _, deployment := range scales {
		if err := setApplicationScale(ctx, run, kubeconfig, deployment, deployment.Replicas); err != nil {
			failures = append(failures, fmt.Errorf("resume %s/%s: %w", deployment.Namespace, deployment.Name, err))
		}
	}
	return errors.Join(failures...)
}

// New durable fences pin deployment identity as well as replicas. Refuse to
// restore a replacement workload or overwrite an unrelated scale change. The
// resourceVersion precondition closes the read-to-scale race. Legacy local
// journals without UIDs retain their original recovery behavior.
func setApplicationScale(ctx context.Context, run cli.Runner, kubeconfig string, deployment DeploymentScale, replicas int) error {
	base := []string{"--kubeconfig", kubeconfig, "-n", deployment.Namespace}
	args := append(base, "scale", "deployment", deployment.Name, "--replicas="+strconv.Itoa(replicas))
	if deployment.UID != "" {
		out, err := run(ctx, "kubectl", append(base, "get", "deployment", deployment.Name, "-o", "json")...)
		if err != nil {
			return err
		}
		var current struct {
			Metadata struct{ UID, ResourceVersion string }
			Spec     struct{ Replicas *int }
		}
		if err := json.Unmarshal([]byte(out), &current); err != nil || current.Metadata.UID != deployment.UID || current.Metadata.ResourceVersion == "" || current.Spec.Replicas == nil {
			return fmt.Errorf("writer fence deployment identity changed: %s/%s", deployment.Namespace, deployment.Name)
		}
		if *current.Spec.Replicas == replicas {
			return nil
		}
		if *current.Spec.Replicas != 0 && *current.Spec.Replicas != deployment.Replicas {
			return fmt.Errorf("writer fence deployment replica count changed: %s/%s", deployment.Namespace, deployment.Name)
		}
		args = append(args, "--resource-version="+current.Metadata.ResourceVersion, "--current-replicas="+strconv.Itoa(*current.Spec.Replicas))
	}
	_, err := run(ctx, "kubectl", args...)
	return err
}
