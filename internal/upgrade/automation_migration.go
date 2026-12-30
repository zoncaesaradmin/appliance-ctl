package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

const automationDeployment = "automation-runtime"
const automationMigrationPod = "automation-runtime-migration"

// Inspect the live workload rather than assuming the installed receipt is up to
// date. A stopped legacy deployment is still a pending migration.
func inspectAutomationRuntime(ctx context.Context, run cli.Runner, kubeconfig string) (exists, shared bool, err error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", productconfig.ControlPlaneAppsNamespace, "get", "deployment", automationDeployment, "--ignore-not-found", "-o", "json")
	if err != nil || strings.TrimSpace(out) == "" {
		return false, false, err
	}
	var deployment struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string
						Env  []struct{ Name string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &deployment); err != nil {
		return false, false, err
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name != automationDeployment {
			continue
		}
		for _, item := range container.Env {
			if item.Name == "AUTOMATION_RUNTIME_DATABASE_DSN" {
				return true, true, nil
			}
		}
		return true, false, nil
	}
	return false, false, fmt.Errorf("automation runtime deployment has no runtime container")
}

func migrateAutomationState(ctx context.Context, run cli.Runner, kubeconfig, image string) error {
	ns := productconfig.ControlPlaneAppsNamespace
	base := []string{"--kubeconfig", kubeconfig, "-n", ns}
	// The retained RWO claim determines the node; the pod never selects a
	// different disk. The metadata mount follows that same node.
	if err := scaleDeployment(ctx, run, kubeconfig, ns, automationDeployment, 0); err != nil {
		return err
	}
	if err := waitDeploymentQuiesced(ctx, run, kubeconfig, ns, automationDeployment); err != nil {
		return err
	}
	out, err := run(ctx, "kubectl", append(base, "get", "pod", automationMigrationPod, "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		var pod struct {
			Metadata struct{ Labels map[string]string }
		}
		if err := json.Unmarshal([]byte(out), &pod); err != nil {
			return err
		}
		if pod.Metadata.Labels["app.kubernetes.io/managed-by"] != "zonctl" {
			return fmt.Errorf("automation migration pod name already in use")
		}
		if _, err := run(ctx, "kubectl", append(base, "delete", "pod", automationMigrationPod, "--wait=true")...); err != nil {
			return err
		}
	}
	label := map[string]string{"app.kubernetes.io/name": automationMigrationPod, "app.kubernetes.io/managed-by": "zonctl"}
	selector := map[string]any{"matchLabels": label}
	namespace := func(name string) map[string]any {
		return map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": name}}
	}
	peer := func(name string, labels map[string]string) map[string]any {
		return map[string]any{"namespaceSelector": namespace(name), "podSelector": map[string]any{"matchLabels": labels}}
	}
	port := func(number int) map[string]any { return map[string]any{"protocol": "TCP", "port": number} }
	policy := func(name, namespace string, spec map[string]any) map[string]any {
		return map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": map[string]any{"name": name, "namespace": namespace, "labels": label}, "spec": spec}
	}
	pgLabels := []map[string]string{{"app.kubernetes.io/name": "platform-postgres"}, {"cnpg.io/cluster": "platform-postgres-ha"}}
	items := []any{policy(automationMigrationPod, ns, map[string]any{"podSelector": selector, "policyTypes": []string{"Egress"}, "egress": []any{
		map[string]any{"to": []any{peer(productconfig.InfrastructureNamespace, pgLabels[0]), peer(productconfig.InfrastructureNamespace, pgLabels[1])}, "ports": []any{port(5432)}},
		map[string]any{"to": []any{peer(productconfig.InfrastructureNamespace, map[string]string{"app.kubernetes.io/name": "blob-storage"})}, "ports": []any{port(9000)}},
		map[string]any{"to": []any{map[string]any{"namespaceSelector": namespace("kube-system")}}, "ports": []any{port(53), map[string]any{"protocol": "UDP", "port": 53}}},
	}})}
	for i, labels := range pgLabels {
		items = append(items, policy(fmt.Sprintf("%s-pg-%d", automationMigrationPod, i), productconfig.InfrastructureNamespace, map[string]any{"podSelector": map[string]any{"matchLabels": labels}, "policyTypes": []string{"Ingress"}, "ingress": []any{map[string]any{"from": []any{peer(ns, label)}, "ports": []any{port(5432)}}}}))
	}
	secret := func(name, secret, key string) map[string]any {
		return map[string]any{"name": name, "valueFrom": map[string]any{"secretKeyRef": map[string]string{"name": secret, "key": key}}}
	}
	const dataDir = "/var/lib/appliance/automation-runtime"
	items = append(items, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": automationMigrationPod, "namespace": ns, "labels": label}, "spec": map[string]any{
		"restartPolicy": "Never", "automountServiceAccountToken": false,
		"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": hostdirs.AutomationRuntimeDirOwnerUID, "runAsGroup": hostdirs.AutomationRuntimeDirOwnerUID, "fsGroup": hostdirs.ApplianceSharedFSGID, "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": map[string]string{"type": "RuntimeDefault"}},
		"containers": []any{map[string]any{"name": "copy", "image": image, "imagePullPolicy": "Never", "command": []string{"/appliance-automation-runtime", "migrate-legacy-state"},
			"env":             []any{secret("AUTOMATION_RUNTIME_DATABASE_DSN", "controlplane-database-connection", "dsn"), secret("AUTOMATION_RUNTIME_BLOB_STORAGE_ACCESS_KEY", "blob-storage-credentials", "accessKey"), secret("AUTOMATION_RUNTIME_BLOB_STORAGE_SECRET_KEY", "blob-storage-credentials", "secretKey"), map[string]string{"name": "AUTOMATION_RUNTIME_BLOB_STORAGE_ENDPOINT", "value": "http://blob-storage.ace-infra.svc.cluster.local:9000"}, map[string]string{"name": "AUTOMATION_RUNTIME_BLOB_STORAGE_REGION", "value": "us-east-1"}},
			"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": map[string]any{"drop": []string{"ALL"}}},
			"volumeMounts":    []any{map[string]any{"name": "legacy", "mountPath": dataDir, "readOnly": true}, map[string]any{"name": "metadata", "mountPath": dataDir + "/metadata-bundles", "readOnly": true}, map[string]any{"name": "tmp", "mountPath": "/tmp"}},
		}},
		"volumes": []any{map[string]any{"name": "legacy", "persistentVolumeClaim": map[string]any{"claimName": "automation-runtime-data", "readOnly": true}}, map[string]any{"name": "metadata", "hostPath": map[string]string{"path": hostdirs.MetadataBundlesDir, "type": "Directory"}}, map[string]any{"name": "tmp", "emptyDir": map[string]any{}}},
	}})
	payload, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("", "zon-automation-migration-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(payload)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("write automation migration manifest: %v %v", writeErr, closeErr)
	}
	if _, err := run(ctx, "kubectl", append(base, "apply", "-f", file.Name())...); err != nil {
		return err
	}
	if err := recoveryset.WaitMigrationPod(ctx, run, base, ns, automationMigrationPod); err != nil {
		return err
	}
	_, err = run(ctx, "kubectl", append(base, "delete", "-f", file.Name(), "--wait=true")...)
	return err
}
