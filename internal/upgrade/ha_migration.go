package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"gopkg.in/yaml.v3"
)

const (
	migrationQuiescing = "quiescing"
	migrationBackedUp  = "backed-up"
	migrationRestored  = "restored"
)

// A migration journal is intentionally separate from the ordinary upgrade
// transaction. Retried release builds have new transaction IDs, but must use
// the same verified backup and never re-import data after writers resume.
type haMigration struct {
	ClusterID string                        `json:"clusterId"`
	From      string                        `json:"from"`
	To        string                        `json:"to"`
	Phase     string                        `json:"phase"`
	Backup    string                        `json:"backup,omitempty"`
	Scales    []recoveryset.DeploymentScale `json:"scales"`
	Blob      bool                          `json:"blob"`
	Messaging bool                          `json:"messaging"`
	path      string
}

func migrationPath(opts Options) string {
	return filepath.Join(filepath.Dir(opts.InstalledStatePath), "ha-migration.json")
}

func loadMigration(opts Options, installed *state.InstalledState) (*haMigration, error) {
	path := migrationPath(opts)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m haMigration
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("invalid HA migration journal: %w", err)
	}
	m.path = path
	if installed.Cluster == nil || m.ClusterID != installed.Cluster.ID {
		return nil, fmt.Errorf("HA migration belongs to another cluster")
	}
	if m.To != opts.Deployment.InfrastructurePolicy() {
		return nil, fmt.Errorf("resume the existing HA migration with deployment policy %q", m.To)
	}
	if m.From != installed.Deployment.InfrastructurePolicy() {
		if installed.Deployment.InfrastructurePolicy() == m.To && m.Phase == migrationRestored {
			// Installed-state was committed before interruption of journal cleanup.
			if err := os.Remove(path); err != nil {
				return nil, err
			}
			return nil, nil
		}
		return nil, fmt.Errorf("HA migration source policy mismatch")
	}
	switch m.Phase {
	case migrationQuiescing, migrationBackedUp, migrationRestored:
	default:
		return nil, fmt.Errorf("invalid HA migration phase")
	}
	if (m.Phase == migrationBackedUp || m.Phase == migrationRestored) && m.Backup == "" {
		return nil, fmt.Errorf("HA migration journal is missing its backup")
	}
	return &m, nil
}
func (m *haMigration) save() error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(m.path), ".ha-migration-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), m.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(m.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func beginHAMigration(ctx context.Context, run cli.Runner, opts Options, installed *state.InstalledState) (*haMigration, error) {
	scales, err := recoveryset.CaptureApplicationScales(ctx, run, opts.KubeconfigPath)
	if err != nil {
		return nil, err
	}
	m := &haMigration{ClusterID: installed.Cluster.ID, From: installed.Deployment.InfrastructurePolicy(), To: opts.Deployment.InfrastructurePolicy(), Phase: migrationQuiescing, Scales: scales,
		Blob: !installed.Deployment.UsesDistributedBlob() && opts.Deployment.UsesDistributedBlob(), Messaging: !installed.Deployment.UsesClusteredMessaging() && opts.Deployment.UsesClusteredMessaging(), path: migrationPath(opts)}
	if err := m.save(); err != nil {
		return nil, err
	}
	return m, nil
}

// prepareBackup runs before changing either provider. The source remains
// authoritative until a full verified recovery set has been published.
func (m *haMigration) prepareBackup(ctx context.Context, run cli.Runner, opts Options, installed *state.InstalledState, resolved install.Resolved, valuesPath string) (err error) {
	if m.Phase != migrationQuiescing {
		if m.Phase == migrationBackedUp {
			if err := recoveryset.QuiesceApplications(ctx, run, opts.KubeconfigPath, m.Scales); err != nil {
				return err
			}
		}
		set, err := recoveryset.Load(m.Backup)
		if err != nil {
			return err
		}
		return recoveryset.VerifyFiles(m.Backup, set)
	}
	// The source providers remain untouched in the quiescing phase. If the
	// checkpoint cannot be created, let the original applications serve again.
	// The migration journal retains the original scales for a later retry.
	defer func() {
		if err != nil && m.Phase == migrationQuiescing {
			resumeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
			defer cancel()
			if resumeErr := recoveryset.ResumeApplications(resumeCtx, run, opts.KubeconfigPath, m.Scales); resumeErr != nil {
				err = errors.Join(err, fmt.Errorf("resume source applications: %w", resumeErr))
			}
		}
	}()
	// A failed previous attempt may have left a non-serving migration pod.
	if _, err := run(ctx, "kubectl", "--kubeconfig", opts.KubeconfigPath, "-n", opts.ChartNamespace, "delete", "pod", "zon-ha-migrate-controlplane", "--ignore-not-found", "--wait=true"); err != nil {
		return err
	}
	if err := recoveryset.QuiesceApplications(ctx, run, opts.KubeconfigPath, m.Scales); err != nil {
		return err
	}
	if m.Blob {
		if err := migrateControlPlaneFiles(ctx, run, opts, resolved, valuesPath); err != nil {
			return err
		}
	}
	rootBase := filepath.Join(opts.BackupRoot, "ha-migrations")
	if err := os.MkdirAll(rootBase, 0700); err != nil {
		return err
	}
	root, err := os.MkdirTemp(rootBase, "migration-")
	if err != nil {
		return err
	}
	exporter := recoveryset.KubernetesPostgresExporter{RequiredMiniAppDatabases: recoveryset.MiniAppDatabases(installed.Components.MiniApps), Kubeconfig: opts.KubeconfigPath, Namespace: "ace-infra", StatefulSet: "platform-postgres", CNPG: true, Image: installed.Components.PostgresImageReference}
	provider := recoveryset.KubernetesInfrastructure{Kubeconfig: opts.KubeconfigPath}
	if _, err := recoveryset.CreateLogicalCheckpoint(ctx, root, filepath.Base(root), installed.InstalledVersion, opts.InstalledStatePath, exporter, provider); err != nil {
		return fmt.Errorf("HA migration checkpoint: %w", err)
	}
	m.Backup = root
	m.Phase = migrationBackedUp
	return m.save()
}

// removeLegacyBroker removes only the immutable workload and Service objects.
// The source PVC survives, and the signed chart chooses a new HA claim name.
func (m *haMigration) removeLegacyBroker(ctx context.Context, run cli.Runner, kubeconfig string) error {
	if m.Phase == migrationRestored {
		return nil
	}
	if m.Blob {
		output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", "ace-infra", "get", "deployment", "blob-storage", "--ignore-not-found", "-o", "name")
		if err != nil {
			return err
		}
		if strings.TrimSpace(output) != "" {
			if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", "ace-infra", "scale", "deployment", "blob-storage", "--replicas=0"); err != nil {
				return err
			}
			if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", "ace-infra", "rollout", "status", "deployment/blob-storage", "--timeout=180s"); err != nil {
				return err
			}
		}
	}
	if !m.Messaging {
		return nil
	}
	base := []string{"--kubeconfig", kubeconfig, "-n", "ace-infra"}
	output, err := run(ctx, "kubectl", append(base, "get", "statefulset", "message-broker", "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "" {
		var sts struct {
			Spec struct {
				ServiceName string `json:"serviceName"`
			}
		}
		if err := json.Unmarshal([]byte(output), &sts); err != nil {
			return err
		}
		if sts.Spec.ServiceName == "message-broker-peers" {
			return nil
		}
		if sts.Spec.ServiceName != "message-broker" {
			return fmt.Errorf("unexpected legacy broker service name")
		}
		if _, err := run(ctx, "kubectl", append(base, "patch", "statefulset", "message-broker", "--type=merge", "-p", `{"spec":{"persistentVolumeClaimRetentionPolicy":{"whenDeleted":"Retain","whenScaled":"Retain"}}}`)...); err != nil {
			return err
		}
		if _, err := run(ctx, "kubectl", append(base, "scale", "statefulset", "message-broker", "--replicas=0")...); err != nil {
			return err
		}
		if _, err := run(ctx, "kubectl", append(base, "delete", "statefulset", "message-broker", "--wait=true", "--cascade=foreground")...); err != nil {
			return err
		}
	}
	// A previous interrupted apply may have created the desired ClusterIP
	// Service; only remove the old immutable headless Service.
	output, err = run(ctx, "kubectl", append(base, "get", "service", "message-broker", "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "" {
		var service struct {
			Spec struct {
				ClusterIP string `json:"clusterIP"`
			}
		}
		if err := json.Unmarshal([]byte(output), &service); err != nil {
			return err
		}
		if service.Spec.ClusterIP == "None" {
			if _, err := run(ctx, "kubectl", append(base, "delete", "service", "message-broker", "--wait=true")...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *haMigration) restoreProviders(ctx context.Context, kubeconfig string, replicas int) error {
	if m.Phase == migrationRestored {
		return nil
	}
	if m.Phase != migrationBackedUp {
		return fmt.Errorf("HA migration has no verified backup")
	}
	provider := recoveryset.KubernetesInfrastructure{Kubeconfig: kubeconfig}
	manifest, err := recoveryset.Load(m.Backup)
	if err != nil {
		return err
	}
	if err := provider.Replace(ctx, m.Backup, manifest, m.Blob, m.Messaging, replicas); err != nil {
		return fmt.Errorf("HA provider restore: %w", err)
	}
	// This is the cutover commit point. Once application releases can start,
	// retries must not reapply old data or switch back to retained volumes.
	m.Phase = migrationRestored
	return m.save()
}

func migrateControlPlaneFiles(ctx context.Context, run cli.Runner, opts Options, resolved install.Resolved, valuesPath string) error {
	values, err := os.ReadFile(valuesPath)
	if err != nil {
		return err
	}
	var config struct {
		Image struct{ Repository, Tag, Digest string }
	}
	if err := yaml.Unmarshal(values, &config); err != nil {
		return err
	}
	imageRef := config.Image.Repository + ":" + config.Image.Tag
	if config.Image.Tag == "" && config.Image.Digest == "" {
		for _, image := range resolved.OCIImages {
			if strings.HasPrefix(image.Name, config.Image.Repository+":") {
				imageRef = image.Name
				break
			}
		}
	}
	if config.Image.Digest != "" {
		imageRef = config.Image.Repository + "@" + config.Image.Digest
	}
	// The application image can have a signed tag; require that exact resolved
	// OCI reference rather than introducing a runtime image dependency.
	signed := false
	for _, image := range resolved.OCIImages {
		if image.Name == imageRef {
			signed = true
			break
		}
	}
	if !signed {
		return fmt.Errorf("control-plane migration image is not selected from signed OCI inputs")
	}
	base := []string{"--kubeconfig", opts.KubeconfigPath, "-n", opts.ChartNamespace}
	output, err := run(ctx, "kubectl", append(base, "get", "deployment", "controlplane", "-o", "json")...)
	if err != nil {
		return err
	}
	var deployment struct {
		Spec struct {
			Template struct {
				Metadata struct{ Labels map[string]string }
				Spec     map[string]any
			}
		}
	}
	if err := json.Unmarshal([]byte(output), &deployment); err != nil {
		return err
	}
	podSpec := deployment.Spec.Template.Spec
	containers, ok := podSpec["containers"].([]any)
	if !ok || len(containers) != 1 {
		return fmt.Errorf("unexpected legacy control-plane pod layout")
	}
	container, ok := containers[0].(map[string]any)
	if !ok {
		return fmt.Errorf("invalid control-plane container")
	}
	container["image"] = imageRef
	container["command"] = []string{"/appliance-server"}
	container["args"] = []string{"recovery", "migrate-shared-state"}
	container["imagePullPolicy"] = "Never"
	delete(container, "livenessProbe")
	delete(container, "startupProbe")
	// Same authenticated network-policy labels, but never advertise readiness
	// to the control-plane Service. No API listener is started.
	container["readinessProbe"] = map[string]any{"httpGet": map[string]any{"path": "/health/ready", "port": "internal"}}
	mounts, ok := container["volumeMounts"].([]any)
	if !ok {
		return fmt.Errorf("legacy control-plane mounts missing")
	}
	for _, mount := range mounts {
		entry, ok := mount.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid legacy control-plane volume mount")
		}
		if entry["name"] != "tmp" {
			entry["readOnly"] = true
		}
	}
	podSpec["restartPolicy"] = "Never"
	podSpec["automountServiceAccountToken"] = false
	delete(podSpec, "initContainers")
	if deployment.Spec.Template.Metadata.Labels == nil {
		return fmt.Errorf("control-plane labels missing")
	}
	deployment.Spec.Template.Metadata.Labels["zonited.com/ha-migration"] = "true"
	policy := map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "zon-ha-migrate-controlplane", "namespace": opts.ChartNamespace},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]string{"zonited.com/ha-migration": "true"}},
			"policyTypes": []string{"Egress"},
			"egress": []any{
				map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": "ace-infra"}}}}, "ports": []any{map[string]any{"protocol": "TCP", "port": 9000}, map[string]any{"protocol": "TCP", "port": 5432}}},
				map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": "kube-system"}}}}, "ports": []any{map[string]any{"protocol": "UDP", "port": 53}, map[string]any{"protocol": "TCP", "port": 53}}},
			},
		},
	}
	policyPayload, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	if _, err := cli.ExecInput(ctx, policyPayload, "kubectl", append(base, "apply", "-f", "-")...); err != nil {
		return err
	}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "zon-ha-migrate-controlplane", "namespace": opts.ChartNamespace, "labels": deployment.Spec.Template.Metadata.Labels}, "spec": podSpec}
	payload, err := json.Marshal(pod)
	if err != nil {
		return err
	}
	if _, err := cli.ExecInput(ctx, payload, "kubectl", append(base, "apply", "-f", "-")...); err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Minute)
	for {
		phase, err := run(ctx, "kubectl", append(base, "get", "pod", "zon-ha-migrate-controlplane", "-o", "jsonpath={.status.phase}")...)
		if err != nil {
			return err
		}
		switch strings.TrimSpace(phase) {
		case "Succeeded":
			if _, err := run(ctx, "kubectl", append(base, "delete", "pod", "zon-ha-migrate-controlplane", "--wait=true")...); err != nil {
				return err
			}
			_, err := run(ctx, "kubectl", append(base, "delete", "networkpolicy", "zon-ha-migrate-controlplane", "--ignore-not-found")...)
			return err
		case "Failed":
			return fmt.Errorf("control-plane shared-state migration pod failed; inspect zon-ha-migrate-controlplane logs")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("control-plane shared-state migration timed out")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
