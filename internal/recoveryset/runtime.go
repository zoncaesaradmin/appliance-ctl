package recoveryset

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

const RuntimeManifestPath = "runtime-state.json"
const RuntimeFormat = "zon.recovery-runtime/v1"

// RuntimeState is stored only inside a portable encrypted recovery set.
// Site-specific Kubernetes join credentials and provider passwords are
// reconciled on the fresh cluster. Application identity keys are retained.
type RuntimeState struct {
	Format              string                              `json:"format"`
	SetID               string                              `json:"setId"`
	ApplianceInstanceID string                              `json:"applianceInstanceId"`
	Secrets             []RuntimeSecret                     `json:"secrets"`
	Trees               []RuntimeTree                       `json:"trees,omitempty"`
	Volumes             []RuntimeVolume                     `json:"volumes,omitempty"`
	EtcdSnapshot        string                              `json:"etcdSnapshot,omitempty"`
	EtcdToken           string                              `json:"etcdToken,omitempty"`
	SourceGeoSnapshot   *deploymentconfig.GeoSnapshotPolicy `json:"-"`
}

type RuntimeSecret struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	Data      map[string][]byte `json:"data"`
}

type RuntimeTree struct {
	Name     string `json:"name"`
	Artifact string `json:"artifact"`
}

type secretTarget struct {
	namespace, name, release string
	required                 bool
}

func runtimeSecretTargets() []secretTarget {
	return []secretTarget{
		{productconfig.InfrastructureNamespace, "blob-storage-credentials", "appliance-ace-infra", true},
		{productconfig.InfrastructureNamespace, "controlplane-database-connection", "appliance-ace-infra", true},
		{productconfig.InfrastructureNamespace, "geo-database-connection", "appliance-ace-infra", false},
		{productconfig.InfrastructureNamespace, "provider-database-connection", "appliance-ace-infra", false},
		{productconfig.InfrastructureNamespace, "offering-database-connection", "appliance-ace-infra", false},
		{productconfig.DefaultControlPlaneNamespace, "appliance-keys", "", true},
		{productconfig.DefaultControlPlaneNamespace, "appliance-ca", "", true},
		{productconfig.DefaultControlPlaneNamespace, "appliance-tls", "", false},
		{productconfig.ControlPlaneAppsNamespace, "application-identity-secrets", "", false},
		{productconfig.ApplicationCoreNamespace, "auth-service-secrets", "", false},
		{productconfig.ControlPlaneAppsNamespace, "channel-integration-runtime", "", false},
		{productconfig.InferenceNamespace, "inference-gateway-open-webui", "appliance-inference", false},
	}
}

func secretContract(namespace, name string) (secretTarget, bool) {
	for _, target := range runtimeSecretTargets() {
		if target.namespace == namespace && target.name == name {
			return target, true
		}
	}
	return secretTarget{}, false
}

func runtimeTreeTargets() map[string]string {
	return map[string]string{
		"mini-apps":        hostdirs.MiniAppsDataDir,
		"geo-snapshots":    hostdirs.GeoSnapshotDir,
		"metadata-bundles": hostdirs.MetadataBundlesDir,
		"inference-models": hostdirs.InferenceModelsDir,
		"workspaces":       "/data/zon/workspaces",
	}
}

func CaptureRuntimeSecrets(ctx context.Context, run cli.Runner, kubeconfig string) ([]RuntimeSecret, error) {
	var result []RuntimeSecret
	for _, target := range runtimeSecretTargets() {
		raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", target.namespace, "get", "secret", target.name, "--ignore-not-found", "-o", "json")
		if err != nil {
			return nil, fmt.Errorf("recovery: inspect Secret %s/%s", target.namespace, target.name)
		}
		if strings.TrimSpace(raw) == "" && target.name == "appliance-tls" {
			custom, err := ingressTLSName(ctx, run, kubeconfig, target.namespace)
			if err != nil {
				return nil, err
			}
			if custom != "" && custom != target.name {
				raw, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", target.namespace, "get", "secret", custom, "-o", "json")
				if err != nil {
					return nil, fmt.Errorf("recovery: read configured ingress TLS certificate")
				}
			}
		}
		if strings.TrimSpace(raw) == "" {
			if target.required {
				return nil, fmt.Errorf("recovery: required Secret %s/%s missing", target.namespace, target.name)
			}
			continue
		}
		var s struct {
			Type string
			Data map[string][]byte
		}
		if json.Unmarshal([]byte(raw), &s) != nil || len(s.Data) == 0 {
			return nil, fmt.Errorf("recovery: invalid Secret %s/%s", target.namespace, target.name)
		}
		result = append(result, RuntimeSecret{Namespace: target.namespace, Name: target.name, Type: s.Type, Data: s.Data})
	}
	return result, nil
}

func (r RuntimeState) Secret(namespace, name string) (RuntimeSecret, bool) {
	for _, s := range r.Secrets {
		if s.Namespace == namespace && s.Name == name {
			return s, true
		}
	}
	return RuntimeSecret{}, false
}

func (r RuntimeState) Validate(m Manifest, installed *state.InstalledState) error {
	if r.Format != RuntimeFormat || r.SetID != m.ID || installed == nil || r.ApplianceInstanceID == "" || r.ApplianceInstanceID != installed.ApplianceInstanceID {
		return fmt.Errorf("recovery runtime identity mismatch")
	}
	seen := map[string]bool{}
	for _, s := range r.Secrets {
		_, ok := secretContract(s.Namespace, s.Name)
		id := s.Namespace + "/" + s.Name
		if !ok || seen[id] || len(s.Data) == 0 || (s.Type != "Opaque" && s.Type != "kubernetes.io/tls" && !(s.Namespace == productconfig.InfrastructureNamespace && strings.HasSuffix(s.Name, "-database-connection") && s.Type == "kubernetes.io/basic-auth")) {
			return fmt.Errorf("recovery: invalid runtime Secret %s", id)
		}
		if err := validateSecretData(s); err != nil {
			return err
		}
		seen[id] = true
	}
	for _, target := range runtimeSecretTargets() {
		if target.required && !seen[target.namespace+"/"+target.name] {
			return fmt.Errorf("recovery: runtime Secret %s/%s omitted", target.namespace, target.name)
		}
	}
	targets := runtimeTreeTargets()
	seen = map[string]bool{}
	for _, tree := range r.Trees {
		if targets[tree.Name] == "" || seen[tree.Name] || tree.Artifact != "runtime/trees/"+tree.Name+".tar" || !m.DeclaresArtifact(tree.Artifact) {
			return fmt.Errorf("recovery: invalid runtime tree %s", tree.Name)
		}
		seen[tree.Name] = true
	}
	for _, app := range installed.Components.MiniApps {
		if !seen["mini-apps"] {
			return fmt.Errorf("recovery: mini-app data for %s omitted", app.ID)
		}
	}
	if err := validateRuntimeVolumes(r.Volumes, m); err != nil {
		return err
	}
	if installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 && r.EtcdSnapshot == "" {
		return fmt.Errorf("recovery: native etcd snapshot missing")
	}
	if (r.EtcdSnapshot == "") != (r.EtcdToken == "") {
		return fmt.Errorf("recovery: etcd snapshot and token must be paired")
	}
	for _, name := range []string{r.EtcdSnapshot, r.EtcdToken} {
		if name != "" && !m.DeclaresArtifact(name) {
			return fmt.Errorf("recovery: etcd artifact is not declared")
		}
	}
	return nil
}

func LoadRuntime(root string, manifest Manifest, installed *state.InstalledState) (RuntimeState, error) {
	if !manifest.DeclaresArtifact(RuntimeManifestPath) {
		return RuntimeState{}, fmt.Errorf("recovery set has no portable runtime state")
	}
	data, err := os.ReadFile(filepath.Join(root, RuntimeManifestPath))
	if err != nil {
		return RuntimeState{}, err
	}
	var runtime RuntimeState
	if err := json.Unmarshal(data, &runtime); err != nil {
		return RuntimeState{}, fmt.Errorf("recovery: decode runtime state")
	}
	if err := runtime.Validate(manifest, installed); err != nil {
		return RuntimeState{}, err
	}
	for _, volume := range runtime.Volumes {
		if err := validateVolumeTar(filepath.Join(root, volume.Artifact)); err != nil {
			return RuntimeState{}, err
		}
	}
	runtime.SourceGeoSnapshot = installed.GeoSnapshot
	return runtime, nil
}

func SaveRuntime(root string, r RuntimeState) (Artifact, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return Artifact{}, err
	}
	path := filepath.Join(root, RuntimeManifestPath)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return Artifact{}, err
	}
	sum, err := ChecksumFile(path)
	return Artifact{Path: RuntimeManifestPath, SHA256: sum}, err
}

// RestoreRuntimeSecrets seeds only the canonical product secrets. A fresh
// installation must not overwrite a different secret already on the target.
func RestoreRuntimeSecrets(ctx context.Context, run cli.Runner, kubeconfig string, r RuntimeState) error {
	return restoreSecrets(ctx, run, kubeconfig, r, false)
}

// AdaptDatabaseSecrets keeps the original passwords while adapting the internal
// database connection identity to the destination provider. These fields mirror
// the signed chart's postgresConnectionSecret contract; Helm reconciles the same
// passwords, DSNs, and basic-auth username when the target provider starts.
func (r *RuntimeState) AdaptDatabaseSecrets(cnpg bool) error {
	service, sslMode := "platform-postgres", "disable"
	if cnpg {
		service, sslMode = "platform-postgres-ha-rw", "require"
	}
	for i := range r.Secrets {
		s := &r.Secrets[i]
		if s.Namespace != productconfig.InfrastructureNamespace || !strings.HasSuffix(s.Name, "-database-connection") {
			continue
		}
		role := strings.TrimSuffix(s.Name, "-database-connection")
		database := role
		if role == "geo" {
			database = "geodata"
		}
		// Verify the source DSN is a product database connection before changing
		// it; never print credentials or accept an arbitrary external endpoint.
		old, err := url.Parse(string(s.Data["dsn"]))
		if err != nil || old.Scheme != "postgresql" || old.User == nil || old.User.Username() != role || old.Path != "/"+database {
			return fmt.Errorf("recovery: invalid source database connection for %s", s.Name)
		}
		if old.Hostname() != "platform-postgres.ace-infra.svc.cluster.local" && old.Hostname() != "platform-postgres-ha-rw.ace-infra.svc.cluster.local" {
			return fmt.Errorf("recovery: unsupported source database endpoint")
		}
		password, ok := old.User.Password()
		if !ok || password != string(s.Data["password"]) {
			return fmt.Errorf("recovery: inconsistent database credentials for %s", s.Name)
		}
		s.Data["dsn"] = []byte(fmt.Sprintf("postgresql://%s:%s@%s.%s.svc.cluster.local:5432/%s?sslmode=%s", role, password, service, s.Namespace, database, sslMode))
		s.Type = "Opaque"
		if cnpg {
			s.Type = "kubernetes.io/basic-auth"
		}
		if cnpg || role != "controlplane" {
			s.Data["username"] = []byte(role)
		} else {
			delete(s.Data, "username")
		}
	}
	return nil
}

func RestoreProviderSecrets(ctx context.Context, run cli.Runner, kubeconfig string, r RuntimeState) error {
	return restoreSecrets(ctx, run, kubeconfig, r, true)
}
func restoreSecrets(ctx context.Context, run cli.Runner, kubeconfig string, r RuntimeState, providers bool) error {
	for _, s := range r.Secrets {
		if (s.Namespace == productconfig.InfrastructureNamespace) != providers {
			continue
		}
		// Leaf certificates are reissued for the target's LAN addresses.
		// Channel runtime is restored using the existing protected-file path.
		if s.Name == "appliance-tls" || s.Name == "channel-integration-runtime" {
			continue
		}
		target, ok := secretContract(s.Namespace, s.Name)
		if !ok {
			return fmt.Errorf("recovery: unknown runtime Secret")
		}
		raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", s.Namespace, "get", "secret", s.Name, "--ignore-not-found", "-o", "json")
		if err != nil {
			return fmt.Errorf("recovery: inspect target Secret %s/%s", s.Namespace, s.Name)
		}
		if raw != "" {
			var existing struct {
				Data map[string][]byte
				Type string
			}
			if json.Unmarshal([]byte(raw), &existing) != nil || existing.Type != s.Type || !maps.EqualFunc(existing.Data, s.Data, func(a, b []byte) bool { return string(a) == string(b) }) {
				return fmt.Errorf("recovery: target Secret %s/%s conflicts with backup", s.Namespace, s.Name)
			}
			continue
		}
		metadata := map[string]any{"name": s.Name, "namespace": s.Namespace}
		if target.release != "" {
			releaseNamespace := s.Namespace
			if providers {
				releaseNamespace = productconfig.DefaultControlPlaneNamespace
			}
			metadata["annotations"] = map[string]string{"meta.helm.sh/release-name": target.release, "meta.helm.sh/release-namespace": releaseNamespace}
			labels := map[string]string{"app.kubernetes.io/managed-by": "Helm"}
			if s.Type == "kubernetes.io/basic-auth" {
				labels["cnpg.io/reload"] = "true"
			}
			metadata["labels"] = labels
		}
		object := map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": metadata, "type": s.Type, "data": s.Data}
		if err := createProtectedObject(ctx, run, kubeconfig, object); err != nil {
			return fmt.Errorf("recovery: restore Secret %s/%s failed", s.Namespace, s.Name)
		}
	}
	return nil
}

func createProtectedObject(ctx context.Context, run cli.Runner, kubeconfig string, object any) error {
	data, err := json.Marshal(object)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("", "zon-recovery-resource-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	_, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "create", "-f", file.Name())
	return err
}

func validateSecretData(s RuntimeSecret) error {
	var keys []string
	switch s.Name {
	case "appliance-keys":
		keys = []string{"session_ed25519_private.key", "registry_ed25519_private.key", "api_token_pepper.key", "refresh_pepper.key", "cursor_hmac.key", "configuration_archive.key"}
	case "appliance-ca":
		keys = []string{"ca.crt", "ca.key"}
	case "appliance-tls":
		keys = []string{"tls.crt", "tls.key"}
	case "application-identity-secrets", "auth-service-secrets":
		keys = []string{"otp-key", "rate-key", "internal-key", "delivery-key"}
	case "channel-integration-runtime":
		keys = []string{"runtime.json"}
	case "inference-gateway-open-webui":
		keys = []string{"WEBUI_SECRET_KEY"}
	case "blob-storage-credentials":
		keys = []string{"accessKey", "secretKey"}
	default:
		keys = []string{"dsn", "password"}
	}
	for _, key := range keys {
		if len(s.Data[key]) == 0 {
			return fmt.Errorf("recovery: required key %s missing in Secret %s/%s", key, s.Namespace, s.Name)
		}
	}
	return nil
}

func ingressTLSName(ctx context.Context, run cli.Runner, kubeconfig, namespace string) (string, error) {
	raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "get", "ingressroutes.traefik.io", "-o", "json")
	if err != nil {
		return "", fmt.Errorf("recovery: inspect ingress TLS configuration")
	}
	var routes struct {
		Items []struct {
			Spec struct{ TLS struct{ SecretName string } }
		}
	}
	if json.Unmarshal([]byte(raw), &routes) != nil {
		return "", fmt.Errorf("recovery: invalid ingress route inventory")
	}
	name := ""
	for _, route := range routes.Items {
		candidate := route.Spec.TLS.SecretName
		if candidate == "" {
			continue
		}
		if name != "" && candidate != name {
			return "", fmt.Errorf("recovery: multiple ingress TLS secrets require a qualified recovery mapping")
		}
		name = candidate
	}
	return name, nil
}
