package recoveryset

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

type RuntimeVolume struct {
	Namespace    string `json:"namespace"`
	Claim        string `json:"claim"`
	Size         string `json:"size"`
	StorageClass string `json:"storageClass"`
	Artifact     string `json:"artifact"`
}

type volumeContract struct {
	namespace, claim, release, releaseNamespace string
	uid                                         int
}

func volumeContracts() []volumeContract {
	return []volumeContract{
		{"ace-control", "controlplane-data", "appliance", "ace-control", hostdirs.ControlPlaneDirOwnerUID},
		{"ace-apps", "automation-runtime-data", "appliance-ace-apps", "ace-control", hostdirs.AutomationRuntimeDirOwnerUID},
		{"artifacts", "appliance-registry-data", "appliance-registry", "artifacts", hostdirs.RegistryDirOwnerUID},
		{"inference", "open-webui-data", "appliance-inference", "inference", 10011},
	}
}
func lookupVolume(namespace, claim string) (volumeContract, bool) {
	for _, contract := range volumeContracts() {
		if contract.namespace == namespace && contract.claim == claim {
			return contract, true
		}
	}
	return volumeContract{}, false
}

var providerVolumePattern = regexp.MustCompile(`^(platform-postgres-ha-[0-9]+|data(-ha)?-message-broker-[0-9]+|data-blob-storage-[0-9]+)$`)

var quantityPattern = regexp.MustCompile(`^[1-9][0-9]*(Ki|Mi|Gi|Ti)?$`)

func volumeArtifact(namespace, claim string) string {
	return "runtime/volumes/" + namespace + "-" + claim + ".tar"
}

func validateRuntimeVolumes(volumes []RuntimeVolume, m Manifest) error {
	seen := map[string]bool{}
	for _, v := range volumes {
		_, ok := lookupVolume(v.Namespace, v.Claim)
		if !ok || v.Artifact != volumeArtifact(v.Namespace, v.Claim) || !quantityPattern.MatchString(v.Size) || v.StorageClass != "local-path" || seen[v.Artifact] || !m.DeclaresArtifact(v.Artifact) {
			return fmt.Errorf("invalid portable volume %s/%s", v.Namespace, v.Claim)
		}
		seen[v.Artifact] = true
	}
	return nil
}

type claimSpec struct {
	AccessModes      []string `json:"accessModes"`
	StorageClassName *string  `json:"storageClassName"`
	VolumeName       string   `json:"volumeName"`
	Resources        struct {
		Requests map[string]string `json:"requests"`
	} `json:"resources"`
}
type observedClaim struct {
	Metadata struct {
		Name, Namespace string
		Annotations     map[string]string
	}
	Spec   claimSpec
	Status struct{ Phase string }
}

// CaptureRuntimeVolumes uses the signed PostGIS image as a restricted tar
// helper, mounting the quiesced RWO PVC read-only on its actual storage node.
// Static product host paths are exported via CaptureRuntimeTrees instead.
func CaptureRuntimeVolumes(ctx context.Context, run cli.Runner, kubeconfig, image, root string) ([]RuntimeVolume, []Artifact, error) {
	raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "pvc", "-A", "-o", "json")
	if err != nil {
		return nil, nil, err
	}
	var claims struct{ Items []observedClaim }
	if err := json.Unmarshal([]byte(raw), &claims); err != nil {
		return nil, nil, err
	}
	var volumes []RuntimeVolume
	var artifacts []Artifact
	for _, claim := range claims.Items {
		ns, name := claim.Metadata.Namespace, claim.Metadata.Name
		contract, ok := lookupVolume(ns, name)
		if !ok {
			if (ns == productconfig.MiniAppsNamespace || ns == productconfig.ControlPlaneAppsNamespace) && strings.HasPrefix(name, "mini-app-") && claim.Spec.StorageClassName != nil && *claim.Spec.StorageClassName == "" && claim.Spec.VolumeName == name+"-data-"+ns {
				continue
			}
			if ns == productconfig.InfrastructureNamespace && (name == "controlplane-database-data" || name == "blob-storage-data" || providerVolumePattern.MatchString(name)) {
				continue // covered by the logical provider snapshot, including retained prior-provider claims
			}
			if ns == productconfig.InferenceNamespace && name == "models" && claim.Spec.StorageClassName != nil && *claim.Spec.StorageClassName == "" {
				continue
			}
			for _, owned := range productconfig.ProductNamespaces("") {
				if ns == owned {
					return nil, nil, fmt.Errorf("recovery: persistent claim %s/%s has no portable recovery contract", ns, name)
				}
			}
			continue
		}
		if claim.Status.Phase != "Bound" || claim.Spec.StorageClassName == nil || *claim.Spec.StorageClassName != "local-path" || len(claim.Spec.AccessModes) != 1 || claim.Spec.AccessModes[0] != "ReadWriteOnce" || !quantityPattern.MatchString(claim.Spec.Resources.Requests["storage"]) {
			return nil, nil, fmt.Errorf("recovery: unsupported or unbound claim %s/%s", ns, name)
		}
		if claim.Metadata.Annotations["meta.helm.sh/release-name"] != contract.release || claim.Metadata.Annotations["meta.helm.sh/release-namespace"] != contract.releaseNamespace {
			return nil, nil, fmt.Errorf("recovery: claim %s/%s lacks expected Helm ownership", ns, name)
		}
		v := RuntimeVolume{Namespace: ns, Claim: name, Size: claim.Spec.Resources.Requests["storage"], StorageClass: *claim.Spec.StorageClassName, Artifact: volumeArtifact(ns, name)}
		path := filepath.Join(root, v.Artifact)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, nil, err
		}
		err := withVolumePod(ctx, run, kubeconfig, image, contract, "", true, func(name string) error {
			return cli.ExecToFile(ctx, path, "kubectl", "--kubeconfig", kubeconfig, "-n", ns, "exec", name, "--", "tar", "-C", "/data", "-cf", "-", ".")
		})
		if err != nil {
			return nil, nil, fmt.Errorf("capture %s/%s: %w", ns, name, err)
		}
		if err := validateVolumeTar(path); err != nil {
			return nil, nil, err
		}
		sum, err := ChecksumFile(path)
		if err != nil {
			return nil, nil, err
		}
		volumes = append(volumes, v)
		artifacts = append(artifacts, Artifact{Path: v.Artifact, SHA256: sum})
	}
	return volumes, artifacts, nil
}

func withVolumePod(ctx context.Context, run cli.Runner, kubeconfig, image string, c volumeContract, node string, readOnly bool, action func(string) error) error {
	if !strings.HasPrefix(image, "registry.local/postgis@sha256:") {
		return fmt.Errorf("recovery: signed recovery helper image required")
	}
	hash := sha256.Sum256([]byte(c.namespace + "/" + c.claim))
	name := "zon-recovery-volume-" + hex.EncodeToString(hash[:6])
	base := []string{"--kubeconfig", kubeconfig, "-n", c.namespace}
	old, err := run(ctx, "kubectl", append(base, "get", "pod", name, "--ignore-not-found", "-o", "json")...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(old) != "" {
		var pod struct {
			Metadata struct{ Labels map[string]string }
		}
		if json.Unmarshal([]byte(old), &pod) != nil || pod.Metadata.Labels["app.kubernetes.io/managed-by"] != "zonctl" {
			return fmt.Errorf("recovery helper pod name already occupied")
		}
		if _, err := run(ctx, "kubectl", append(base, "delete", "pod", name, "--wait=true")...); err != nil {
			return err
		}
	}
	spec := map[string]any{
		"restartPolicy": "Never", "automountServiceAccountToken": false,
		"securityContext": map[string]any{"runAsUser": c.uid, "runAsGroup": c.uid, "runAsNonRoot": true, "fsGroup": hostdirs.ApplianceSharedFSGID, "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": map[string]string{"type": "RuntimeDefault"}},
		"containers":      []any{map[string]any{"name": "archive", "image": image, "imagePullPolicy": "Never", "command": []string{"sh", "-ec", "sleep infinity"}, "securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": map[string]any{"drop": []string{"ALL"}}}, "volumeMounts": []any{map[string]any{"name": "data", "mountPath": "/data", "readOnly": readOnly}}}},
		"volumes":         []any{map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": c.claim, "readOnly": readOnly}}},
	}
	if node != "" {
		spec["nodeSelector"] = map[string]string{"kubernetes.io/hostname": node}
	}
	if err := createProtectedObject(ctx, run, kubeconfig, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": c.namespace, "labels": map[string]string{"app.kubernetes.io/managed-by": "zonctl"}}, "spec": spec}); err != nil {
		return err
	}
	defer run(context.WithoutCancel(ctx), "kubectl", append(base, "delete", "pod", name, "--ignore-not-found", "--wait=true")...)
	if _, err := run(ctx, "kubectl", append(base, "wait", "--for=condition=Ready", "pod/"+name, "--timeout=180s")...); err != nil {
		return err
	}
	return action(name)
}

// RestoreRuntimeVolumes creates only known dynamic claims, with their chart
// ownership metadata. Fresh claims bind on the intended bootstrap node before
// any workload is deployed. A retry may replace only its own unserved claim.
func RestoreRuntimeVolumes(ctx context.Context, run cli.Runner, copy cli.FileInputRunner, kubeconfig, image, node, root, setID string, volumes []RuntimeVolume) error {
	if copy == nil {
		copy = cli.ExecFileInput
	}
	for _, v := range volumes {
		contract, ok := lookupVolume(v.Namespace, v.Claim)
		if !ok {
			return fmt.Errorf("unknown recovery volume")
		}
		path := filepath.Join(root, v.Artifact)
		if err := validateVolumeTar(path); err != nil {
			return err
		}
		if err := helm.EnsureNamespace(ctx, run, kubeconfig, v.Namespace, nil); err != nil {
			return err
		}
		raw, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", v.Namespace, "get", "pvc", v.Claim, "--ignore-not-found", "-o", "json")
		if err != nil {
			return err
		}
		if strings.TrimSpace(raw) != "" {
			var claim observedClaim
			if json.Unmarshal([]byte(raw), &claim) != nil || claim.Metadata.Annotations["zonited.com/recovery-set"] != setID {
				return fmt.Errorf("recovery refuses to overwrite existing claim %s/%s", v.Namespace, v.Claim)
			}
		} else {
			pvc := map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": v.Claim, "namespace": v.Namespace, "annotations": map[string]string{"zonited.com/recovery-set": setID, "meta.helm.sh/release-name": contract.release, "meta.helm.sh/release-namespace": contract.releaseNamespace}, "labels": map[string]string{"app.kubernetes.io/managed-by": "Helm"}}, "spec": map[string]any{"accessModes": []string{"ReadWriteOnce"}, "storageClassName": v.StorageClass, "resources": map[string]any{"requests": map[string]string{"storage": v.Size}}}}
			if err := createProtectedObject(ctx, run, kubeconfig, pvc); err != nil {
				return err
			}
		}
		err = withVolumePod(ctx, run, kubeconfig, image, contract, node, false, func(name string) error {
			// Only a freshly created, recovery-tagged, unserved claim can reach
			// this step. Retry clears its partial import under the same fence.
			importPath, cleanup, err := volumeImportArchive(path)
			if err != nil {
				return err
			}
			defer cleanup()
			if err := copy(ctx, importPath, "kubectl", "--kubeconfig", kubeconfig, "-n", v.Namespace, "exec", "-i", name, "--", "sh", "-ec", "find /data -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +; tar -C /data --no-same-owner --same-permissions --no-overwrite-dir -xf -"); err != nil {
				return err
			}
			verified, err := os.CreateTemp(filepath.Dir(path), ".volume-verified-*")
			if err != nil {
				return err
			}
			verified.Close()
			defer os.Remove(verified.Name())
			if err := cli.ExecToFile(ctx, verified.Name(), "kubectl", "--kubeconfig", kubeconfig, "-n", v.Namespace, "exec", name, "--", "tar", "-C", "/data", "-cf", "-", "."); err != nil {
				return err
			}
			return compareVolumeArchives(path, verified.Name())
		})
		if err != nil {
			return fmt.Errorf("restore %s/%s: %w", v.Namespace, v.Claim, err)
		}
	}
	return nil
}

// Reject traversal and writes through symlink paths before a restricted
// recovery pod receives any archive bytes. Hardlinks must target regular
// entries within the same declared tree.
// volumeImportArchive leaves the Kubernetes-provisioned mount root under
// Kubernetes control. GNU tar can attempt to change its mode even with
// --no-overwrite-dir; the restricted service UID must restore only children.
func volumeImportArchive(source string) (string, func(), error) {
	input, err := os.Open(source)
	if err != nil {
		return "", nil, err
	}
	defer input.Close()
	output, err := os.CreateTemp(filepath.Dir(source), ".volume-import-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.Remove(output.Name()) }
	success := false
	defer func() {
		_ = output.Close()
		if !success {
			cleanup()
		}
	}()
	reader, writer := tar.NewReader(input), tar.NewWriter(output)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		if filepath.Clean(header.Name) == "." {
			continue
		}
		if err := writer.WriteHeader(header); err != nil {
			return "", nil, err
		}
		if _, err := io.Copy(writer, reader); err != nil {
			return "", nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return "", nil, err
	}
	if err := output.Close(); err != nil {
		return "", nil, err
	}
	success = true
	return output.Name(), cleanup, nil
}

type volumeEntry struct {
	Kind   byte
	Mode   int64
	Link   string
	SHA256 string
}

func validateVolumeTar(path string) error {
	_, err := readVolumeArchive(path)
	return err
}

func compareVolumeArchives(source, restored string) error {
	expected, err := readVolumeArchive(source)
	if err != nil {
		return err
	}
	actual, err := readVolumeArchive(restored)
	if err != nil {
		return err
	}
	// The PVC root is provisioned by Kubernetes; its ownership and mode are
	// checked by the installer. Every child must retain its type, mode and data.
	delete(expected, ".")
	delete(actual, ".")
	if !maps.Equal(expected, actual) {
		return fmt.Errorf("restored persistent volume contents differ from recovery artifact")
	}
	return nil
}

func readVolumeArchive(path string) (map[string]volumeEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	entries := map[string]volumeEntry{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := filepath.Clean(h.Name)
		canonical := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		_, exists := entries[name]
		if !filepath.IsLocal(name) || (name == "." && h.Typeflag != tar.TypeDir) || exists || (name != "." && name != canonical) {
			return nil, fmt.Errorf("unsafe volume archive member")
		}
		entry := volumeEntry{Kind: h.Typeflag, Mode: h.Mode}
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg, tar.TypeRegA:
			entry.Kind = tar.TypeReg
			hash := sha256.New()
			if _, err := io.Copy(hash, tr); err != nil {
				return nil, err
			}
			entry.SHA256 = hex.EncodeToString(hash.Sum(nil))
		case tar.TypeSymlink:
			entry.Link = h.Linkname
		case tar.TypeLink:
			entry.Link = filepath.Clean(h.Linkname)
			if !filepath.IsLocal(entry.Link) {
				return nil, fmt.Errorf("unsafe volume hardlink")
			}
		default:
			return nil, fmt.Errorf("unsupported volume archive member")
		}
		entries[name] = entry
	}
	for name, entry := range entries {
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			if ancestor, ok := entries[parent]; !ok || ancestor.Kind != tar.TypeDir {
				return nil, fmt.Errorf("unsafe volume archive parent")
			}
		}
		if entry.Kind == tar.TypeLink {
			target, ok := entries[entry.Link]
			if !ok || target.Kind != tar.TypeReg {
				return nil, fmt.Errorf("unsafe volume hardlink target")
			}
			entries[name] = target
		}
	}
	return entries, nil
}
