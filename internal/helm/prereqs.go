package helm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
)

const (
	sessionPrivateFile       = "session_ed25519_private.key"
	registryPrivateFile      = "registry_ed25519_private.key"
	registryPublicFile       = "registry_ed25519_public.pem"
	apiTokenPepperFile       = "api_token_pepper.key"
	refreshPepperFile        = "refresh_pepper.key"
	cursorHMACFile           = "cursor_hmac.key"
	configurationArchiveFile = "configuration_archive.key"
	pepperLength             = 32
)

// requiredKeysSecretFiles is the exact set control-plane LoadOrGenerate expects
// under the mounted keys directory. Installer-managed secrets are read-only in
// the pod, so every name here must be pre-generated; missing files crash the
// process when it tries to generate into a read-only Secret volume.
var requiredKeysSecretFiles = []string{
	sessionPrivateFile,
	registryPrivateFile,
	apiTokenPepperFile,
	refreshPepperFile,
	cursorHMACFile,
	configurationArchiveFile,
}

// replicatedKeysSecretFiles is the material consumed by workloads outside the
// control-plane namespace. automation-runtime verifies its internal caller
// token with this one pepper; session, registry, cursor, and configuration
// archive keys remain control-plane local.
var replicatedKeysSecretFiles = []string{
	apiTokenPepperFile,
}

type chartPrereqs struct {
	KeysSecretName string
}

type secretJSON struct {
	Data map[string]string `json:"data"`
}

// EnsureRegistryPublicKeySecret derives the registry verification key from
// the control-plane signing seed and creates a target Secret containing only
// public material. The private seed never leaves its original Secret.
func EnsureRegistryPublicKeySecret(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, sourceSecret, targetNamespace, targetSecret string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	check := evidence.Check{
		ID:       "chart-prereq-secret-" + evidence.SanitizeIDSegment(targetSecret),
		Category: "chart", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	}
	if err := EnsureNamespace(ctx, run, kubeconfig, targetNamespace, nil); err != nil {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, err
	}
	// Read via -o json + map lookup. Secret keys contain dots
	// (registry_ed25519_private.key); kubectl jsonpath treats dots as field
	// separators and bracket forms are version-fragile.
	fileBytes, err := readSecretData(ctx, run, kubeconfig, sourceNamespace, sourceSecret, registryPrivateFile)
	if err != nil {
		check.Status, check.Message = evidence.StatusFail, "control-plane registry signing key is unavailable"
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: read registry signing seed from control-plane Secret: %w", err)
	}
	seed, err := decodeEd25519Seed(fileBytes)
	if err != nil {
		return prepared, fmt.Errorf("helm: registry signing key must contain a base64 Ed25519 seed: %w", err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return prepared, fmt.Errorf("helm: marshal registry public key: %w", err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	existing, existingErr := readSecretData(ctx, run, kubeconfig, targetNamespace, targetSecret, registryPublicFile)
	if existingErr == nil {
		if !bytes.Equal(existing, publicPEM) {
			check.Status, check.Message = evidence.StatusFail, "registry public verification Secret does not match the control-plane signing key"
			prepared.Checks = append(prepared.Checks, check)
			return prepared, fmt.Errorf("helm: registry public verification Secret is stale or invalid; refusing to start the artifact server")
		}
		check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("registry public verification Secret %s matches the control-plane signing key", targetSecret)
		prepared.Checks = append(prepared.Checks, check)
		return prepared, nil
	}
	if !secretNotFound(existingErr) {
		check.Status, check.Message = evidence.StatusFail, existingErr.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: inspect registry public verification Secret: %w", existingErr)
	}
	tempDir, err := os.MkdirTemp("", "appliance-registry-public-*")
	if err != nil {
		return prepared, fmt.Errorf("helm: create registry public-key temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	publicPath := filepath.Join(tempDir, registryPublicFile)
	if err := os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		return prepared, fmt.Errorf("helm: write registry public key: %w", err)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace,
		"create", "secret", "generic", targetSecret, "--from-file="+publicPath); err != nil && !secretAlreadyExists(err) {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: create registry public verification Secret: %w", err)
	}
	check.Status, check.Message = evidence.StatusPass, fmt.Sprintf("created registry public verification Secret %s without private material", targetSecret)
	prepared.Checks = append(prepared.Checks, check)
	prepared.cleanups = append(prepared.cleanups, func() error {
		return deleteSecret(ctx, run, kubeconfig, targetNamespace, targetSecret)
	})
	return prepared, nil
}

func readSecretData(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName, key string) ([]byte, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace,
		"get", "secret", secretName, "-o", "json")
	if err != nil {
		return nil, err
	}
	payload, err := extractJSONObject(out)
	if err != nil {
		return nil, fmt.Errorf("parse Secret %s/%s JSON: %w", namespace, secretName, err)
	}
	var secret secretJSON
	if err := json.Unmarshal(payload, &secret); err != nil {
		return nil, fmt.Errorf("decode Secret %s/%s JSON: %w", namespace, secretName, err)
	}
	encoded, ok := secret.Data[key]
	if !ok || strings.TrimSpace(encoded) == "" {
		return nil, fmt.Errorf("Secret %s/%s missing data key %q", namespace, secretName, key)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode Secret %s/%s key %q: %w", namespace, secretName, key, err)
	}
	return raw, nil
}

func extractJSONObject(out string) ([]byte, error) {
	start := strings.Index(out, "{")
	end := strings.LastIndex(out, "}")
	if start < 0 || end < start {
		return nil, fmt.Errorf("no JSON object in command output")
	}
	return []byte(out[start : end+1]), nil
}

// decodeEd25519Seed accepts the installer-managed format (base64 text of a
// 32-byte seed) and also a raw 32-byte seed for resilience.
func decodeEd25519Seed(fileBytes []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(fileBytes)
	if len(trimmed) == ed25519.SeedSize {
		seed := make([]byte, ed25519.SeedSize)
		copy(seed, trimmed)
		return seed, nil
	}
	seed, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed length %d, want %d", len(seed), ed25519.SeedSize)
	}
	return seed, nil
}

// PreparedRelease captures prerequisite evidence plus any cleanup the
// installer/upgrader should run if a later step fails. The cleanup is
// intentionally idempotent so reruns can reuse the same code path.
type PreparedRelease struct {
	Checks []evidence.Check
	// Changed reports that this preparation created or updated an object that
	// an already-running workload may have to reload. It is intentionally
	// separate from Checks so callers can make a deterministic rollout decision
	// without parsing human-readable evidence messages.
	Changed  bool
	cleanups []func() error
}

// Cleanup runs release-prerequisite rollback in reverse order and returns
// every encountered cleanup error, if any.
func (p PreparedRelease) Cleanup() error {
	var errs []error
	for i := len(p.cleanups) - 1; i >= 0; i-- {
		if err := p.cleanups[i](); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// EnsureReleasePrereqs makes a release namespace usable and provisions any
// installer-managed Kubernetes objects the chart values declare. This is
// shared by both install and upgrade so reruns behave consistently.
func EnsureReleasePrereqs(ctx context.Context, run cli.Runner, kubeconfig string, rel ChartRelease) (PreparedRelease, error) {
	if err := EnsureNamespace(ctx, run, kubeconfig, rel.Namespace, rel.NamespaceLabels); err != nil {
		return PreparedRelease{}, err
	}
	if strings.TrimSpace(rel.ValuesPath) == "" {
		return PreparedRelease{}, nil
	}

	prereqs, err := loadChartPrereqs(rel.ValuesPath)
	if err != nil {
		return PreparedRelease{}, err
	}

	prepared := PreparedRelease{}
	keysSecretCreated, secretCheck, err := ensureKeysSecret(ctx, run, kubeconfig, rel.Namespace, prereqs.KeysSecretName)
	prepared.Checks = append(prepared.Checks, secretCheck)
	if err != nil {
		return prepared, err
	}
	if keysSecretCreated {
		prepared.cleanups = append(prepared.cleanups, func() error {
			return deleteSecret(ctx, run, kubeconfig, rel.Namespace, prereqs.KeysSecretName)
		})
	}

	return prepared, nil
}

func loadChartPrereqs(valuesPath string) (chartPrereqs, error) {
	values, err := loadChartValues(valuesPath)
	if err != nil {
		return chartPrereqs{}, err
	}

	return chartPrereqs{
		KeysSecretName: values.Secrets.KeysSecretName,
	}, nil
}

func ensureKeysSecret(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName string) (bool, evidence.Check, error) {
	check := evidence.Check{
		ID:              "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName),
		Category:        "chart",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	if secretName == "" {
		check.Status = evidence.StatusSkipped
		check.Message = "chart values do not request an installer-managed keys secret"
		return false, check, nil
	}

	deadline := time.Now().Add(namespaceReadyTimeout)
	for {
		if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", secretName); err == nil {
			if err := ensureKeysSecretComplete(ctx, run, kubeconfig, namespace, secretName); err != nil {
				check.Status = evidence.StatusFail
				check.Message = err.Error()
				return false, check, err
			}
			check.Status = evidence.StatusPass
			check.Message = fmt.Sprintf("installer-managed keys secret %s already present with required key material", secretName)
			return false, check, nil
		} else if !secretNotFound(err) && !namespaceTerminating(err) && !isTransientKubeError(err) {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return false, check, fmt.Errorf("helm: inspect installer-managed keys secret %s: %w", secretName, err)
		}

		if err := EnsureNamespace(ctx, run, kubeconfig, namespace, nil); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return false, check, err
		}

		tempDir, err := os.MkdirTemp("", "appliance-keys-*")
		if err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return false, check, fmt.Errorf("helm: create temp dir for keys secret: %w", err)
		}

		createErr := func() error {
			defer os.RemoveAll(tempDir)

			if err := writeKeysSecretFiles(tempDir); err != nil {
				return fmt.Errorf("helm: prepare keys secret files: %w", err)
			}

			args := []string{
				"--kubeconfig", kubeconfig,
				"--namespace", namespace,
				"create", "secret", "generic", secretName,
			}
			for _, name := range requiredKeysSecretFiles {
				args = append(args, "--from-file="+filepath.Join(tempDir, name))
			}
			_, err := run(ctx, "kubectl", args...)
			return err
		}()
		if createErr == nil || secretAlreadyExists(createErr) {
			if secretAlreadyExists(createErr) {
				if err := ensureKeysSecretComplete(ctx, run, kubeconfig, namespace, secretName); err != nil {
					check.Status = evidence.StatusFail
					check.Message = err.Error()
					return false, check, err
				}
				check.Status = evidence.StatusPass
				check.Message = fmt.Sprintf("installer-managed keys secret %s already present with required key material", secretName)
				return false, check, nil
			}
			check.Status = evidence.StatusPass
			check.Message = fmt.Sprintf("created installer-managed keys secret %s", secretName)
			return true, check, nil
		}
		if !namespaceTerminating(createErr) && !isTransientKubeError(createErr) {
			check.Status = evidence.StatusFail
			check.Message = createErr.Error()
			return false, check, fmt.Errorf("helm: create installer-managed keys secret %s: %w", secretName, createErr)
		}
		if time.Now().After(deadline) {
			check.Status = evidence.StatusFail
			check.Message = createErr.Error()
			return false, check, fmt.Errorf("helm: create installer-managed keys secret %s: %w", secretName, createErr)
		}
		if err := waitNamespaceRetry(ctx); err != nil {
			check.Status = evidence.StatusFail
			check.Message = err.Error()
			return false, check, err
		}
	}
}

// ensureKeysSecretComplete loads the existing keys secret and patches in any
// required files that an older installer omitted (for example cursor_hmac.key).
// Existing key material is never rotated; only missing names are generated.
func ensureKeysSecretComplete(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName string) error {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace,
		"get", "secret", secretName, "-o", "json")
	if err != nil {
		return fmt.Errorf("helm: read installer-managed keys secret %s: %w", secretName, err)
	}
	payload, err := extractJSONObject(out)
	if err != nil {
		return fmt.Errorf("helm: parse installer-managed keys secret %s: %w", secretName, err)
	}
	var secret secretJSON
	if err := json.Unmarshal(payload, &secret); err != nil {
		return fmt.Errorf("helm: decode installer-managed keys secret %s: %w", secretName, err)
	}
	if secret.Data == nil {
		secret.Data = map[string]string{}
	}

	missing := make([]string, 0, len(requiredKeysSecretFiles))
	for _, name := range requiredKeysSecretFiles {
		if strings.TrimSpace(secret.Data[name]) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}

	patchData := make(map[string]string, len(missing))
	for _, name := range missing {
		raw, err := generateKeysSecretFileContent(name)
		if err != nil {
			return fmt.Errorf("helm: generate missing key material %s: %w", name, err)
		}
		// Secret.data values are base64-encoded file bytes.
		patchData[name] = base64.StdEncoding.EncodeToString(raw)
	}
	body, err := json.Marshal(map[string]any{"data": patchData})
	if err != nil {
		return fmt.Errorf("helm: marshal keys secret patch: %w", err)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace,
		"patch", "secret", secretName, "--type", "merge", "-p", string(body)); err != nil {
		return fmt.Errorf("helm: patch installer-managed keys secret %s with missing files %v: %w", secretName, missing, err)
	}
	return nil
}

func deleteSecret(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName string) error {
	if secretName == "" {
		return nil
	}
	_, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "delete", "secret", secretName, "--ignore-not-found")
	if err != nil {
		return fmt.Errorf("helm: delete installer-managed keys secret %s: %w", secretName, err)
	}
	return nil
}

// applyOpaqueSecretData replaces the data payload of an installer-managed
// Secret through a protected temporary manifest. Secret values never appear
// in kubectl arguments or evidence output.
func applyOpaqueSecretData(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName string, data map[string]string) error {
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]string{"name": secretName, "namespace": namespace},
		"type":     "Opaque",
		"data":     data,
	})
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp("", "zon-secret-*.json")
	if err != nil {
		return err
	}
	manifestPath := tmpFile.Name()
	defer os.Remove(manifestPath)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(manifest); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_, err = run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", manifestPath)
	return err
}

// EnsureSecretFromFile installs a protected operator-provided file as a
// namespaced Secret without putting its contents in command arguments or logs.
func EnsureSecretFromFile(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName, key, path string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return prepared, fmt.Errorf("helm: secret source file %s is missing or not regular", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return prepared, fmt.Errorf("helm: secret source file %s must not be group/world accessible", path)
	}
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(secretName) == "" || strings.TrimSpace(key) == "" {
		return prepared, fmt.Errorf("helm: secret source namespace, name, and key are required")
	}
	runtime, err := os.ReadFile(path)
	if err != nil {
		return prepared, fmt.Errorf("helm: read secret source file %s: %w", path, err)
	}
	existing, getErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", secretName, "-o", "json")
	if getErr == nil {
		var current secretJSON
		if payloadErr := json.Unmarshal([]byte(existing), &current); payloadErr != nil {
			return prepared, fmt.Errorf("helm: parse Secret %s/%s: %w", namespace, secretName, payloadErr)
		}
		want := base64.StdEncoding.EncodeToString(runtime)
		if current.Data[key] == want {
			prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "operator-provided channel integration Secret already matches the supplied file", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
			return prepared, nil
		}
		// The supplied protected file is authoritative on an upgrade. Apply a
		// complete Secret manifest so a newly added provider channel or changed
		// template is not masked by a stale Secret from an older install.
		previousData := make(map[string]string, len(current.Data))
		for name, value := range current.Data {
			previousData[name] = value
		}
		if err := applyOpaqueSecretData(ctx, run, kubeconfig, namespace, secretName, map[string]string{key: want}); err != nil {
			return prepared, fmt.Errorf("helm: update Secret %s/%s: %w", namespace, secretName, err)
		}
		prepared.Changed = true
		prepared.cleanups = append(prepared.cleanups, func() error {
			return applyOpaqueSecretData(ctx, run, kubeconfig, namespace, secretName, previousData)
		})
		prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "updated operator-provided channel integration Secret from the supplied file", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		return prepared, nil
	}
	if !secretNotFound(getErr) {
		return prepared, fmt.Errorf("helm: inspect Secret %s/%s: %w", namespace, secretName, getErr)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "create", "secret", "generic", secretName, "--from-file="+key+"="+path); err != nil {
		if secretAlreadyExists(err) {
			prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "operator-provided channel integration Secret was created concurrently", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
			return prepared, nil
		}
		return prepared, fmt.Errorf("helm: create Secret %s/%s: %w", namespace, secretName, err)
	}
	prepared.Changed = true
	prepared.cleanups = append(prepared.cleanups, func() error { return deleteSecret(ctx, run, kubeconfig, namespace, secretName) })
	prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "created operator-provided channel integration Secret", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	return prepared, nil
}

// EnsureGeoSnapshotCredentialsFromFile installs the two S3 credentials from a
// protected JSON descriptor. The descriptor is read locally and the secret
// values are passed to kubectl only through temporary files, never as command
// arguments or log text. Existing credentials are preserved on reruns.
func EnsureGeoSnapshotCredentialsFromFile(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName, path string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return prepared, fmt.Errorf("helm: Geo snapshot credentials file %s is missing or not regular", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return prepared, fmt.Errorf("helm: Geo snapshot credentials file %s must not be group/world accessible", path)
	}
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(secretName) == "" {
		return prepared, fmt.Errorf("helm: Geo snapshot credentials namespace and Secret name are required")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return prepared, fmt.Errorf("helm: read Geo snapshot credentials: %w", err)
	}
	var credentials struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil || strings.TrimSpace(credentials.AccessKey) == "" || strings.TrimSpace(credentials.SecretKey) == "" {
		if err == nil {
			err = errors.New("accessKey and secretKey are required")
		}
		return prepared, fmt.Errorf("helm: invalid Geo snapshot credentials descriptor: %w", err)
	}
	existing, existingErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", secretName, "-o", "json")
	if existingErr == nil {
		var secret secretJSON
		if err := json.Unmarshal([]byte(existing), &secret); err != nil {
			return prepared, fmt.Errorf("helm: parse Geo snapshot credentials Secret %s: %w", secretName, err)
		}
		if strings.TrimSpace(secret.Data["accessKey"]) == "" || strings.TrimSpace(secret.Data["secretKey"]) == "" {
			return prepared, fmt.Errorf("helm: Geo snapshot credentials Secret %s is missing accessKey or secretKey", secretName)
		}
		prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "Geo snapshot credentials Secret already exists", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		return prepared, nil
	}

	accessFile, err := os.CreateTemp("", "zon-geo-snapshot-access-")
	if err != nil {
		return prepared, fmt.Errorf("helm: stage Geo snapshot access key: %w", err)
	}
	accessPath := accessFile.Name()
	defer os.Remove(accessPath)
	secretFile, err := os.CreateTemp("", "zon-geo-snapshot-secret-")
	if err != nil {
		accessFile.Close()
		return prepared, fmt.Errorf("helm: stage Geo snapshot secret key: %w", err)
	}
	secretPath := secretFile.Name()
	defer os.Remove(secretPath)
	if err := accessFile.Chmod(0o600); err != nil {
		accessFile.Close()
		secretFile.Close()
		return prepared, fmt.Errorf("helm: protect Geo snapshot access key: %w", err)
	}
	if err := secretFile.Chmod(0o600); err != nil {
		accessFile.Close()
		secretFile.Close()
		return prepared, fmt.Errorf("helm: protect Geo snapshot secret key: %w", err)
	}
	if _, err := accessFile.WriteString(strings.TrimSpace(credentials.AccessKey)); err != nil {
		accessFile.Close()
		secretFile.Close()
		return prepared, fmt.Errorf("helm: stage Geo snapshot access key: %w", err)
	}
	if _, err := secretFile.WriteString(strings.TrimSpace(credentials.SecretKey)); err != nil {
		accessFile.Close()
		secretFile.Close()
		return prepared, fmt.Errorf("helm: stage Geo snapshot secret key: %w", err)
	}
	if err := accessFile.Close(); err != nil {
		secretFile.Close()
		return prepared, fmt.Errorf("helm: close Geo snapshot access key: %w", err)
	}
	if err := secretFile.Close(); err != nil {
		return prepared, fmt.Errorf("helm: close Geo snapshot secret key: %w", err)
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "create", "secret", "generic", secretName, "--from-file=accessKey="+accessPath, "--from-file=secretKey="+secretPath); err != nil {
		return prepared, fmt.Errorf("helm: create Geo snapshot credentials Secret %s/%s: %w", namespace, secretName, err)
	}
	prepared.cleanups = append(prepared.cleanups, func() error { return deleteSecret(ctx, run, kubeconfig, namespace, secretName) })
	prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "created Geo snapshot credentials Secret", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	return prepared, nil
}

// EnsureSecretPresent verifies that a protected operator-provided Secret is
// already available. Upgrade paths may intentionally omit the source file so
// an existing runtime descriptor is preserved; a newly enabled capability
// must still fail closed instead of allowing its deployment to start without
// the required configuration.
func EnsureSecretPresent(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName, key string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(secretName) == "" || strings.TrimSpace(key) == "" {
		return prepared, fmt.Errorf("helm: secret namespace, name, and key are required")
	}
	payload, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", secretName, "-o", "json")
	if err != nil {
		return prepared, fmt.Errorf("helm: required Secret %s/%s is missing: %w", namespace, secretName, err)
	}
	var secret secretJSON
	if err := json.Unmarshal([]byte(payload), &secret); err != nil {
		return prepared, fmt.Errorf("helm: parse required Secret %s/%s: %w", namespace, secretName, err)
	}
	if secret.Data == nil || secret.Data[key] == "" {
		return prepared, fmt.Errorf("helm: required Secret %s/%s is missing key %q", namespace, secretName, key)
	}
	prepared.Checks = append(prepared.Checks, evidence.Check{
		ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass,
		Message: "required operator-provided Secret is present", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true,
	})
	return prepared, nil
}

// EnsureApplicationIdentitySecret creates the target-generated HMAC keys used
// by the application identity service. Existing material is preserved so
// reruns do not invalidate active sessions or challenge digests. Older
// installations may have only the OTP and rate keys; those are upgraded in
// place with the internal principal and delivery encryption keys.
func EnsureApplicationIdentitySecret(ctx context.Context, run cli.Runner, kubeconfig, namespace, secretName string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(secretName) == "" {
		return prepared, fmt.Errorf("helm: application identity Secret namespace and name are required")
	}
	existing, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "get", "secret", secretName, "-o", "json")
	if err == nil {
		var payload secretJSON
		if decodeErr := json.Unmarshal([]byte(existing), &payload); decodeErr != nil {
			return prepared, fmt.Errorf("helm: parse application identity Secret %s: %w", secretName, decodeErr)
		}
		if payload.Data != nil && payload.Data["otp-key"] != "" && payload.Data["rate-key"] != "" && payload.Data["internal-key"] != "" && payload.Data["delivery-key"] != "" {
			prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "application identity Secret already exists", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
			return prepared, nil
		}
		if payload.Data != nil && payload.Data["otp-key"] != "" && payload.Data["rate-key"] != "" {
			// Preserve the active OTP/rate keys while adding any newer contract
			// keys. Replacing this Secret would revoke every session.
			for _, name := range []string{"internal-key", "delivery-key"} {
				if payload.Data[name] != "" {
					continue
				}
				raw := make([]byte, 32)
				if _, err := rand.Read(raw); err != nil {
					return prepared, fmt.Errorf("helm: generate application identity %s: %w", name, err)
				}
				payload.Data[name] = base64.StdEncoding.EncodeToString(raw)
			}
			manifest, marshalErr := json.Marshal(map[string]any{
				"apiVersion": "v1", "kind": "Secret",
				"metadata": map[string]string{"name": secretName, "namespace": namespace},
				"type":     "Opaque", "data": payload.Data,
			})
			if marshalErr != nil {
				return prepared, fmt.Errorf("helm: encode application identity Secret update: %w", marshalErr)
			}
			tmpFile, err := os.CreateTemp("", "zon-identity-secret-*.json")
			if err != nil {
				return prepared, fmt.Errorf("helm: stage application identity Secret update: %w", err)
			}
			path := tmpFile.Name()
			defer os.Remove(path)
			if err := tmpFile.Chmod(0o600); err != nil {
				_ = tmpFile.Close()
				return prepared, fmt.Errorf("helm: protect application identity Secret update: %w", err)
			}
			if _, err := tmpFile.Write(manifest); err != nil {
				_ = tmpFile.Close()
				return prepared, fmt.Errorf("helm: stage application identity Secret update: %w", err)
			}
			if err := tmpFile.Close(); err != nil {
				return prepared, fmt.Errorf("helm: close application identity Secret update: %w", err)
			}
			if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", path); err != nil {
				return prepared, fmt.Errorf("helm: add internal key to application identity Secret %s: %w", secretName, err)
			}
			prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "preserved application identity keys and added the internal principal key", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
			return prepared, nil
		}
		// A partial Secret can be left by an interrupted install. It is not
		// usable by the workload, so replace it rather than recursively retrying
		// create against the same malformed object.
		if _, deleteErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "delete", "secret", secretName); deleteErr != nil {
			return prepared, fmt.Errorf("helm: remove incomplete application identity Secret %s: %w", secretName, deleteErr)
		}
	} else if !secretNotFound(err) {
		return prepared, fmt.Errorf("helm: inspect application identity Secret %s: %w", secretName, err)
	}
	tmp, err := os.MkdirTemp("", "zon-identity-secret-")
	if err != nil {
		return prepared, fmt.Errorf("helm: create application identity secret staging: %w", err)
	}
	defer os.RemoveAll(tmp)
	for _, name := range []string{"otp-key", "rate-key", "internal-key", "delivery-key"} {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return prepared, fmt.Errorf("helm: generate application identity key: %w", err)
		}
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(base64.StdEncoding.EncodeToString(raw)), 0o600); err != nil {
			return prepared, fmt.Errorf("helm: stage application identity key: %w", err)
		}
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", namespace, "create", "secret", "generic", secretName, "--from-file=otp-key="+filepath.Join(tmp, "otp-key"), "--from-file=rate-key="+filepath.Join(tmp, "rate-key"), "--from-file=internal-key="+filepath.Join(tmp, "internal-key"), "--from-file=delivery-key="+filepath.Join(tmp, "delivery-key")); err != nil {
		if secretAlreadyExists(err) {
			// Another installer won the race. The next idempotent install pass
			// will re-read and preserve its complete material (or replace a
			// malformed object); do not recurse while holding the current temp
			// files.
			return prepared, fmt.Errorf("helm: application identity Secret %s appeared during creation; rerun install", secretName)
		}
		return prepared, fmt.Errorf("helm: create application identity Secret %s: %w", secretName, err)
	}
	prepared.cleanups = append(prepared.cleanups, func() error { return deleteSecret(ctx, run, kubeconfig, namespace, secretName) })
	prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-" + evidence.SanitizeIDSegment(secretName), Category: "chart", Status: evidence.StatusPass, Message: "created target-generated application identity Secret", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	return prepared, nil
}

// EnsureApplicationAuthSecretReplica mirrors the target-generated identity
// secret into the application-core namespace. In particular, the delivery key
// must be identical so Auth Service events can be decrypted by the channel
// integration workload in ace-apps. The replica is created from a protected
// JSON descriptor; key material never appears in command arguments or logs.
func EnsureApplicationAuthSecretReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, sourceName, targetNamespace, targetName string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	if err := EnsureNamespace(ctx, run, kubeconfig, targetNamespace, nil); err != nil {
		return prepared, err
	}
	sourceOut, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", sourceNamespace, "get", "secret", sourceName, "-o", "json")
	if err != nil {
		return prepared, fmt.Errorf("helm: read source application identity Secret %s/%s: %w", sourceNamespace, sourceName, err)
	}
	payload, err := extractJSONObject(sourceOut)
	if err != nil {
		return prepared, fmt.Errorf("helm: parse source application identity Secret: %w", err)
	}
	var source secretJSON
	if err := json.Unmarshal(payload, &source); err != nil {
		return prepared, fmt.Errorf("helm: decode source application identity Secret: %w", err)
	}
	for _, key := range []string{"otp-key", "rate-key", "internal-key", "delivery-key"} {
		if strings.TrimSpace(source.Data[key]) == "" {
			return prepared, fmt.Errorf("helm: source application identity Secret is missing %s", key)
		}
	}
	targetOut, targetErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace, "get", "secret", targetName, "-o", "json")
	if targetErr == nil {
		targetPayload, parseErr := extractJSONObject(targetOut)
		if parseErr != nil {
			return prepared, fmt.Errorf("helm: parse target auth Secret: %w", parseErr)
		}
		var target secretJSON
		if err := json.Unmarshal(targetPayload, &target); err != nil {
			return prepared, fmt.Errorf("helm: decode target auth Secret: %w", err)
		}
		for _, key := range []string{"otp-key", "rate-key", "internal-key", "delivery-key"} {
			if strings.TrimSpace(target.Data[key]) != strings.TrimSpace(source.Data[key]) {
				return prepared, fmt.Errorf("helm: auth Secret %s conflicts with identity Secret for %s", targetName, key)
			}
		}
		prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-replica-" + evidence.SanitizeIDSegment(targetName), Category: "chart", Status: evidence.StatusPass, Message: "application auth Secret already matches identity Secret", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		return prepared, nil
	}
	if !secretNotFound(targetErr) {
		return prepared, fmt.Errorf("helm: inspect target auth Secret %s/%s: %w", targetNamespace, targetName, targetErr)
	}
	manifest, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": targetName, "namespace": targetNamespace}, "type": "Opaque", "data": source.Data})
	if err != nil {
		return prepared, fmt.Errorf("helm: encode auth Secret replica: %w", err)
	}
	tmp, err := os.CreateTemp("", "zon-auth-secret-*.json")
	if err != nil {
		return prepared, fmt.Errorf("helm: stage auth Secret replica: %w", err)
	}
	path := tmp.Name()
	defer os.Remove(path)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return prepared, err
	}
	if _, err := tmp.Write(manifest); err != nil {
		_ = tmp.Close()
		return prepared, err
	}
	if err := tmp.Close(); err != nil {
		return prepared, err
	}
	if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "apply", "-f", path); err != nil {
		return prepared, fmt.Errorf("helm: create auth Secret replica: %w", err)
	}
	prepared.cleanups = append(prepared.cleanups, func() error { return deleteSecret(ctx, run, kubeconfig, targetNamespace, targetName) })
	prepared.Checks = append(prepared.Checks, evidence.Check{ID: "chart-prereq-secret-replica-" + evidence.SanitizeIDSegment(targetName), Category: "chart", Status: evidence.StatusPass, Message: "created application auth Secret replica from identity Secret", Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	return prepared, nil
}

// EnsureApplicationIdentitySyncKeyReplica mirrors only the identity internal
// key into the Geo namespace. Geo must be able to publish zone projections, but
// it must not receive OTP, rate-limit, or delivery key material.
func EnsureApplicationIdentitySyncKeyReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, sourceName, targetNamespace, targetName string) (PreparedRelease, error) {
	return ensureSecretDataReplicaNamed(ctx, run, kubeconfig, sourceNamespace, sourceName, targetNamespace, targetName,
		[]string{"internal-key"}, "application identity Geo sync key", "chart-prereq-application-identity-sync-key")
}

// EnsureKeysSecretReplica copies the control-plane keys Secret into targetNamespace
// so co-packaged apps that mount keysSecretName (automation-runtime in ace-apps)
// can attach volumes. Material is cloned from source, never regenerated, so
// pods across namespaces see the same signing seeds and peppers.
//
// If the target already exists, any missing required key is filled from the
// source; conflicting values (same name, different content) fail closed.
func EnsureKeysSecretReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	check := evidence.Check{
		ID:              "chart-prereq-secret-replica-" + evidence.SanitizeIDSegment(secretName),
		Category:        "chart",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}
	secretName = strings.TrimSpace(secretName)
	sourceNamespace = strings.TrimSpace(sourceNamespace)
	targetNamespace = strings.TrimSpace(targetNamespace)
	if secretName == "" || sourceNamespace == "" || targetNamespace == "" {
		check.Status = evidence.StatusSkipped
		check.Message = "keys secret replica not requested"
		prepared.Checks = append(prepared.Checks, check)
		return prepared, nil
	}
	if sourceNamespace == targetNamespace {
		check.Status = evidence.StatusSkipped
		check.Message = "keys secret replica not needed; source and target namespaces match"
		prepared.Checks = append(prepared.Checks, check)
		return prepared, nil
	}

	if err := EnsureNamespace(ctx, run, kubeconfig, targetNamespace, nil); err != nil {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, err
	}

	sourceOut, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", sourceNamespace,
		"get", "secret", secretName, "-o", "json")
	if err != nil {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: read source keys secret %s/%s for replica: %w", sourceNamespace, secretName, err)
	}
	sourcePayload, err := extractJSONObject(sourceOut)
	if err != nil {
		return prepared, fmt.Errorf("helm: parse source keys secret %s: %w", secretName, err)
	}
	var sourceSecret secretJSON
	if err := json.Unmarshal(sourcePayload, &sourceSecret); err != nil {
		return prepared, fmt.Errorf("helm: decode source keys secret %s: %w", secretName, err)
	}
	if sourceSecret.Data == nil {
		sourceSecret.Data = map[string]string{}
	}
	for _, name := range replicatedKeysSecretFiles {
		if strings.TrimSpace(sourceSecret.Data[name]) == "" {
			check.Status = evidence.StatusFail
			check.Message = fmt.Sprintf("source keys secret %s is missing %s", secretName, name)
			prepared.Checks = append(prepared.Checks, check)
			return prepared, fmt.Errorf("helm: source keys secret %s missing required file %s", secretName, name)
		}
	}

	targetOut, targetErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace,
		"get", "secret", secretName, "-o", "json")
	if targetErr == nil {
		targetPayload, parseErr := extractJSONObject(targetOut)
		if parseErr != nil {
			return prepared, fmt.Errorf("helm: parse target keys secret %s: %w", secretName, parseErr)
		}
		var targetSecret secretJSON
		if err := json.Unmarshal(targetPayload, &targetSecret); err != nil {
			return prepared, fmt.Errorf("helm: decode target keys secret %s: %w", secretName, err)
		}
		if targetSecret.Data == nil {
			targetSecret.Data = map[string]string{}
		}
		patchData := map[string]string{}
		for _, name := range replicatedKeysSecretFiles {
			want := strings.TrimSpace(sourceSecret.Data[name])
			have := strings.TrimSpace(targetSecret.Data[name])
			if have == "" {
				patchData[name] = want
				continue
			}
			if have != want {
				check.Status = evidence.StatusFail
				check.Message = fmt.Sprintf("keys secret %s in %s conflicts with control-plane copy for %s", secretName, targetNamespace, name)
				prepared.Checks = append(prepared.Checks, check)
				return prepared, fmt.Errorf("helm: keys secret replica conflict for %s in %s", name, targetNamespace)
			}
		}
		if len(patchData) > 0 {
			body, err := json.Marshal(map[string]any{"data": patchData})
			if err != nil {
				return prepared, fmt.Errorf("helm: marshal keys secret replica patch: %w", err)
			}
			if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace,
				"patch", "secret", secretName, "--type", "merge", "-p", string(body)); err != nil {
				check.Status, check.Message = evidence.StatusFail, err.Error()
				prepared.Checks = append(prepared.Checks, check)
				return prepared, fmt.Errorf("helm: patch keys secret replica %s: %w", secretName, err)
			}
			check.Status = evidence.StatusPass
			check.Message = fmt.Sprintf("patched keys secret replica %s in %s from control-plane secret", secretName, targetNamespace)
			prepared.Checks = append(prepared.Checks, check)
			return prepared, nil
		}
		check.Status = evidence.StatusPass
		check.Message = fmt.Sprintf("keys secret replica %s already present in %s", secretName, targetNamespace)
		prepared.Checks = append(prepared.Checks, check)
		return prepared, nil
	}
	if !secretNotFound(targetErr) {
		check.Status, check.Message = evidence.StatusFail, targetErr.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: inspect keys secret replica %s: %w", secretName, targetErr)
	}

	tempDir, err := os.MkdirTemp("", "appliance-keys-replica-*")
	if err != nil {
		check.Status, check.Message = evidence.StatusFail, err.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: create temp dir for keys secret replica: %w", err)
	}
	created := false
	createErr := func() error {
		defer os.RemoveAll(tempDir)
		for _, name := range replicatedKeysSecretFiles {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sourceSecret.Data[name]))
			if err != nil {
				return fmt.Errorf("decode source keys secret file %s: %w", name, err)
			}
			if err := os.WriteFile(filepath.Join(tempDir, name), raw, 0o600); err != nil {
				return fmt.Errorf("write replica key file %s: %w", name, err)
			}
		}
		args := []string{
			"--kubeconfig", kubeconfig,
			"--namespace", targetNamespace,
			"create", "secret", "generic", secretName,
		}
		for _, name := range replicatedKeysSecretFiles {
			args = append(args, "--from-file="+filepath.Join(tempDir, name))
		}
		_, err := run(ctx, "kubectl", args...)
		return err
	}()
	if createErr != nil && !secretAlreadyExists(createErr) {
		check.Status, check.Message = evidence.StatusFail, createErr.Error()
		prepared.Checks = append(prepared.Checks, check)
		return prepared, fmt.Errorf("helm: create keys secret replica %s in %s: %w", secretName, targetNamespace, createErr)
	}
	if createErr == nil {
		created = true
		prepared.cleanups = append(prepared.cleanups, func() error {
			return deleteSecret(ctx, run, kubeconfig, targetNamespace, secretName)
		})
	}
	check.Status = evidence.StatusPass
	if created {
		check.Message = fmt.Sprintf("created keys secret replica %s in %s from control-plane secret", secretName, targetNamespace)
	} else {
		check.Message = fmt.Sprintf("keys secret replica %s already present in %s", secretName, targetNamespace)
	}
	prepared.Checks = append(prepared.Checks, check)
	return prepared, nil
}

// EnsureBlobStorageCredentialsReplica mirrors the two S3 credentials into the
// control-plane namespace. Kubernetes Secrets are namespace-scoped, while the
// S3 service intentionally lives in ace-infra.
func EnsureBlobStorageCredentialsReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"accessKey", "secretKey"}, "blob credentials", "chart-prereq-blob-credentials-replica")
}

// EnsureControlPlaneDatabaseConnectionReplica mirrors the private local
// database connection material from ace-infra into ace-control. The database
// and its authoritative credentials remain infrastructure-owned; the
// control-plane namespace receives only the Secret it must mount to construct
// its provider.
func EnsureControlPlaneDatabaseConnectionReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"password", "dsn"}, "control-plane database connection", "chart-prereq-controlplane-database-connection-replica")
}

// EnsureGeoDatabaseConnectionReplica mirrors the geodata DSN from the
// platform-postgres namespace into ace-app-geo. The Geo API does not receive
// the control-plane database credentials.
func EnsureGeoDatabaseConnectionReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"password", "dsn"}, "geodata database connection", "chart-prereq-geodata-connection-replica")
}

// EnsureProviderDatabaseConnectionReplica and EnsureOfferingDatabaseConnectionReplica
// keep the logical service databases isolated while the appliance uses one
// local PostgreSQL instance. The source credentials remain infrastructure-owned.
func EnsureProviderDatabaseConnectionReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"password", "dsn"}, "provider database connection", "chart-prereq-provider-database-connection-replica")
}

func EnsureOfferingDatabaseConnectionReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"password", "dsn"}, "offering database connection", "chart-prereq-offering-database-connection-replica")
}

// EnsureMiniAppDatabaseConnectionReplica exposes only an app's own DSN.
func EnsureMiniAppDatabaseConnectionReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string) (PreparedRelease, error) {
	return ensureSecretDataReplica(ctx, run, kubeconfig, sourceNamespace, targetNamespace, secretName,
		[]string{"password", "dsn"}, "mini-app database connection", "chart-prereq-"+secretName)
}

func ensureSecretDataReplica(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, targetNamespace, secretName string, keys []string, description, checkID string) (PreparedRelease, error) {
	return ensureSecretDataReplicaNamed(ctx, run, kubeconfig, sourceNamespace, secretName, targetNamespace, secretName, keys, description, checkID)
}

func ensureSecretDataReplicaNamed(ctx context.Context, run cli.Runner, kubeconfig, sourceNamespace, sourceName, targetNamespace, targetName string, keys []string, description, checkID string) (PreparedRelease, error) {
	prepared := PreparedRelease{}
	if err := EnsureNamespace(ctx, run, kubeconfig, targetNamespace, nil); err != nil {
		return prepared, err
	}
	sourceOut, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", sourceNamespace, "get", "secret", sourceName, "-o", "json")
	if err != nil {
		return prepared, fmt.Errorf("helm: read %s %s/%s: %w", description, sourceNamespace, sourceName, err)
	}
	sourcePayload, err := extractJSONObject(sourceOut)
	if err != nil {
		return prepared, err
	}
	var source secretJSON
	if err := json.Unmarshal(sourcePayload, &source); err != nil {
		return prepared, err
	}
	for _, key := range keys {
		if strings.TrimSpace(source.Data[key]) == "" {
			return prepared, fmt.Errorf("helm: %s %s missing %s", description, sourceName, key)
		}
	}
	targetOut, targetErr := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace, "get", "secret", targetName, "-o", "json")
	if targetErr == nil {
		targetPayload, err := extractJSONObject(targetOut)
		if err != nil {
			return prepared, err
		}
		var target secretJSON
		if err := json.Unmarshal(targetPayload, &target); err != nil {
			return prepared, err
		}
		// The infrastructure secret is authoritative. A failed install leaves
		// the namespace replica behind after Helm recreates the source with a
		// new value, so a differing replica is stale and must be replaced.
		staleKey := ""
		for _, key := range keys {
			if strings.TrimSpace(target.Data[key]) != strings.TrimSpace(source.Data[key]) {
				staleKey = key
				break
			}
		}
		if staleKey == "" {
			prepared.Checks = append(prepared.Checks, evidence.Check{ID: checkID, Category: "chart", Status: evidence.StatusPass, Message: fmt.Sprintf("%s replica already matches in %s", description, targetNamespace), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
			return prepared, nil
		}
		patchData := make(map[string]string, len(keys))
		for _, key := range keys {
			patchData[key] = source.Data[key]
		}
		body, err := json.Marshal(map[string]any{"data": patchData})
		if err != nil {
			return prepared, fmt.Errorf("helm: marshal %s replica patch: %w", description, err)
		}
		patch, err := os.CreateTemp("", "zon-secret-replica-*.json")
		if err != nil {
			return prepared, err
		}
		defer os.Remove(patch.Name())
		if _, err := patch.Write(body); err != nil {
			_ = patch.Close()
			return prepared, err
		}
		if err := patch.Close(); err != nil {
			return prepared, err
		}
		if _, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "--namespace", targetNamespace, "patch", "secret", targetName, "--type", "merge", "--patch-file", patch.Name()); err != nil {
			return prepared, fmt.Errorf("helm: update %s replica: %w", description, err)
		}
		prepared.cleanups = append(prepared.cleanups, func() error {
			return deleteSecret(ctx, run, kubeconfig, targetNamespace, targetName)
		})
		prepared.Checks = append(prepared.Checks, evidence.Check{ID: checkID, Category: "chart", Status: evidence.StatusPass, Message: fmt.Sprintf("replaced stale %s replica in %s because %s differed", description, targetNamespace, staleKey), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
		return prepared, nil
	}
	if !secretNotFound(targetErr) {
		return prepared, targetErr
	}
	tempDir, err := os.MkdirTemp("", "appliance-secret-replica-*")
	if err != nil {
		return prepared, err
	}
	defer os.RemoveAll(tempDir)
	args := []string{"--kubeconfig", kubeconfig, "--namespace", targetNamespace, "create", "secret", "generic", targetName}
	for _, key := range keys {
		raw, err := base64.StdEncoding.DecodeString(source.Data[key])
		if err != nil {
			return prepared, err
		}
		path := filepath.Join(tempDir, key)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return prepared, err
		}
		args = append(args, "--from-file="+path)
	}
	if _, err := run(ctx, "kubectl", args...); err != nil && !secretAlreadyExists(err) {
		return prepared, fmt.Errorf("helm: create %s replica: %w", description, err)
	}
	prepared.cleanups = append(prepared.cleanups, func() error {
		return deleteSecret(ctx, run, kubeconfig, targetNamespace, targetName)
	})
	prepared.Checks = append(prepared.Checks, evidence.Check{ID: checkID, Category: "chart", Status: evidence.StatusPass, Message: fmt.Sprintf("replicated %s into %s", description, targetNamespace), Timestamp: time.Now().UTC(), Idempotent: true, SecretsRedacted: true})
	return prepared, nil
}

func writeKeysSecretFiles(dir string) error {
	for _, name := range requiredKeysSecretFiles {
		content, err := generateKeysSecretFileContent(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			return fmt.Errorf("write keys secret file %s: %w", name, err)
		}
	}
	return nil
}

func generateKeysSecretFileContent(name string) ([]byte, error) {
	switch name {
	case sessionPrivateFile, registryPrivateFile:
		seed, err := generateEd25519Seed()
		if err != nil {
			return nil, err
		}
		return []byte(base64.StdEncoding.EncodeToString(seed)), nil
	case apiTokenPepperFile, refreshPepperFile, cursorHMACFile, configurationArchiveFile:
		raw, err := generateRandomBytes(pepperLength)
		if err != nil {
			return nil, err
		}
		return []byte(base64.StdEncoding.EncodeToString(raw)), nil
	default:
		return nil, fmt.Errorf("unsupported keys secret file %q", name)
	}
}

func generateEd25519Seed() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 seed: %w", err)
	}
	return priv.Seed(), nil
}

func generateRandomBytes(length int) ([]byte, error) {
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate random bytes: %w", err)
	}
	return buf, nil
}

func secretNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "notfound") || strings.Contains(msg, "not found") || strings.Contains(msg, "missing secret")
}

func secretAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "alreadyexists") || strings.Contains(msg, "already exists")
}
