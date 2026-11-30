package helm

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
)

// ChartRelease describes one Helm release to apply from bundle-local
// artifacts: an exact chart archive and schema-validated values file.
type ChartRelease struct {
	Name       string
	ChartPath  string
	Namespace  string
	ValuesPath string
	// GeoEnabled is derived from the signed profile catalog. The control-plane
	// and ace-apps rollout slices both need Geo enabled for a Geo profile, but
	// an application-core release must never claim Geo merely because it uses
	// the shared ace-apps chart.
	GeoEnabled bool
	// Atomic and Wait are enabled by coordinated day-2 upgrades. The fresh
	// install path keeps its asynchronous behavior unless callers opt in.
	Atomic  bool
	Wait    bool
	Timeout string
	// NamespaceLabels are applied via kubectl before Helm runs so PSA
	// exceptions exist before the first pod is admitted.
	NamespaceLabels map[string]string
}

// InstallOrUpgrade applies rel via `helm upgrade --install`, which is
// idempotent by construction: a fresh cluster gets an install, an
// existing release gets an upgrade, and re-running it with unchanged
// inputs is a safe no-op. It deliberately does not use Helm --wait: runtime
// services must reconnect asynchronously instead of blocking unrelated
// installs.
func (a *Applier) InstallOrUpgrade(ctx context.Context, rel ChartRelease) (evidence.Check, error) {
	check := evidence.Check{
		ID:              "helm-release-" + evidence.SanitizeIDSegment(rel.Name),
		Category:        "chart",
		Timestamp:       time.Now().UTC(),
		Idempotent:      true,
		SecretsRedacted: true,
	}

	requiredPaths := []string{rel.ChartPath}
	if strings.TrimSpace(rel.ValuesPath) != "" {
		requiredPaths = append(requiredPaths, rel.ValuesPath)
	}
	for _, path := range requiredPaths {
		if _, err := os.Stat(path); err != nil {
			check.Status = evidence.StatusFail
			check.Message = fmt.Sprintf("required artifact missing: %v", err)
			return check, fmt.Errorf("helm: %w", err)
		}
	}

	if err := EnsureNamespace(ctx, a.Run, a.Kubeconfig, rel.Namespace, rel.NamespaceLabels); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, err
	}

	args := []string{
		"--kubeconfig", a.Kubeconfig,
		"upgrade", "--install", rel.Name, rel.ChartPath,
		"--namespace", rel.Namespace,
		// Every Zon release receives a complete, manifest-derived values file.
		// Reset stale values from an older release revision so split rollout
		// ownership (for example ace-apps vs ace-control namespaces) converges
		// instead of reintroducing resources from the previous release shape.
		"--reset-values",
	}
	if strings.TrimSpace(rel.ValuesPath) != "" {
		args = append(args, "--values", rel.ValuesPath)
	}
	// Rollout slices are independent Helm releases. Pin their ownership
	// booleans at the highest-precedence Helm layer so a stale release revision
	// or chart default cannot make one release claim another release's
	// namespace/resources during an upgrade.
	args = append(args, rolloutSetArgs(rel.Name, rel.GeoEnabled)...)
	if rel.Atomic {
		args = append(args, "--atomic")
	}
	if rel.Wait {
		args = append(args, "--wait")
		if timeout := strings.TrimSpace(rel.Timeout); timeout != "" {
			args = append(args, "--timeout", timeout)
		}
	}
	if _, err := a.Run(ctx, "helm", args...); err != nil {
		check.Status = evidence.StatusFail
		check.Message = err.Error()
		return check, fmt.Errorf("helm: install/upgrade %s: %w", rel.Name, err)
	}

	check.Status = evidence.StatusPass
	check.Message = fmt.Sprintf("release %s applied from %s", rel.Name, rel.ChartPath)
	return check, nil
}

func rolloutSetArgs(releaseName string, geoProfileEnabled bool) []string {
	enabled := map[string]bool{
		"aceInfra":   releaseName == "appliance-ace-infra",
		"aceSystem":  releaseName == "appliance",
		"aceAppCore": releaseName == "appliance-ace-app-core",
		"aceApps":    releaseName == "appliance-ace-apps",
		"dnsSupport": releaseName == "appliance-dns-support",
	}
	args := make([]string, 0, len(enabled)*2+2)
	for _, key := range []string{"aceInfra", "aceSystem", "aceAppCore", "aceApps", "dnsSupport"} {
		args = append(args, "--set", fmt.Sprintf("rollout.%s.enabled=%t", key, enabled[key]))
	}
	// The control-plane slice needs Geo's internal token, while the workload
	// slice owns the Geo namespace and workloads. All other slices must keep
	// Geo disabled explicitly.
	geoEnabled := geoProfileEnabled && (releaseName == "appliance" || releaseName == "appliance-ace-apps")
	args = append(args, "--set", fmt.Sprintf("geo.enabled=%t", geoEnabled))
	return args
}

// Rollback undoes a failed InstallOrUpgrade. A release that never
// existed before this run (wasFreshInstall) is uninstalled outright; an
// existing release that failed to upgrade is rolled back to its prior
// revision instead, per "the declared N-1 rollback."
func (a *Applier) Rollback(ctx context.Context, releaseName string, wasFreshInstall bool) error {
	return a.RollbackInNamespace(ctx, releaseName, "", wasFreshInstall)
}

// RollbackInNamespace rolls back or removes a release in its owning namespace.
func (a *Applier) RollbackInNamespace(ctx context.Context, releaseName, namespace string, wasFreshInstall bool) error {
	if wasFreshInstall {
		return a.UninstallInNamespace(ctx, releaseName, namespace)
	}

	args := []string{"--kubeconfig", a.Kubeconfig, "rollback", releaseName}
	if strings.TrimSpace(namespace) != "" {
		args = append(args, "--namespace", namespace)
	}
	if _, err := a.Run(ctx, "helm", args...); err != nil {
		if helmReleaseMissing(err) {
			return nil
		}
		return fmt.Errorf("helm: rollback %s: %w", releaseName, err)
	}
	return nil
}

// Uninstall removes a Helm release and tolerates missing-release results so
// callers can use it for capability cleanup and failed fresh installs.
func (a *Applier) Uninstall(ctx context.Context, releaseName string) error {
	return a.UninstallInNamespace(ctx, releaseName, "")
}

// UninstallInNamespace removes a release from its owning namespace.
func (a *Applier) UninstallInNamespace(ctx context.Context, releaseName, namespace string) error {
	args := []string{"--kubeconfig", a.Kubeconfig, "uninstall", releaseName}
	if strings.TrimSpace(namespace) != "" {
		args = append(args, "--namespace", namespace)
	}
	if _, err := a.Run(ctx, "helm", args...); err != nil {
		if helmReleaseMissing(err) {
			return nil
		}
		return fmt.Errorf("helm: uninstall %s: %w", releaseName, err)
	}
	return nil
}

func helmReleaseMissing(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "release: not found") ||
		strings.Contains(msg, "release not loaded") ||
		strings.Contains(msg, "has no deployed releases") ||
		strings.Contains(msg, "release: no deployed releases")
}
