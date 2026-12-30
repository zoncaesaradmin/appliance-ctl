package install

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

type portableRecoveryJournal struct {
	SetID     string `json:"setId"`
	Digest    string `json:"digest"`
	ClusterID string `json:"clusterId"`
	Ready     bool   `json:"readyForApplications"`
}

func portableJournalPath(opts Options) string {
	return filepath.Join(filepath.Dir(opts.InstalledStatePath), "portable-recovery.json")
}

func beginPortableRecovery(opts Options, installed *state.InstalledState) (portableRecoveryJournal, error) {
	var journal portableRecoveryJournal
	data, err := os.ReadFile(portableJournalPath(opts))
	if opts.BootstrapRuntimeState == nil {
		if err == nil {
			return journal, fmt.Errorf("portable recovery is pending; resume with the same recovery set")
		}
		if !os.IsNotExist(err) {
			return journal, err
		}
		return journal, nil
	}
	if opts.BootstrapMode != BootstrapRestoreRecoverySet || installed != nil || opts.BootstrapRuntimeRoot == "" || opts.BootstrapRuntimeDigest == "" || opts.BootstrapRecoverySetID != opts.BootstrapRuntimeState.SetID {
		return journal, fmt.Errorf("portable recovery requires a verified set and fresh installation")
	}
	clusterID := opts.NodeName
	if opts.EmbeddedEtcdFinalization != nil {
		clusterID = opts.EmbeddedEtcdFinalization.ClusterID
	}
	if err == nil {
		if json.Unmarshal(data, &journal) != nil || journal.SetID != opts.BootstrapRecoverySetID || journal.Digest != opts.BootstrapRuntimeDigest || journal.ClusterID != clusterID {
			return journal, fmt.Errorf("resume the previously selected portable recovery set on its staged cluster")
		}
		return journal, nil
	}
	if !os.IsNotExist(err) {
		return journal, err
	}
	journal = portableRecoveryJournal{SetID: opts.BootstrapRecoverySetID, Digest: opts.BootstrapRuntimeDigest, ClusterID: clusterID}
	// Never replace a pre-existing singleton database merely because a backup
	// was supplied. The embedded-etcd stage independently checks local PVs.
	if opts.ControlPlaneDatabaseDataDir != "" && !opts.Deployment.UsesCNPG() {
		occupied, err := nonEmptyDirectory(opts.ControlPlaneDatabaseDataDir)
		if err != nil {
			return journal, err
		}
		if occupied {
			return journal, fmt.Errorf("portable recovery requires empty destination database storage")
		}
	}
	return journal, writePortableJournal(opts, journal)
}

func writePortableJournal(opts Options, journal portableRecoveryJournal) error {
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	return lifecycle.WriteFileAtomic(portableJournalPath(opts), data, 0600)
}
func completePortableRecovery(opts Options, journal portableRecoveryJournal) error {
	journal.Ready = true
	return writePortableJournal(opts, journal)
}

func portableCompletionPath(opts Options) string {
	return filepath.Join(filepath.Dir(opts.InstalledStatePath), "portable-recovery-completed.json")
}

func recordPortableCompletion(opts Options, journal portableRecoveryJournal) error {
	journal.Ready = true
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err := lifecycle.WriteFileAtomic(portableCompletionPath(opts), data, 0600); err != nil {
		return err
	}
	if err := os.Remove(portableJournalPath(opts)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Finalization can reconcile an installed receipt after an interrupted stage.
// It must acknowledge only the same recovery set, never pretend that a new
// recovery set has been imported into an existing appliance.
func verifyPortableCompletion(opts Options, installed *state.InstalledState, clusterID string) error {
	if opts.BootstrapRuntimeState == nil {
		return nil
	}
	data, err := os.ReadFile(portableCompletionPath(opts))
	if os.IsNotExist(err) {
		data, err = os.ReadFile(portableJournalPath(opts))
	}
	var journal portableRecoveryJournal
	if err != nil || json.Unmarshal(data, &journal) != nil || !journal.Ready || journal.SetID != opts.BootstrapRecoverySetID || journal.Digest != opts.BootstrapRuntimeDigest || journal.ClusterID != clusterID || installed == nil || installed.ApplianceInstanceID != opts.BootstrapRuntimeState.ApplianceInstanceID {
		return fmt.Errorf("portable recovery requires a fresh target, or the same completed recovery set")
	}
	return recordPortableCompletion(opts, journal)
}

func verifyPortableWriterFence(ctx context.Context, run cli.Runner, kubeconfig string) error {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return err
	}
	var pods struct {
		Items []struct {
			Metadata struct {
				Namespace, Name string
				Labels          map[string]string
			}
			Status struct{ Phase string }
		}
	}
	if err := json.Unmarshal([]byte(out), &pods); err != nil {
		return err
	}
	for _, pod := range pods.Items {
		ns := pod.Metadata.Namespace
		if (strings.HasPrefix(pod.Metadata.Name, "zon-recovery-volume-") || (ns == productconfig.GeoNamespace && pod.Metadata.Name == "zon-geo-snapshot-migration" && pod.Metadata.Labels["app.kubernetes.io/name"] == "geo-snapshot-migration")) && pod.Metadata.Labels["app.kubernetes.io/managed-by"] == "zonctl" {
			continue // a retry will remove its interrupted archive helper
		}
		if ns != productconfig.InfrastructureNamespace && slices.Contains(productconfig.ProductNamespaces(""), ns) && pod.Status.Phase != "Failed" && pod.Status.Phase != "Succeeded" {
			return fmt.Errorf("portable recovery requires stopped application writers; found %s/%s", ns, pod.Metadata.Name)
		}
	}
	return nil
}

// Seed identity keys before any Helm release prerequisites can generate a new
// appliance-keys Secret (including the infrastructure-only release).
func (o *Orchestrator) restorePortableSecrets(ctx context.Context, opts Options) error {
	runtime := *opts.BootstrapRuntimeState
	for _, s := range runtime.Secrets {
		if s.Namespace == productconfig.InfrastructureNamespace || s.Name == "appliance-tls" || s.Name == "channel-integration-runtime" {
			continue
		}
		if err := helm.EnsureNamespace(ctx, o.HelmRun, opts.KubeconfigPath, s.Namespace, nil); err != nil {
			return err
		}
	}
	return recoveryset.RestoreRuntimeSecrets(ctx, o.HelmRun, opts.KubeconfigPath, runtime)
}

func (o *Orchestrator) restorePortableRuntime(ctx context.Context, opts Options, image string) error {
	runtime := *opts.BootstrapRuntimeState
	if err := recoveryset.RestoreRuntimeTrees(opts.BootstrapRuntimeRoot, runtime); err != nil {
		return err
	}
	return recoveryset.RestoreRuntimeVolumes(ctx, o.HelmRun, o.FileInput, opts.KubeconfigPath, image, opts.NodeName, opts.BootstrapRuntimeRoot, runtime.SetID, runtime.Volumes)
}
