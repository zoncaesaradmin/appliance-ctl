package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cluster"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

// ReconcileNodeRecoveryPolicy is called on each enrolled server, sequentially
// by the release coordinator. A completed local restart must leave the whole
// inventory and its current stateful providers ready before another can begin.
// Policy selection is independent of the inventory size.
func ReconcileNodeRecoveryPolicy(ctx context.Context, ops k3s.Ops, run cli.Runner, inventory clustertopology.Inventory, version, nodeName, kubeconfig, configPath, unitPath, dataDir, unitName string, enabled bool, expectedBlobReplicas int) error {
	changed, err := k3s.RecoveryPolicyChanged(configPath, unitPath, dataDir, enabled)
	if err != nil {
		return err
	}
	pending := k3s.RecoveryPolicyPaths(configPath, unitPath, dataDir)[0] + ".pending"
	_, pendingErr := os.Stat(pending)
	if pendingErr != nil && !os.IsNotExist(pendingErr) {
		return pendingErr
	}
	if !changed && os.IsNotExist(pendingErr) {
		if !enabled {
			return nil
		}
		lease, err := readNodeLease(ctx, run, kubeconfig, nodeName)
		if err != nil {
			return err
		}
		if lease.DurationSeconds == k3s.RecoveryNodeLeaseSeconds {
			return nil
		}
		// The drop-in exists, but the running kubelet has not applied it.
	}
	// Capture the previous release-owned drop-ins before a policy revision.
	// A prior interrupted write has no reliable rollback target, so fall back
	// to upstream defaults in that case.
	paths := k3s.RecoveryPolicyPaths(configPath, unitPath, dataDir)
	previousContents := make([][]byte, len(paths))
	if os.IsNotExist(pendingErr) {
		for i, path := range paths {
			content, err := os.ReadFile(path)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			previousContents[i] = content
		}
	}
	restorePrevious := func() error {
		for i, path := range paths {
			if previousContents[i] == nil {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return err
				}
				continue
			}
			if err := lifecycle.WriteFileAtomic(path, previousContents[i], 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	var blobReplicas int
	ready := func(ctx context.Context) error {
		if h := cluster.ValidateEmbeddedEtcdAPIEndpoints(ctx, run, kubeconfig, inventory); !h.Healthy {
			return errors.New(h.Message)
		}
		if h := cluster.ValidateEmbeddedEtcdNodeReadiness(ctx, run, kubeconfig, inventory, version, nil); !h.Healthy {
			return errors.New(h.Message)
		}
		if err := currentProvidersReady(ctx, run, kubeconfig, inventory, &blobReplicas); err != nil {
			return err
		}
		if blobReplicas < expectedBlobReplicas {
			return errors.New("retained blob provider membership is missing or below the enrolled replica count")
		}
		return nil
	}
	verifyBlob := func() error {
		return requireBlobRestartProof(ctx, blobReplicas, (recoveryset.KubernetesInfrastructure{Kubeconfig: kubeconfig}).VerifyBlobRedundancy)
	}
	// Check the existing cluster before touching a second server. The
	// provider counts come from the live resources, so infrastructure
	// upgrades can still prepare a different target configuration later.
	if err := waitRecoveryPolicyReady(ctx, ready); err != nil {
		return fmt.Errorf("node recovery policy preflight: %w", err)
	}
	if err := verifyBlob(); err != nil {
		return err
	}
	leaseBefore, err := readNodeLease(ctx, run, kubeconfig, nodeName)
	if err != nil {
		return fmt.Errorf("node recovery policy lease preflight: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(pending), 0o755); err != nil {
		return err
	}
	if err := lifecycle.WriteFileAtomic(pending, []byte("restart pending\n"), 0o600); err != nil {
		return err
	}
	if err := k3s.WriteRecoveryPolicy(configPath, unitPath, dataDir, enabled); err != nil {
		return err
	}
	if err := ops.DaemonReload(); err != nil {
		return err
	}
	if err := ops.Restart(unitName); err != nil {
		// A failed restart must not leave the node unavailable during a
		// release loop retry. Restore the previous policy and retry start;
		// the pending receipt makes the desired policy retryable.
		restoreErr := restorePrevious()
		if restoreErr == nil {
			restoreErr = ops.DaemonReload()
		}
		if restoreErr == nil {
			restoreErr = ops.Restart(unitName)
		}
		return errors.Join(fmt.Errorf("restart K3s with node recovery policy: %w", err), restoreErr)
	}
	if err := waitRecoveryPolicyReady(ctx, func(ctx context.Context) error {
		leaseAfter, err := readNodeLease(ctx, run, kubeconfig, nodeName)
		if err != nil {
			return err
		}
		if !leaseAfter.RenewTime.After(leaseBefore.RenewTime) {
			return errors.New("restarted node has not renewed its Kubernetes lease")
		}
		if enabled && leaseAfter.DurationSeconds != k3s.RecoveryNodeLeaseSeconds {
			return fmt.Errorf("node lease duration is %d seconds, expected %d", leaseAfter.DurationSeconds, k3s.RecoveryNodeLeaseSeconds)
		}
		return ready(ctx)
	}); err != nil {
		return fmt.Errorf("node recovery policy convergence: %w", err)
	}
	if err := verifyBlob(); err != nil {
		return err
	}
	return os.Remove(pending)
}

func requireBlobRestartProof(ctx context.Context, replicas int, verifyRedundancy func(context.Context, int) error) error {
	if replicas < 3 {
		return nil
	}
	// The all-drive audit may take substantially longer than Kubernetes
	// readiness checks. Bound the operation and retain the pending restart
	// receipt if any shard cannot be verified.
	scanCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if err := verifyRedundancy(scanCtx, replicas); err != nil {
		return fmt.Errorf("distributed blob redundancy has not converged: %w", err)
	}
	return nil
}

func waitRecoveryPolicyReady(ctx context.Context, ready func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		err := ready(attempt)
		stop()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("inventory did not converge: %w", err)
		case <-time.After(2 * time.Second):
		}
	}
}

type nodeLease struct {
	RenewTime       time.Time `json:"renewTime"`
	DurationSeconds int       `json:"leaseDurationSeconds"`
}

func readNodeLease(ctx context.Context, run cli.Runner, kubeconfig, nodeName string) (nodeLease, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", "kube-node-lease", "get", "lease", nodeName, "-o", "json")
	if err != nil {
		return nodeLease{}, err
	}
	var lease struct {
		Spec nodeLease `json:"spec"`
	}
	if err := json.Unmarshal([]byte(out), &lease); err != nil {
		return nodeLease{}, err
	}
	if lease.Spec.RenewTime.IsZero() {
		return nodeLease{}, errors.New("node lease has no renewal timestamp")
	}
	return lease.Spec, nil
}

func currentProvidersReady(ctx context.Context, run cli.Runner, kubeconfig string, inventory clustertopology.Inventory, blobReplicas *int) error {
	*blobReplicas = 0
	base := []string{"--kubeconfig", kubeconfig, "-n", productconfig.InfrastructureNamespace}
	out, err := run(ctx, "kubectl", append(base, "get", "clusters.postgresql.cnpg.io", "-o", "json")...)
	if err != nil {
		return err
	}
	var databases struct {
		Items []struct {
			Metadata struct{ Name string } `json:"metadata"`
			Spec     struct {
				Instances int `json:"instances"`
			} `json:"spec"`
			Status struct {
				ReadyInstances int    `json:"readyInstances"`
				CurrentPrimary string `json:"currentPrimary"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &databases); err != nil {
		return err
	}
	for _, db := range databases.Items {
		if db.Status.ReadyInstances != db.Spec.Instances || db.Status.CurrentPrimary == "" {
			return errors.New("PostgreSQL members have not converged")
		}
		if db.Spec.Instances > 1 {
			if err := currentPostgresReplication(ctx, run, base, inventory, db.Metadata.Name, db.Status.CurrentPrimary, db.Spec.Instances); err != nil {
				return err
			}
		}
	}
	out, err = run(ctx, "kubectl", append(base, "get", "statefulsets", "-o", "json")...)
	if err != nil {
		return err
	}
	var providers struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &providers); err != nil {
		return err
	}
	for _, provider := range providers.Items {
		if provider.Status.ReadyReplicas != provider.Spec.Replicas {
			return fmt.Errorf("stateful provider %s has not converged", provider.Metadata.Name)
		}
		if provider.Metadata.Name == "message-broker" {
			if err := recoveryset.BrokerReplicationCurrent(ctx, run, kubeconfig, provider.Spec.Replicas); err != nil {
				return err
			}
		}
		if provider.Metadata.Name == "blob-storage" {
			*blobReplicas = provider.Spec.Replicas
		}
	}
	return nil
}

func currentPostgresReplication(ctx context.Context, run cli.Runner, base []string, inventory clustertopology.Inventory, name, primary string, replicas int) error {
	if name == "" || replicas != len(inventory.Nodes) {
		return errors.New("CNPG membership differs from the enrolled inventory")
	}
	out, err := run(ctx, "kubectl", append(base, "get", "pods", "-l", "cnpg.io/cluster="+name+",cnpg.io/podRole=instance", "-o", "json")...)
	if err != nil {
		return err
	}
	pods, err := verifyCNPGLocalAPIPods(out, inventory, "postgres", replicas)
	if err != nil || !slices.Contains(pods, primary) {
		return errors.New("CNPG primary and ready replica placements are not fully verified")
	}
	const query = `SELECT json_build_object('primary', NOT pg_is_in_recovery(), 'replicas', coalesce(json_agg(json_build_object('name', application_name, 'state', state, 'sync', sync_state, 'current', replay_lsn IS NOT NULL AND sent_lsn IS NOT NULL AND replay_lsn >= sent_lsn)), '[]'::json)) FROM pg_stat_replication`
	out, err = run(ctx, "kubectl", append(base, "exec", primary, "-c", "postgres", "--", "env", "PGHOST=/controller/run", "psql", "-U", "postgres", "-d", "postgres", "-qAt", "-c", query)...)
	if err != nil {
		return fmt.Errorf("inspect active PostgreSQL replication: %w", err)
	}
	var status struct {
		Primary  bool `json:"primary"`
		Replicas []struct {
			Name, State, Sync string
			Current           bool
		} `json:"replicas"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil || !status.Primary || len(status.Replicas) != replicas-1 {
		return errors.New("PostgreSQL primary does not report every expected streaming standby")
	}
	seen := map[string]bool{}
	synchronous := 0
	for _, replica := range status.Replicas {
		if replica.Name == primary || !slices.Contains(pods, replica.Name) || seen[replica.Name] || replica.State != "streaming" || !replica.Current {
			return errors.New("PostgreSQL replication members are not fully caught up")
		}
		seen[replica.Name] = true
		if replica.Sync == "sync" || replica.Sync == "quorum" {
			synchronous++
		}
	}
	if synchronous < replicas/2 {
		return errors.New("PostgreSQL synchronous replication quorum has not converged")
	}
	return nil
}
