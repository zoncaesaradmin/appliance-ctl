package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
	"github.com/zoncaesaradmin/appliance-ctl/internal/k3s"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

const backupFenceName = "zon-portable-backup-fence"
const backupFenceNamespace = "kube-system"

type backupFenceIdentity struct {
	ClusterID, InventoryFingerprint, Node, NodeUID string
}

type backupFenceRecord struct {
	Version              int                           `json:"version"`
	OwnerID              string                        `json:"ownerId"`
	ClusterID            string                        `json:"clusterId"`
	InventoryFingerprint string                        `json:"inventoryFingerprint"`
	OwnerNode            string                        `json:"ownerNode"`
	OwnerNodeUID         string                        `json:"ownerNodeUid"`
	Phase                string                        `json:"phase"`
	RecoveryNode         string                        `json:"recoveryNode,omitempty"`
	RecoveryNodeUID      string                        `json:"recoveryNodeUid,omitempty"`
	RecoverySetID        string                        `json:"recoverySetId,omitempty"`
	StartedAt            time.Time                     `json:"startedAt"`
	Scales               []recoveryset.DeploymentScale `json:"scales"`
}

type backupFenceResource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		UID             string `json:"uid,omitempty"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
}

type backupFenceStore struct {
	run        cli.Runner
	input      cli.InputRunner
	kubeconfig string
}

func liveBackupFenceStore() backupFenceStore {
	return backupFenceStore{run: cli.Exec, input: cli.ExecInput, kubeconfig: defaultKubeconfigPath}
}

func (s backupFenceStore) read(ctx context.Context) (*backupFenceResource, *backupFenceRecord, error) {
	out, err := s.run(ctx, "kubectl", "--kubeconfig", s.kubeconfig, "-n", backupFenceNamespace, "get", "configmap", backupFenceName, "--ignore-not-found", "-o", "json")
	if err != nil {
		return nil, nil, fmt.Errorf("read cluster backup writer fence: %w", err)
	}
	if strings.TrimSpace(out) == "" {
		return nil, nil, nil
	}
	var resource backupFenceResource
	var record backupFenceRecord
	if json.Unmarshal([]byte(out), &resource) != nil || resource.Metadata.UID == "" || resource.Metadata.ResourceVersion == "" || resource.Metadata.Name != backupFenceName || resource.Metadata.Namespace != backupFenceNamespace ||
		json.Unmarshal([]byte(resource.Data["fence.json"]), &record) != nil || record.validate() != nil {
		return nil, nil, errors.New("cluster backup writer fence is invalid")
	}
	return &resource, &record, nil
}

func (r backupFenceRecord) validate() error {
	if r.Version != 1 || r.OwnerID == "" || r.ClusterID == "" || r.InventoryFingerprint == "" || r.OwnerNode == "" || r.OwnerNodeUID == "" || r.StartedAt.IsZero() || len(r.Scales) == 0 {
		return errors.New("incomplete writer fence identity")
	}
	if r.Phase != "quiescing" && r.Phase != "recovering" && r.Phase != "cutover" && r.Phase != "released" {
		return errors.New("invalid writer fence phase")
	}
	if (r.Phase == "recovering" && (r.RecoveryNode == "" || r.RecoveryNodeUID == "")) || (r.Phase == "cutover" && r.RecoverySetID == "") {
		return errors.New("incomplete recovery ownership")
	}
	seen := map[string]bool{}
	for _, scale := range r.Scales {
		key := scale.Namespace + "/" + scale.Name
		if scale.Namespace == "" || scale.Name == "" || scale.UID == "" || scale.Replicas < 0 || seen[key] {
			return errors.New("invalid fenced deployment identity")
		}
		seen[key] = true
	}
	return nil
}

func (r backupFenceRecord) matches(identity backupFenceIdentity) bool {
	return r.ClusterID == identity.ClusterID && r.InventoryFingerprint == identity.InventoryFingerprint
}

func (r backupFenceRecord) localOwner(identity backupFenceIdentity) bool {
	return r.matches(identity) && r.OwnerNode == identity.Node && r.OwnerNodeUID == identity.NodeUID
}

// Write uses a create-only request or the exact API resourceVersion and UID.
// Keep released records instead of deleting the lock key so a stale local
// journal cannot authorize replay of the recorded deployment scales.
func (s backupFenceStore) write(ctx context.Context, resource *backupFenceResource, record backupFenceRecord) error {
	if err := record.validate(); err != nil {
		return err
	}
	verb := "replace"
	if resource == nil {
		verb = "create"
		resource = &backupFenceResource{APIVersion: "v1", Kind: "ConfigMap"}
		resource.Metadata.Name, resource.Metadata.Namespace = backupFenceName, backupFenceNamespace
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	resource.Data = map[string]string{"fence.json": string(raw)}
	body, err := json.Marshal(resource)
	if err != nil {
		return err
	}
	if _, err := s.input(ctx, body, "kubectl", "--kubeconfig", s.kubeconfig, "-n", backupFenceNamespace, verb, "-f", "-", "-o", "name"); err != nil {
		return errors.New("cluster backup writer fence claim or transition failed; inspect its recorded owner before retrying")
	}
	return nil
}

func (s backupFenceStore) claim(ctx context.Context, identity backupFenceIdentity, scales []recoveryset.DeploymentScale) (backupFenceRecord, error) {
	resource, existing, err := s.read(ctx)
	if err != nil {
		return backupFenceRecord{}, err
	}
	if existing != nil && (!existing.matches(identity) || existing.Phase != "released") {
		return backupFenceRecord{}, fmt.Errorf("cluster backup writer fence already held by %s (owner %s, phase %s)", existing.OwnerNode, existing.OwnerID, existing.Phase)
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return backupFenceRecord{}, err
	}
	record := backupFenceRecord{Version: 1, OwnerID: hex.EncodeToString(token[:]), ClusterID: identity.ClusterID, InventoryFingerprint: identity.InventoryFingerprint, OwnerNode: identity.Node, OwnerNodeUID: identity.NodeUID, Phase: "quiescing", StartedAt: time.Now().UTC(), Scales: scales}
	return record, s.write(ctx, resource, record)
}

func (s backupFenceStore) transition(ctx context.Context, ownerID, from, to, setID string) error {
	resource, record, err := s.read(ctx)
	if err != nil {
		return err
	}
	if record == nil || record.OwnerID != ownerID || record.Phase != from {
		return errors.New("cluster backup writer fence owner or phase changed")
	}
	record.Phase = to
	if setID != "" {
		record.RecoverySetID = setID
	}
	return s.write(ctx, resource, *record)
}

func sharedBackupIdentity(opts cliOptions) (*backupFenceIdentity, error) {
	if opts.clusterInventoryPath == "" {
		return nil, nil
	}
	inventory, err := clustertopology.Load(opts.clusterInventoryPath)
	if err != nil {
		return nil, err
	}
	if len(inventory.Nodes) < 2 {
		return nil, nil
	}
	addresses, err := clustertopology.LocalAddresses()
	if err != nil {
		return nil, err
	}
	if err := inventory.ValidateLocalAddress(opts.nodeName, addresses); err != nil {
		return nil, err
	}
	fingerprint, err := inventory.Fingerprint()
	if err != nil {
		return nil, err
	}
	staged, err := clustertopology.LoadBootstrapState(filepath.Join(opts.stateDir, "cluster-bootstrap-state.json"))
	if err != nil || staged == nil || staged.LocalNode != opts.nodeName || staged.NodeUID == "" || staged.InventoryFingerprint != fingerprint || staged.ClusterID == "" {
		return nil, errors.New("shared backup writer fence requires the verified local embedded-etcd enrollment receipt")
	}
	return &backupFenceIdentity{ClusterID: staged.ClusterID, InventoryFingerprint: fingerprint, Node: staged.LocalNode, NodeUID: staged.NodeUID}, nil
}

func removeBackupJournal(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func resumeSharedBackup(ctx context.Context, store backupFenceStore, record backupFenceRecord, path string) error {
	_, current, err := store.read(ctx)
	if err != nil {
		return err
	}
	if current == nil || current.OwnerID != record.OwnerID || current.Phase != record.Phase || current.RecoveryNodeUID != record.RecoveryNodeUID {
		return errors.New("cluster backup writer fence changed before resume")
	}
	if record.Phase != "quiescing" && record.Phase != "recovering" {
		return errors.New("a planned cutover fence must be reconciled through signed recovery")
	}
	if err := recoveryset.ResumeApplications(ctx, store.run, store.kubeconfig, current.Scales); err != nil {
		return err
	}
	if err := store.transition(ctx, record.OwnerID, record.Phase, "released", ""); err != nil {
		return err
	}
	return removeBackupJournal(path)
}

func validateFenceNode(ctx context.Context, store backupFenceStore, name, uid string) (present, ready bool, err error) {
	out, err := store.run(ctx, "kubectl", "--kubeconfig", store.kubeconfig, "get", "node", name, "--ignore-not-found", "-o", "json")
	if err != nil {
		return false, false, err
	}
	if strings.TrimSpace(out) == "" {
		return false, false, nil
	}
	var node struct {
		Metadata struct{ UID string }
		Status   struct {
			Conditions []struct{ Type, Status string }
		}
	}
	if json.Unmarshal([]byte(out), &node) != nil || node.Metadata.UID != uid {
		return false, false, errors.New("backup fence node identity changed")
	}
	for _, condition := range node.Status.Conditions {
		ready = ready || (condition.Type == "Ready" && condition.Status == "True")
	}
	return true, ready, nil
}

// An operator must independently fence the original coordinator before
// running cross-node recovery. NotReady is only a rejection check; it is
// never sufficient proof of fencing or authority for an automatic takeover.
func recoverSharedBackup(ctx context.Context, store backupFenceStore, identity backupFenceIdentity, confirmation, path string, dryRun bool) error {
	resource, record, err := store.read(ctx)
	if err != nil {
		return err
	}
	if record == nil || !record.matches(identity) || (record.Phase != "quiescing" && record.Phase != "recovering") {
		return errors.New("no ordinary interrupted writer fence matches this enrolled cluster")
	}
	if confirmation != "fenced-backup-owner:"+record.OwnerID {
		return fmt.Errorf("confirm this exact fenced coordinator with --confirm fenced-backup-owner:%s", record.OwnerID)
	}
	if present, ready, err := validateFenceNode(ctx, store, identity.Node, identity.NodeUID); err != nil || !present || !ready {
		return errors.New("recovery must run on a ready, verified surviving Kubernetes node")
	}
	if record.Phase == "recovering" {
		if record.RecoveryNode != identity.Node || record.RecoveryNodeUID != identity.NodeUID {
			return errors.New("another surviving node already claimed writer-fence recovery; reconcile that owner first")
		}
	} else if !record.localOwner(identity) {
		if _, ready, err := validateFenceNode(ctx, store, record.OwnerNode, record.OwnerNodeUID); err != nil || ready {
			return errors.New("original coordinator still appears ready or cannot be identified; independently fence it before recovery")
		}
	}
	if data, err := os.ReadFile(path); err == nil {
		var local backupFenceRecord
		if json.Unmarshal(data, &local) != nil || local.OwnerID != record.OwnerID {
			return errors.New("local backup journal belongs to a different operation")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if dryRun {
		return nil
	}
	if record.Phase == "quiescing" {
		record.Phase, record.RecoveryNode, record.RecoveryNodeUID = "recovering", identity.Node, identity.NodeUID
		if err := store.write(ctx, resource, *record); err != nil {
			return err
		}
	}
	return resumeSharedBackup(ctx, store, *record, path)
}

func runBackupFenceRecover(ctx context.Context, opts cliOptions, result commandResult) commandResult {
	identity, err := sharedBackupIdentity(opts)
	if err != nil || identity == nil {
		return finish(result, "failed", 2, "backup-fence-recover requires an enrolled multi-server --cluster-inventory and local node identity", nil)
	}
	if err := recoverSharedBackup(ctx, liveBackupFenceStore(), *identity, opts.confirm, filepath.Join(opts.stateDir, "ha-backup.json"), opts.dryRun); err != nil {
		return finish(result, "failed", 1, "backup-fence-recover: "+err.Error(), nil)
	}
	if !opts.dryRun {
		if err := cleanupPortableBackupStaging(opts.stateDir); err != nil {
			return finish(result, "failed", 1, "backup-fence-recover: protected staging cleanup: "+err.Error(), nil)
		}
	}
	message := "interrupted ordinary backup reconciled and exact application replicas resumed"
	if opts.dryRun {
		message = "interrupted backup recovery inputs validated (dry run)"
	}
	return finish(result, "succeeded", 0, message, nil)
}

// All mutating lifecycle entry points share this check. The controller's host
// lock alone cannot protect an operation launched on another enrolled server.
func requireNoSharedBackupFence(ctx context.Context, opts cliOptions, command string) error {
	if command == "backup" || command == "backup-fence-recover" {
		return nil
	}
	staged, err := clustertopology.LoadBootstrapState(filepath.Join(opts.stateDir, "cluster-bootstrap-state.json"))
	if err != nil || staged == nil {
		return err
	}
	signal, err := k3s.DetectService(defaultK3sUnitName)
	if err != nil || !signal.Active {
		return err
	}
	// The final member in a planned, recovery-backed cluster reset loses the
	// etcd majority. The existing reset resolver authenticates that exact
	// portable set and its key independently on every member.
	portableReset := command == "factory-reset" && opts.confirm == "portable-recovery-reset" && opts.recoverySetPath != "" && opts.configurationArchiveKeyFile != ""
	_, record, err := liveBackupFenceStore().read(ctx)
	if err != nil {
		if portableReset {
			return nil
		}
		return err
	}
	if record == nil || record.Phase == "released" {
		return nil
	}
	if record.ClusterID == staged.ClusterID && record.InventoryFingerprint == staged.InventoryFingerprint && record.Phase == "cutover" && portableReset {
		data, err := os.ReadFile(filepath.Join(opts.recoverySetPath, "manifest.json"))
		var manifest struct{ ID string }
		if err == nil && json.Unmarshal(data, &manifest) == nil && manifest.ID == record.RecoverySetID {
			return nil
		}
	}
	return fmt.Errorf("cluster backup writer fence is held by %s (owner %s, phase %s); reconcile it before %s", record.OwnerNode, record.OwnerID, record.Phase, command)
}
