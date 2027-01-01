package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

type logicalRestoreJournal struct {
	SetID        string                        `json:"setId"`
	SetDigest    string                        `json:"setDigest"`
	Phase        string                        `json:"phase"`
	SafetyBackup string                        `json:"safetyBackup,omitempty"`
	Scales       []recoveryset.DeploymentScale `json:"scales"`
}

func writeRecoveryJournal(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".recovery-journal-")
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
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func hasLogicalProviders(set recoveryset.Manifest) bool {
	blob, messaging := false, false
	for _, artifact := range set.Artifacts {
		if artifact.Path == recoveryset.BlobManifestPath {
			blob = true
		}
		if artifact.Path == recoveryset.MessagingManifestPath {
			messaging = true
		}
	}
	return blob && messaging
}

func ensureNoRecoveryJournal(stateDir string, names ...string) error {
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(stateDir, name)); err == nil {
			return fmt.Errorf("pending %s must be resumed before another recovery operation", name)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// beginLogicalBackup fences all application writers so the database and
// provider archives describe the same point in time. The replica receipt
// remains recoverable if the backup process is interrupted.
const portableCutoverJournal = "portable-cutover.json"

func resumePendingLogicalBackup(ctx context.Context, opts cliOptions) error {
	if err := ensureNoRecoveryJournal(opts.stateDir, "ha-migration.json", "ha-restore.json", portableCutoverJournal); err != nil {
		return err
	}
	path := filepath.Join(opts.stateDir, "ha-backup.json")
	identity, err := sharedBackupIdentity(opts)
	if err != nil {
		return err
	}
	if identity != nil {
		store := liveBackupFenceStore()
		_, record, err := store.read(ctx)
		if err != nil {
			return err
		}
		if record != nil {
			if !record.matches(*identity) {
				return fmt.Errorf("cluster backup writer fence identity differs from enrollment")
			}
			if record.Phase != "released" {
				// The host-wide installer lock is already held by dispatch. Only
				// the original enrolled host can recover automatically; a lease
				// timeout or a NotReady node never proves coordinator death.
				if record.Phase != "quiescing" || !record.localOwner(*identity) {
					return fmt.Errorf("cluster backup fence is held by %s (owner %s, phase %s); reconcile it before another backup", record.OwnerNode, record.OwnerID, record.Phase)
				}
				return resumeSharedBackup(ctx, store, *record, path)
			}
			if data, err := os.ReadFile(path); err == nil {
				var local backupFenceRecord
				if json.Unmarshal(data, &local) != nil || local.OwnerID != record.OwnerID {
					return fmt.Errorf("stale local backup writer fence requires reconciliation")
				}
				return removeBackupJournal(path)
			} else if !os.IsNotExist(err) {
				return err
			}
			return nil
		}
	}
	// Older local-only array journals remain recoverable on their original
	// host. A new shared journal missing its cluster record fails closed.
	if data, err := os.ReadFile(path); err == nil {
		var prior []recoveryset.DeploymentScale
		if err := json.Unmarshal(data, &prior); err != nil {
			return err
		}
		if err := recoveryset.ResumeApplications(ctx, cli.Exec, defaultKubeconfigPath, prior); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func beginLogicalBackup(ctx context.Context, opts cliOptions, portable ...bool) ([]recoveryset.DeploymentScale, string, *backupFenceRecord, error) {
	if err := resumePendingLogicalBackup(ctx, opts); err != nil {
		return nil, "", nil, err
	}
	path := filepath.Join(opts.stateDir, "ha-backup.json")
	scales, err := recoveryset.CaptureApplicationScales(ctx, cli.Exec, defaultKubeconfigPath, portable...)
	if err != nil {
		return nil, "", nil, err
	}
	identity, err := sharedBackupIdentity(opts)
	if err != nil {
		return nil, "", nil, err
	}
	if identity != nil {
		store := liveBackupFenceStore()
		record, err := store.claim(ctx, *identity, scales)
		if err != nil {
			return nil, "", nil, err
		}
		if err := writeRecoveryJournal(path, record); err != nil {
			return nil, "", nil, err
		}
		return scales, path, &record, nil
	}
	if err := writeRecoveryJournal(path, scales); err != nil {
		return nil, "", nil, err
	}
	return scales, path, nil, nil
}

// Older pre-broker receipts can still use a raw singleton blob archive.
// Signed coordinated appliances always require the logical messaging provider.
func supportsLogicalProviderBackup(ctx context.Context, installed *state.InstalledState) (bool, error) {
	if installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 {
		return true, nil
	}
	service, err := cli.Exec(ctx, "kubectl", "--kubeconfig", defaultKubeconfigPath, "-n", blobStorageNamespace, "get", "service", "message-broker", "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, fmt.Errorf("inspect message broker: %w", err)
	}
	return strings.TrimSpace(service) != "", nil
}

func createRecoverySafetyCheckpoint(ctx context.Context, root string, opts cliOptions, installed *state.InstalledState, exporter recoveryset.KubernetesPostgresExporter, provider recoveryset.KubernetesInfrastructure) error {
	logical, err := supportsLogicalProviderBackup(ctx, installed)
	if err != nil {
		return err
	}
	if logical {
		_, err := recoveryset.CreateLogicalCheckpoint(ctx, root, filepath.Base(root), installed.InstalledVersion, installedStatePath(opts.stateDir), exporter, provider)
		return err
	}
	database, err := exporter.Export(ctx, filepath.Join(root, "database.dump"))
	if err != nil {
		return err
	}
	if err := exporter.VerifyRestore(ctx, database); err != nil {
		return err
	}
	blob := filepath.Join(root, "blob-storage.tar")
	if err := archiveQuiescedBlobStorage(ctx, cli.Exec, hostdirs.BlobStorageDir, blob); err != nil {
		return err
	}
	blobSHA, err := recoveryset.ChecksumFile(blob)
	if err != nil {
		return err
	}
	receipt := filepath.Join(root, "installed-state.json")
	if err := copyProtectedFile(installedStatePath(opts.stateDir), receipt); err != nil {
		return err
	}
	receiptSHA, err := recoveryset.ChecksumFile(receipt)
	if err != nil {
		return err
	}
	manifest := recoveryset.Manifest{
		Format: recoveryset.Format, ID: filepath.Base(root), PlatformVersion: installed.InstalledVersion, CreatedAt: time.Now().UTC(),
		Database:  recoveryset.DatabaseArtifact{Engine: database.Engine, Format: database.Format, Path: "database.dump", SHA256: database.SHA256},
		Artifacts: []recoveryset.Artifact{{Path: "blob-storage.tar", SHA256: blobSHA}, {Path: "installed-state.json", SHA256: receiptSHA}},
	}
	if err := recoveryset.VerifyFiles(root, manifest); err != nil {
		return err
	}
	return recoveryset.Save(root, manifest)
}

func runProviderRecoveryRestore(ctx context.Context, opts cliOptions, installed *state.InstalledState, set recoveryset.Manifest, logger *slog.Logger, result commandResult, rawBlobPath string) (out commandResult) {
	fail := func(err error) commandResult {
		return finish(result, "failed", 1, "restore: "+err.Error(), nil)
	}
	if installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 {
		if err := validateCoordinatedRecoveryReadiness(ctx, opts, installed); err != nil {
			return fail(err)
		}
	} else if err := requireLegacySingleHostLifecycle(opts, installed, "restore"); err != nil {
		return fail(err)
	}
	if err := ensureNoRecoveryJournal(opts.stateDir, "ha-migration.json", "ha-backup.json"); err != nil {
		return fail(err)
	}
	if set.PlatformVersion != installed.InstalledVersion {
		return fail(fmt.Errorf("backup platform version differs from installed version"))
	}
	if !set.DeclaresArtifact("installed-state.json") {
		return fail(fmt.Errorf("recovery set has no declared installation receipt"))
	}
	recovered, err := state.Load(filepath.Join(opts.recoverySetPath, "installed-state.json"))
	if err != nil || recovered == nil || recovered.ApplianceInstanceID != installed.ApplianceInstanceID || recovered.ApplianceProfile != installed.ApplianceProfile || recovered.Components.PostgresImageReference != installed.Components.PostgresImageReference || recovered.Components.CNPGPostgresImageReference != installed.Components.CNPGPostgresImageReference || recovered.Deployment.UsesCNPG() != installed.Deployment.UsesCNPG() {
		return fail(fmt.Errorf("backup appliance identity, profile or database pin differs"))
	}
	if rawBlobPath == "" {
		if err := recoveryset.ValidateProviderBackup(opts.recoverySetPath, set, true, true); err != nil {
			return fail(err)
		}
	}
	digest, err := recoveryset.ChecksumFile(filepath.Join(opts.recoverySetPath, "manifest.json"))
	if err != nil {
		return fail(err)
	}
	path := filepath.Join(opts.stateDir, "ha-restore.json")
	var journal logicalRestoreJournal
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &journal); err != nil {
			return fail(err)
		}
		if journal.SetID != set.ID || journal.SetDigest != digest {
			// After a partially applied restore, the explicitly verified safety
			// checkpoint is the only alternative source that can be selected.
			requested, _ := filepath.Abs(opts.recoverySetPath)
			safety, _ := filepath.Abs(journal.SafetyBackup)
			if journal.Phase != "backed-up" || journal.SafetyBackup == "" || requested != safety {
				return fail(fmt.Errorf("resume the previously selected recovery set or its pre-restore checkpoint"))
			}
			if opts.dryRun {
				return finish(result, "succeeded", 0, "pre-restore checkpoint inputs validated (dry run)", nil)
			}
			journal.SetID, journal.SetDigest = set.ID, digest
			if err := writeRecoveryJournal(path, journal); err != nil {
				return fail(err)
			}
		}
	} else if os.IsNotExist(err) {
		if opts.dryRun {
			return finish(result, "succeeded", 0, "recovery-set inputs validated (dry run)", nil)
		}
		scales, err := recoveryset.CaptureApplicationScales(ctx, cli.Exec, defaultKubeconfigPath)
		if err != nil {
			return fail(err)
		}
		journal = logicalRestoreJournal{SetID: set.ID, SetDigest: digest, Phase: "quiescing", Scales: scales}
		if err := writeRecoveryJournal(path, journal); err != nil {
			return fail(err)
		}
	} else {
		return fail(err)
	}
	if opts.dryRun {
		return finish(result, "succeeded", 0, "recovery-set resume inputs validated (dry run)", nil)
	}
	defer func() {
		if out.Status != "succeeded" && journal.Phase == "quiescing" {
			resumeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
			defer cancel()
			if err := recoveryset.ResumeApplications(resumeCtx, cli.Exec, defaultKubeconfigPath, journal.Scales); err != nil {
				out.Message += "; resume source applications: " + err.Error()
			}
		}
	}()
	if journal.Phase != "restored" {
		if err := recoveryset.QuiesceApplications(ctx, cli.Exec, defaultKubeconfigPath, journal.Scales); err != nil {
			return fail(err)
		}
		provider := recoveryset.KubernetesInfrastructure{Kubeconfig: defaultKubeconfigPath}
		if journal.Phase == "quiescing" {
			base := filepath.Join(backupRootDir(opts.stateDir), "pre-restore")
			if err := os.MkdirAll(base, 0700); err != nil {
				return fail(err)
			}
			root, err := os.MkdirTemp(base, "checkpoint-")
			if err != nil {
				return fail(err)
			}
			exporter := recoveryset.KubernetesPostgresExporter{RequiredMiniAppDatabases: recoveryset.MiniAppDatabases(installed.Components.MiniApps), Kubeconfig: defaultKubeconfigPath, Namespace: "ace-infra", StatefulSet: "platform-postgres", CNPG: installed.Deployment.UsesCNPG(), Image: installed.Components.PostgresImageReference}
			if err := createRecoverySafetyCheckpoint(ctx, root, opts, installed, exporter, provider); err != nil {
				return fail(err)
			}
			journal.SafetyBackup = root
			journal.Phase = "backed-up"
			if err := writeRecoveryJournal(path, journal); err != nil {
				return fail(err)
			}
		}
		if journal.Phase != "backed-up" || journal.SafetyBackup == "" {
			return fail(fmt.Errorf("invalid provider restore journal"))
		}
		safety, err := recoveryset.Load(journal.SafetyBackup)
		if err != nil {
			return fail(err)
		}
		if err := recoveryset.VerifyFiles(journal.SafetyBackup, safety); err != nil {
			return fail(err)
		}
		nodes := 1
		if installed.Cluster != nil {
			nodes = len(installed.Cluster.Nodes)
		}
		replicas := installed.Deployment.MessagingReplicas(nodes)
		exporter := recoveryset.KubernetesPostgresExporter{RequiredMiniAppDatabases: recoveryset.MiniAppDatabases(installed.Components.MiniApps), Kubeconfig: defaultKubeconfigPath, Namespace: "ace-infra", StatefulSet: "platform-postgres", CNPG: installed.Deployment.UsesCNPG(), Image: installed.Components.PostgresImageReference}
		targetDatabase := set.Database
		targetDatabase.Path = filepath.Join(opts.recoverySetPath, targetDatabase.Path)
		if err := exporter.VerifyRestore(ctx, targetDatabase); err != nil {
			return fail(fmt.Errorf("requested database archive failed isolated restore verification: %w", err))
		}
		if rawBlobPath == "" {
			if err := provider.Replace(ctx, opts.recoverySetPath, set, true, true, replicas); err != nil {
				return fail(err)
			}
		} else {
			if err := withStoppedBlobStorage(ctx, cli.Exec, true, func() error {
				return restoreTar(rawBlobPath, hostdirs.BlobStorageDir)
			}); err != nil {
				return fail(err)
			}
		}
		if err := recoveryset.RestorePostgresProvider(ctx, cli.Exec, cli.ExecFileInput, defaultKubeconfigPath, "ace-infra", filepath.Join(opts.recoverySetPath, set.Database.Path), installed.Deployment.UsesCNPG(), recoveryset.MiniAppDatabases(installed.Components.MiniApps)...); err != nil {
			return fail(err)
		}
		journal.Phase = "restored"
		if err := writeRecoveryJournal(path, journal); err != nil {
			return fail(err)
		}
	}
	if err := recoveryset.ResumeApplications(ctx, cli.Exec, defaultKubeconfigPath, journal.Scales); err != nil {
		return fail(err)
	}
	if err := os.Remove(path); err != nil {
		return fail(err)
	}
	logger.Info("infrastructure recovery set restored", "recoverySetId", set.ID)
	return finish(result, "succeeded", 0, "recovery set restored; pre-restore checkpoint retained", nil)
}
