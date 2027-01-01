package main

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/configarchive"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

// runPostgresRecoveryRestore restores a verified recovery set into an already
// installed compatible appliance. It deliberately quiesces control-plane
// writers first; a recovery set never contains the product bundle itself.
func runPostgresRecoveryRestore(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	if opts.confirm != "restore-recovery-set" || !opts.acknowledgeDataLoss {
		return finish(result, "failed", 2, "restore: --recovery-set requires --confirm restore-recovery-set and --acknowledge-data-loss", nil)
	}
	if portable, err := recoveryset.IsPortable(opts.recoverySetPath); err == nil && portable {
		return finish(result, "failed", 1, "restore: portable recovery sets use fresh installation with --bootstrap-mode restore-recovery-set and --configuration-archive-key-file", nil)
	}
	set, err := recoveryset.Load(opts.recoverySetPath)
	if err != nil {
		return finish(result, "failed", 1, "restore: "+err.Error(), nil)
	}
	if err := recoveryset.VerifyFiles(opts.recoverySetPath, set); err != nil {
		return finish(result, "failed", 1, "restore: "+err.Error(), nil)
	}
	installed, err := state.Load(installedStatePath(opts.stateDir))
	if err != nil || installed == nil || installed.Components.DatabaseEngine != "postgres" {
		return finish(result, "failed", 1, "restore: a PostgreSQL appliance installation is required", nil)
	}
	if hasLogicalProviders(set) {
		return runProviderRecoveryRestore(ctx, opts, installed, set, logger, result, "")
	}
	if installed.Deployment.InfrastructurePolicy() != "" {
		return finish(result, "failed", 1, "restore: clustered infrastructure requires a logical provider backup", nil)
	}
	if installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 && len(installed.Cluster.Nodes) != 1 {
		return finish(result, "failed", 1, "restore: a legacy raw blob archive requires a single-server appliance; use a logical recovery set for coordinated restore", nil)
	}
	if !set.DeclaresArtifact("blob-storage.tar") {
		return finish(result, "failed", 1, "restore: recovery set has no blob-storage artifact", nil)
	}
	return runProviderRecoveryRestore(ctx, opts, installed, set, logger, result, filepath.Join(opts.recoverySetPath, "blob-storage.tar"))

}

func restoreTar(archive, destination string) error {
	if destination != hostdirs.BlobStorageDir {
		return fmt.Errorf("refusing to restore outside appliance blob-storage root")
	}
	parent := filepath.Dir(destination)
	ownerUID, ownerGID, preserveOwner := 0, 0, false
	if info, statErr := os.Stat(destination); statErr == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			ownerUID, ownerGID, preserveOwner = int(stat.Uid), int(stat.Gid), true
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	staged, err := os.MkdirTemp(parent, ".blob-storage-recovery-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	if err := os.Chmod(staged, 0o770); err != nil {
		return err
	}
	in, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer in.Close()
	r := tar.NewReader(in)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.IsAbs(h.Name) || strings.HasPrefix(filepath.Clean(h.Name), "..") {
			return fmt.Errorf("unsafe blob archive path %q", h.Name)
		}
		path := filepath.Join(staged, h.Name)
		if h.FileInfo().IsDir() {
			if err := os.MkdirAll(path, 0o770); err != nil {
				return err
			}
			continue
		}
		if !h.FileInfo().Mode().IsRegular() {
			return fmt.Errorf("unsupported blob archive entry %q", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o660)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, r)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if preserveOwner {
		if err := chownRecoveryTree(staged, ownerUID, ownerGID); err != nil {
			return fmt.Errorf("restore blob storage ownership: %w", err)
		}
	}
	previous, err := os.MkdirTemp(parent, ".blob-storage-recovery-previous-")
	if err != nil {
		return err
	}
	if err := os.Remove(previous); err != nil {
		return err
	}
	hadDestination := false
	if _, err := os.Lstat(destination); err == nil {
		hadDestination = true
		if err := os.Rename(destination, previous); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(staged, destination); err != nil {
		if hadDestination {
			if rollbackErr := os.Rename(previous, destination); rollbackErr != nil {
				return errors.Join(err, fmt.Errorf("original blob storage retained at %s: %w", previous, rollbackErr))
			}
		}
		return err
	}
	if hadDestination {
		if err := os.RemoveAll(previous); err != nil {
			return err
		}
	}
	return nil
}

func chownRecoveryTree(root string, uid, gid int) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	})
}

// runPostgresRecoveryBackup exports a declared logical recovery set. When
// explicitly selected with an operator-held key, it also captures runtime data and
// the native embedded-etcd recovery point in an authenticated envelope.
func runPostgresRecoveryBackup(ctx context.Context, opts cliOptions, installed *state.InstalledState, logger *slog.Logger, result commandResult) (out commandResult) {
	if !opts.dryRun {
		if err := resumePendingLogicalBackup(ctx, opts); err != nil {
			return finish(result, "failed", 1, "backup: "+err.Error(), nil)
		}
		if err := cleanupPortableBackupStaging(opts.stateDir); err != nil {
			return finish(result, "failed", 1, "backup: abandoned protected staging: "+err.Error(), nil)
		}
	}
	if strings.TrimSpace(opts.recoverySetPath) == "" {
		return finish(result, "failed", 1, "backup: PostgreSQL requires --recovery-set <empty destination directory>; legacy K3s-directory backups are not valid", nil)
	}
	if strings.TrimSpace(installed.Components.PostgresImageReference) == "" {
		return finish(result, "failed", 1, "backup: installed state has no pinned PostgreSQL image reference", nil)
	}
	// Portable recovery includes application configuration in the logical
	// database. Export an additional independent config archive only if the
	// operator supplies its endpoint/token (or a prepared archive).
	if opts.portableRecovery && opts.configurationEndpoint == "" && opts.configurationTokenFile == "" && opts.preparedConfigurationArchive == "" {
		opts.recoveryDataOnly = true
	}
	if opts.recoveryDataOnly && opts.preparedConfigurationArchive != "" {
		return finish(result, "failed", 1, "backup: --recovery-data-only cannot be combined with --prepared-configuration-archive", nil)
	}
	if !opts.recoveryDataOnly && opts.preparedConfigurationArchive == "" {
		if _, _, _, err := configurationCommandInputs(opts); err != nil {
			return finish(result, "failed", 1, "backup: configuration archive inputs: "+err.Error(), nil)
		}
	}
	portable := opts.portableRecovery
	var recoveryKey []byte
	var validateRuntimeAssets func(recoveryset.RuntimeState) error
	if portable {
		var err error
		recoveryKey, err = readPortableRecoveryKey(opts.configurationArchiveKeyFile)
		if err != nil {
			return finish(result, "failed", 1, "backup: recovery key: "+err.Error(), nil)
		}
		if installed.Cluster != nil && installed.Cluster.ControlPlaneNode != "" && installed.Cluster.ControlPlaneNode != opts.nodeName {
			return finish(result, "failed", 1, "backup: portable host data must be captured on the enrolled bootstrap server", nil)
		}
		if installed.GeoSnapshot != nil && installed.GeoSnapshot.Enabled && !installed.GeoSnapshot.Managed && !installed.GeoSnapshot.Consumer {
			return finish(result, "failed", 1, "backup: external Geo snapshot storage requires a verified external recovery adapter", nil)
		}
		version := installed.Components.MetadataVersion
		if version == "" || filepath.Base(version) != version || version == "." || version == ".." {
			return finish(result, "failed", 1, "backup: original signed metadata version required for portable recovery", nil)
		}
		archive := filepath.Join(opts.stateDir, "metadata-bundles", metadatabundle.DirectoryName(version)+".tar.zst")
		policy, err := portableAssetPolicy(installed, archive)
		if err != nil {
			return finish(result, "failed", 1, "backup: signed runtime asset policy: "+err.Error(), nil)
		}
		validateRuntimeAssets = func(runtime recoveryset.RuntimeState) error {
			return validatePortableAssets(policy, runtime)
		}
	}
	if opts.dryRun {
		return finish(result, "succeeded", 0, "PostgreSQL recovery-set inputs validated (dry run)", nil)
	}
	logical, err := supportsLogicalProviderBackup(ctx, installed)
	if err != nil {
		return finish(result, "failed", 1, "backup: "+err.Error(), nil)
	}

	destination, err := prepareRecoverySetRoot(opts.recoverySetPath)
	if err != nil {
		return finish(result, "failed", 1, "backup: "+err.Error(), nil)
	}
	root := destination
	if portable {
		root, err = portableBackupStaging(opts.stateDir, destination)
		if err != nil {
			return finish(result, "failed", 1, "backup: prepare protected staging: "+err.Error(), nil)
		}
		defer func() {
			if err := cleanupPortableBackupStaging(opts.stateDir); err != nil {
				out = finish(result, "failed", 1, "backup: protected plaintext cleanup: "+err.Error(), nil)
			}
		}()
	}
	id, err := newRecoverySetID()
	if err != nil {
		return finish(result, "failed", 1, "backup: "+err.Error(), nil)
	}

	configPath := filepath.Join(root, "configuration.zonconfig")
	var revisionID string
	if opts.recoveryDataOnly {
		configPath = ""
	} else if opts.preparedConfigurationArchive != "" {
		if err := copyProtectedFile(opts.preparedConfigurationArchive, configPath); err != nil {
			return finish(result, "failed", 1, "backup: stage supplied configuration archive: "+err.Error(), nil)
		}
	} else {
		endpoint, token, key, err := configurationCommandInputs(opts)
		if err != nil {
			return finish(result, "failed", 1, "backup: "+err.Error(), nil)
		}
		revision, err := captureConfiguration(ctx, endpoint, token)
		if err != nil {
			return finish(result, "failed", 1, "backup: capture configuration: "+err.Error(), nil)
		}
		revisionID = revision.ID
		archive, _, err := configarchive.Seal(revision.ID, revision.SchemaVersion, revision.Payload, key)
		if err != nil {
			return finish(result, "failed", 1, "backup: seal configuration archive: "+err.Error(), nil)
		}
		if err := writeProtectedArchive(configPath, archive); err != nil {
			return finish(result, "failed", 1, "backup: write configuration archive: "+err.Error(), nil)
		}
	}
	if configPath != "" {
		if _, err := os.Stat(configPath); err != nil {
			return finish(result, "failed", 1, "backup: write configuration archive: "+err.Error(), nil)
		}
	}

	var sharedFence *backupFenceRecord
	{
		scales, journal, fence, err := beginLogicalBackup(ctx, opts, portable)
		if err != nil {
			return finish(result, "failed", 1, "backup: "+err.Error(), nil)
		}
		sharedFence = fence
		defer func() {
			if opts.keepWritersFenced && out.Status == "succeeded" {
				return // The verified set owns the durable writer fence until reset.
			}
			resumeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if sharedFence != nil {
				if err := resumeSharedBackup(resumeCtx, liveBackupFenceStore(), *sharedFence, journal); err != nil {
					out = finish(result, "failed", 1, "backup: resume shared writer fence: "+err.Error(), nil)
				}
				return
			}
			if err := recoveryset.ResumeApplications(resumeCtx, cli.Exec, defaultKubeconfigPath, scales); err != nil {
				out = finish(result, "failed", 1, "backup: resume applications: "+err.Error(), nil)
				return
			}
			if err := os.Remove(journal); err != nil {
				out = finish(result, "failed", 1, "backup: remove writer fence: "+err.Error(), nil)
			}
		}()
		if err := recoveryset.QuiesceApplications(ctx, cli.Exec, defaultKubeconfigPath, scales); err != nil {
			return finish(result, "failed", 1, "backup: "+err.Error(), nil)
		}
	}
	dumpPath := filepath.Join(root, "database.dump")
	exporter := recoveryset.KubernetesPostgresExporter{RequiredMiniAppDatabases: recoveryset.MiniAppDatabases(installed.Components.MiniApps), Kubeconfig: defaultKubeconfigPath, Namespace: "ace-infra", StatefulSet: "platform-postgres", CNPG: installed.Deployment.UsesCNPG(), Image: installed.Components.PostgresImageReference}
	database, err := exporter.Export(ctx, dumpPath)
	if err != nil {
		return finish(result, "failed", 1, "backup: "+err.Error(), nil)
	}
	if err := exporter.VerifyRestore(ctx, database); err != nil {
		return finish(result, "failed", 1, "backup: rejected un-restorable PostgreSQL dump: "+err.Error(), nil)
	}

	var providerArtifacts []recoveryset.Artifact
	if logical {
		provider := recoveryset.KubernetesInfrastructure{Kubeconfig: defaultKubeconfigPath}
		providerArtifacts, err = provider.Export(ctx, root, true, true)
		if err != nil {
			return finish(result, "failed", 1, "backup: logical provider export: "+err.Error(), nil)
		}
	} else {
		blobPath := filepath.Join(root, "blob-storage.tar")
		if err := archiveQuiescedBlobStorage(ctx, cli.Exec, hostdirs.BlobStorageDir, blobPath); err != nil {
			return finish(result, "failed", 1, "backup: archive blob storage: "+err.Error(), nil)
		}
		blobSum, err := recoveryset.ChecksumFile(blobPath)
		if err != nil {
			return finish(result, "failed", 1, "backup: checksum blob storage: "+err.Error(), nil)
		}
		providerArtifacts = []recoveryset.Artifact{{Path: "blob-storage.tar", SHA256: blobSum}}
	}

	if portable {
		runtimeArtifacts, err := capturePortableRuntime(ctx, root, id, opts, installed)
		if err != nil {
			return finish(result, "failed", 1, "backup: portable runtime state: "+err.Error(), nil)
		}
		providerArtifacts = append(providerArtifacts, runtimeArtifacts...)
	}
	receiptPath := filepath.Join(root, "installed-state.json")
	if err := copyProtectedFile(installedStatePath(opts.stateDir), receiptPath); err != nil {
		return finish(result, "failed", 1, "backup: copy installation receipt: "+err.Error(), nil)
	}
	configSum := ""
	if configPath != "" {
		configSum, _ = recoveryset.ChecksumFile(configPath)
	}
	receiptSum, _ := recoveryset.ChecksumFile(receiptPath)
	policyText := "This development clean-reinstall recovery set contains a verified PostgreSQL logical dump, blob-storage objects, and the installation receipt. Workspace source trees, build caches, models, logs, and registry caches are excluded.\n"
	if configPath != "" {
		policyText = "This system backup contains a verified PostgreSQL logical dump, encrypted desired configuration, blob-storage objects, and the installation receipt. The configuration key is deliberately operator-held and is not stored beside its ciphertext. Workspace source trees, build caches, models, logs, and registry caches are excluded.\n"
	}
	if logical {
		policyText = "This verified logical recovery set contains PostgreSQL data, all S3 objects and metadata, JetStream snapshots and durable consumer state, and the installation receipt. In-place restore on the existing appliance preserves its runtime secrets. Fresh-host recovery of runtime secrets requires a separate qualified procedure.\n"
	}
	if portable {
		policyText = "Encrypted portable recovery set containing verified provider data, appliance identity keys, claimed application volumes, host data and the installation receipt. Keep the operator-held recovery key independently. Restore onto a fresh signed installation."
	}
	policy := []byte(policyText)
	policyPath := filepath.Join(root, "RECOVERY-SCOPE.txt")
	if err := os.WriteFile(policyPath, policy, 0o600); err != nil {
		return finish(result, "failed", 1, "backup: write recovery scope: "+err.Error(), nil)
	}
	policySum, _ := recoveryset.ChecksumFile(policyPath)
	manifest := recoveryset.Manifest{
		Format:          recoveryset.Format,
		ID:              id,
		CreatedAt:       time.Now().UTC(),
		PlatformVersion: installed.InstalledVersion,
		Database:        recoveryset.DatabaseArtifact{Engine: database.Engine, Format: database.Format, Path: "database.dump", SHA256: database.SHA256},
		Artifacts:       append(providerArtifacts, recoveryset.Artifact{Path: "installed-state.json", SHA256: receiptSum}, recoveryset.Artifact{Path: "RECOVERY-SCOPE.txt", SHA256: policySum}),
	}
	if configPath != "" {
		manifest.ConfigurationArchive = "configuration.zonconfig"
		manifest.ConfigurationSHA256 = configSum
	}
	if err := recoveryset.VerifyFiles(root, manifest); err != nil {
		return finish(result, "failed", 1, "backup: final recovery-set verification: "+err.Error(), nil)
	}
	if logical {
		if err := recoveryset.ValidateProviderBackup(root, manifest, true, true); err != nil {
			return finish(result, "failed", 1, "backup: "+err.Error(), nil)
		}
	}
	if portable {
		runtime, err := recoveryset.LoadRuntime(root, manifest, installed)
		if err != nil {
			return finish(result, "failed", 1, "backup: runtime validation: "+err.Error(), nil)
		}
		if err := validateRuntimeAssets(runtime); err != nil {
			return finish(result, "failed", 1, "backup: signed runtime asset validation: "+err.Error(), nil)
		}
		if err := recoveryset.SealPortable(destination, root, manifest, recoveryKey); err != nil {
			return finish(result, "failed", 1, "backup: seal portable recovery set: "+err.Error(), nil)
		}
	} else if err := recoveryset.Save(root, manifest); err != nil {
		return finish(result, "failed", 1, "backup: "+err.Error(), nil)
	}
	if opts.keepWritersFenced {
		if sharedFence != nil {
			if err := liveBackupFenceStore().transition(ctx, sharedFence.OwnerID, "quiescing", "cutover", id); err != nil {
				return finish(result, "failed", 1, "backup: persist cluster cutover fence: "+err.Error(), nil)
			}
		}
		if err := writeRecoveryJournal(filepath.Join(opts.stateDir, portableCutoverJournal), id); err != nil {
			return finish(result, "failed", 1, "backup: persist planned reset fence: "+err.Error(), nil)
		}
	}
	data, _ := json.Marshal(map[string]string{"recoverySetId": id, "path": destination, "databaseChecksum": database.SHA256, "configurationRevisionId": revisionID})
	logger.Info("PostgreSQL recovery set complete", "recoverySetId", id, "path", destination)
	return finish(result, "succeeded", 0, "verified PostgreSQL recovery set created", data)
}

const (
	blobStorageNamespace  = "ace-infra"
	blobStorageDeployment = "blob-storage"
	blobStorageSelector   = "app.kubernetes.io/name=blob-storage"
)

// archiveQuiescedBlobStorage produces an object-store archive only after the
// appliance-owned blob-storage deployment has stopped.  A raw host-directory
// copy while S3 requests are in flight can silently produce a backup whose
// metadata and objects disagree, so that is deliberately not an option.
//
// The original replica count is read first and restored even when archiving
// fails.  This makes the outage explicit, bounded, and reversible rather than
// leaving a failed backup with blob storage disabled.
func archiveQuiescedBlobStorage(ctx context.Context, run cli.Runner, source, destination string) error {
	return withStoppedBlobStorage(ctx, run, false, func() error {
		return archiveDirectory(source, destination)
	})
}

func withStoppedBlobStorage(ctx context.Context, run cli.Runner, resumeInterruptedRestore bool, operation func() error) (resultErr error) {
	if run == nil {
		return errors.New("blob-storage quiesce runner is required")
	}
	base := []string{"--kubeconfig", defaultKubeconfigPath, "--namespace", blobStorageNamespace}
	replicasText, err := run(ctx, "kubectl", append(base, "get", "deployment", blobStorageDeployment, "-o", "jsonpath={.spec.replicas}")...)
	if err != nil {
		return fmt.Errorf("read blob-storage replica count: %w", err)
	}
	replicas, err := strconv.Atoi(strings.TrimSpace(replicasText))
	if err != nil || replicas < 0 || (replicas == 0 && !resumeInterruptedRestore) {
		return fmt.Errorf("invalid blob-storage replica count %q", strings.TrimSpace(replicasText))
	}
	if replicas == 0 {
		// The journaled raw restore may have stopped the singleton before an interruption.
		replicas = 1
	}
	if _, err := run(ctx, "kubectl", append(base, "scale", "deployment", blobStorageDeployment, "--replicas=0")...); err != nil {
		return fmt.Errorf("stop blob-storage: %w", err)
	}
	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, restoreErr := run(restoreCtx, "kubectl", append(base, "scale", "deployment", blobStorageDeployment, "--replicas="+strconv.Itoa(replicas))...)
		if restoreErr == nil {
			_, restoreErr = run(restoreCtx, "kubectl", append(base, "rollout", "status", "deployment/"+blobStorageDeployment, "--timeout=120s")...)
		}
		if restoreErr != nil {
			restoreErr = fmt.Errorf("restore blob-storage availability: %w", restoreErr)
			if resultErr == nil {
				resultErr = restoreErr
			} else {
				resultErr = fmt.Errorf("%v; %w", resultErr, restoreErr)
			}
		}
	}()

	if _, err := run(ctx, "kubectl", append(base, "wait", "--for=delete", "pod", "--selector="+blobStorageSelector, "--timeout=120s")...); err != nil {
		return fmt.Errorf("wait for blob-storage to stop: %w", err)
	}
	return operation()
}

// archiveDirectory writes a path-safe regular-file archive. Appliance paths
// are controlled by hostdirs; symlinks and special files are refused so a
// backup cannot capture data outside its declared storage boundary.
func archiveDirectory(source, destination string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", source)
	}
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	w := tar.NewWriter(out)
	defer w.Close()
	return filepath.Walk(source, func(path string, entry os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Mode()&os.ModeSymlink != 0 || !entry.Mode().IsRegular() && !entry.IsDir() {
			return fmt.Errorf("unsupported blob-storage entry %s", path)
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		h, err := tar.FileInfoHeader(entry, "")
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(w, in)
		return err
	})
}

func prepareRecoverySetRoot(path string) (string, error) {
	root, err := filepath.Abs(path)
	if err != nil || root == string(filepath.Separator) {
		return "", fmt.Errorf("invalid recovery-set destination")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create recovery-set destination: %w", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", err
	}
	if len(entries) != 0 {
		return "", fmt.Errorf("recovery-set destination must be empty")
	}
	return root, nil
}

func newRecoverySetID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "recovery-" + time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b), nil
}

func copyProtectedFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
