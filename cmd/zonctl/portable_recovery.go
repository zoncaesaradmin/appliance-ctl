package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func capturePortableRuntime(ctx context.Context, root, id string, opts cliOptions, installed *state.InstalledState) ([]recoveryset.Artifact, error) {
	runtime := recoveryset.RuntimeState{Format: recoveryset.RuntimeFormat, SetID: id, ApplianceInstanceID: installed.ApplianceInstanceID}
	var err error
	runtime.Secrets, err = recoveryset.CaptureRuntimeSecrets(ctx, cli.Exec, defaultKubeconfigPath)
	if err != nil {
		return nil, err
	}
	for _, app := range installed.Components.MiniApps {
		info, err := os.Stat(filepath.Join(hostdirs.MiniAppsDataDir, app.ID))
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("mini-app %s data missing", app.ID)
		}
	}
	var artifacts, volumes []recoveryset.Artifact
	runtime.Trees, artifacts, err = recoveryset.CaptureRuntimeTrees(root)
	if err != nil {
		return nil, err
	}
	runtime.Volumes, volumes, err = recoveryset.CaptureRuntimeVolumes(ctx, cli.Exec, defaultKubeconfigPath, installed.Components.PostgresImageReference, root)
	if err != nil {
		return nil, err
	}
	artifacts = append(artifacts, volumes...)
	if installed.Cluster != nil && installed.Cluster.DeploymentTopology == state.DeploymentTopologyEmbeddedEtcdV1 {
		etcdArtifacts, err := captureEtcdRecovery(ctx, root, &runtime)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, etcdArtifacts...)
	}
	manifest, err := recoveryset.SaveRuntime(root, runtime)
	if err != nil {
		return nil, err
	}
	return append(artifacts, manifest), nil
}

// Keep the native snapshot and original server token together inside the
// encrypted envelope. Fresh inventory recovery reconstructs Kubernetes from
// the signed bundle; this pair also preserves the original etcd recovery point.
func captureEtcdRecovery(ctx context.Context, root string, r *recoveryset.RuntimeState) ([]recoveryset.Artifact, error) {
	dir := filepath.Join(root, "runtime", "etcd")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if _, err := cli.Exec(ctx, defaultK3sBinaryDestPath, "etcd-snapshot", "save", "--config", defaultK3sConfigPath, "--etcd-snapshot-dir", dir, "--name", "zon-portable"); err != nil {
		return nil, fmt.Errorf("capture signed K3s etcd snapshot: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 || !entries[0].Type().IsRegular() {
		return nil, fmt.Errorf("expected one native etcd snapshot")
	}
	r.EtcdSnapshot = filepath.Join("runtime", "etcd", entries[0].Name())
	r.EtcdToken = filepath.Join("runtime", "etcd", "server-token")
	if err := copyProtectedFile(filepath.Join(defaultK3sDataDir, "server", "token"), filepath.Join(root, r.EtcdToken)); err != nil {
		return nil, fmt.Errorf("capture protected etcd recovery token: %w", err)
	}
	var artifacts []recoveryset.Artifact
	for _, name := range []string{r.EtcdSnapshot, r.EtcdToken} {
		sum, err := recoveryset.ChecksumFile(filepath.Join(root, name))
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, recoveryset.Artifact{Path: name, SHA256: sum})
	}
	return artifacts, nil
}

func readPortableRecoveryKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("portable recovery key must be a protected regular file (0600 or stricter)")
	}
	return readConfigurationArchiveKey(path)
}
