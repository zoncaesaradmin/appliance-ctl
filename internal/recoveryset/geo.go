package recoveryset

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const geoMigrationPod = "zon-geo-snapshot-migration"

// ManagedGeoSnapshotsEmpty checks the old managed namespace without creating
// a bucket or modifying its contents. An absent bucket is also empty.
func (k KubernetesInfrastructure) ManagedGeoSnapshotsEmpty(ctx context.Context, config productconfig.GeoSnapshotConfig) (bool, error) {
	empty := false
	checkCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err := k.withBlob(checkCtx, func(client *minio.Client) error {
		var err error
		empty, err = managedGeoSnapshotsEmpty(checkCtx, client, config)
		return err
	})
	return empty, err
}

func managedGeoSnapshotsEmpty(ctx context.Context, client *minio.Client, config productconfig.GeoSnapshotConfig) (bool, error) {
	exists, err := client.BucketExists(ctx, config.Bucket)
	if err != nil || !exists {
		return !exists && err == nil, err
	}
	listCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	for object := range client.ListObjects(listCtx, config.Bucket, minio.ListObjectsOptions{Prefix: strings.Trim(config.Prefix, "/") + "/", Recursive: true}) {
		if object.Err != nil {
			return false, object.Err
		}
		return false, nil
	}
	return true, ctx.Err()
}

// RecoveredGeoSnapshotsEmpty checks the already verified logical blob manifest
// of a portable recovery set before selecting the restored local snapshot path.
func RecoveredGeoSnapshotsEmpty(root string, config productconfig.GeoSnapshotConfig) (bool, error) {
	var manifest blobManifest
	if err := loadLogicalManifest(root, BlobManifestPath, &manifest); err != nil {
		return false, err
	}
	prefix := strings.Trim(config.Prefix, "/") + "/"
	for _, bucket := range manifest.Buckets {
		if bucket.Name != config.Bucket {
			continue
		}
		for _, object := range bucket.Objects {
			if strings.HasPrefix(object.Key, prefix) {
				return false, nil
			}
		}
	}
	return true, nil
}

func geoMigrationManifest(node, image string, config productconfig.GeoSnapshotConfig) ([]byte, error) {
	env := []map[string]string{
		{"name": "GEO_SNAPSHOT_STORAGE_DIR", "value": hostdirs.GeoSnapshotDir},
		{"name": "GEO_SNAPSHOT_STORAGE_ENDPOINT", "value": config.Endpoint},
		{"name": "GEO_SNAPSHOT_STORAGE_BUCKET", "value": config.Bucket},
		{"name": "GEO_SNAPSHOT_STORAGE_REGION", "value": config.Region},
		{"name": "GEO_SNAPSHOT_STORAGE_PREFIX", "value": config.Prefix},
		{"name": "GEO_SNAPSHOT_STORAGE_ACCESS_KEY_FILE", "value": "/var/run/geo-snapshot/accessKey"},
		{"name": "GEO_SNAPSHOT_STORAGE_SECRET_KEY_FILE", "value": "/var/run/geo-snapshot/secretKey"},
	}
	if config.Managed {
		env = append(env, map[string]string{"name": "GEO_SNAPSHOT_STORAGE_MANAGED", "value": "true"})
	}
	return json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": geoMigrationPod, "namespace": productconfig.GeoNamespace,
			"labels": map[string]string{"app.kubernetes.io/name": "geo-snapshot-migration", "app.kubernetes.io/managed-by": "zonctl"}},
		"spec": map[string]any{
			"restartPolicy": "Never", "automountServiceAccountToken": false,
			"nodeSelector": map[string]string{"kubernetes.io/hostname": node},
			"securityContext": map[string]any{
				"runAsNonRoot": true, "runAsUser": hostdirs.GeoDataAPIDirOwnerUID, "runAsGroup": hostdirs.GeoDataAPIDirOwnerUID,
				"fsGroup": hostdirs.ApplianceSharedFSGID, "fsGroupChangePolicy": "OnRootMismatch",
				"seccompProfile": map[string]string{"type": "RuntimeDefault"},
			},
			"containers": []any{map[string]any{
				"name": "copy", "image": image, "imagePullPolicy": "Never",
				"command": []string{"/geo-data-api", "migrate-local-snapshots"}, "env": env,
				"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
					"capabilities": map[string]any{"drop": []string{"ALL"}}},
				"resources": map[string]any{"requests": map[string]string{"cpu": "50m", "memory": "64Mi"}, "limits": map[string]string{"cpu": "500m", "memory": "1Gi"}},
				"volumeMounts": []any{
					map[string]any{"name": "local", "mountPath": hostdirs.GeoSnapshotDir, "readOnly": true},
					map[string]any{"name": "credentials", "mountPath": "/var/run/geo-snapshot", "readOnly": true},
				},
			}},
			"volumes": []any{
				map[string]any{"name": "local", "hostPath": map[string]string{"path": hostdirs.GeoSnapshotDir, "type": "Directory"}},
				map[string]any{"name": "credentials", "secret": map[string]any{"secretName": config.CredentialsSecret, "defaultMode": 0440}},
			},
		},
	})
}

// Copy sequentially so that the shared current.json pointer is reconciled in
// timestamp order. On rejection the source remains untouched and a failed
// migration pod is retained for diagnostics. A retry only removes our own pod.
func MigrateGeoSnapshots(ctx context.Context, run cli.Runner, kubeconfig, image string, nodes []string, config productconfig.GeoSnapshotConfig) error {
	base := []string{"--kubeconfig", kubeconfig, "-n", productconfig.GeoNamespace}
	if len(nodes) == 0 {
		return fmt.Errorf("Geo snapshot migration requires server inventory")
	}
	for _, node := range nodes {
		out, err := run(ctx, "kubectl", append(base, "get", "pod", geoMigrationPod, "--ignore-not-found", "-o", "json")...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) != "" {
			var pod struct {
				Metadata struct{ Labels map[string]string }
			}
			if err := json.Unmarshal([]byte(out), &pod); err != nil {
				return err
			}
			if pod.Metadata.Labels["app.kubernetes.io/managed-by"] != "zonctl" ||
				pod.Metadata.Labels["app.kubernetes.io/name"] != "geo-snapshot-migration" {
				return fmt.Errorf("Geo snapshot migration pod name is already in use")
			}
			if _, err := run(ctx, "kubectl", append(base, "delete", "pod", geoMigrationPod, "--wait=true")...); err != nil {
				return err
			}
		}
		payload, err := geoMigrationManifest(node, image, config)
		if err != nil {
			return err
		}
		file, err := os.CreateTemp("", "zon-geo-migration-*.json")
		if err != nil {
			return err
		}
		_, writeErr := file.Write(payload)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(file.Name())
			return fmt.Errorf("write Geo migration manifest: %v %v", writeErr, closeErr)
		}
		_, err = run(ctx, "kubectl", append(base, "apply", "-f", file.Name())...)
		_ = os.Remove(file.Name())
		if err != nil {
			return err
		}
		if err := WaitMigrationPod(ctx, run, base, productconfig.GeoNamespace, geoMigrationPod); err != nil {
			return fmt.Errorf("Geo snapshot migration on %s: %w", node, err)
		}
		if _, err := run(ctx, "kubectl", append(base, "delete", "pod", geoMigrationPod, "--wait=true")...); err != nil {
			return err
		}
	}
	return nil
}

func WaitMigrationPod(ctx context.Context, run cli.Runner, base []string, namespace, pod string) error {
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	for {
		phase, err := run(waitCtx, "kubectl", append(base, "get", "pod", pod, "-o", "jsonpath={.status.phase}")...)
		if err != nil {
			return err
		}
		switch strings.TrimSpace(phase) {
		case "Succeeded":
			return nil
		case "Failed":
			return fmt.Errorf("copy pod failed; inspect kubectl logs -n %s %s", namespace, pod)
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
