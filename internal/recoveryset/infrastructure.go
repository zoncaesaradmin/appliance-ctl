package recoveryset

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/nats-io/nats.go"
	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
)

// KubernetesInfrastructure connects only through authenticated, loopback
// kubectl port-forward sessions. Credentials are read from the appliance
// Secret into memory and never passed as process arguments.
type KubernetesInfrastructure struct {
	Kubeconfig string
}

func (k KubernetesInfrastructure) blobCredentials(ctx context.Context) (string, string, error) {
	output, err := cli.Exec(ctx, "kubectl", "--kubeconfig", k.Kubeconfig, "-n", "ace-infra", "get", "secret", "blob-storage-credentials", "-o", "json")
	if err != nil {
		return "", "", fmt.Errorf("read blob storage credentials failed")
	}
	var secret struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(output), &secret); err != nil {
		return "", "", fmt.Errorf("invalid blob storage credentials")
	}
	access, err := base64.StdEncoding.DecodeString(secret.Data["accessKey"])
	if err != nil || len(access) == 0 {
		return "", "", fmt.Errorf("invalid blob access key")
	}
	key, err := base64.StdEncoding.DecodeString(secret.Data["secretKey"])
	if err != nil || len(key) == 0 {
		return "", "", fmt.Errorf("invalid blob secret key")
	}
	return string(access), string(key), nil
}

func (k KubernetesInfrastructure) withBlob(ctx context.Context, fn func(*minio.Client) error) error {
	access, key, err := k.blobCredentials(ctx)
	if err != nil {
		return err
	}
	address, closeForward, err := k.forward(ctx, "service/blob-storage", 9000)
	if err != nil {
		return err
	}
	defer closeForward()
	client, err := minio.New(address, &minio.Options{Creds: credentials.NewStaticV4(access, key, ""), Secure: false, Region: "us-east-1"})
	if err != nil {
		return err
	}
	return fn(client)
}

func (k KubernetesInfrastructure) withMessaging(ctx context.Context, fn func(*nats.Conn) error) error {
	address, closeForward, err := k.forward(ctx, "service/message-broker", 4222)
	if err != nil {
		return err
	}
	defer closeForward()
	nc, err := nats.Connect("nats://"+address, nats.Name("zonctl-recovery"), nats.Timeout(10*time.Second), nats.NoReconnect())
	if err != nil {
		return err
	}
	defer nc.Close()
	return fn(nc)
}

func (k KubernetesInfrastructure) forward(ctx context.Context, resource string, port int) (string, func(), error) {
	childCtx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(childCtx, "kubectl", "--kubeconfig", k.Kubeconfig, "-n", "ace-infra", "port-forward", "--address", "127.0.0.1", resource, fmt.Sprintf(":%d", port))
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		return "", nil, err
	}
	// Discard stderr because it may include API responses; the operator gets a
	// precise endpoint failure without exposing a Secret or arbitrary payload.
	if err := command.Start(); err != nil {
		cancel()
		return "", nil, err
	}
	done := make(chan error, 1)
	address := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "Forwarding from 127.0.0.1:") {
				fields := strings.Fields(scanner.Text())
				if len(fields) > 2 {
					select {
					case address <- fields[2]:
					default:
					}
				}
			}
		}
		done <- command.Wait()
	}()
	closeForward := func() { cancel(); <-done }
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case endpoint := <-address:
		return endpoint, closeForward, nil
	case <-done:
		cancel()
		return "", nil, fmt.Errorf("port-forward exited for %s", resource)
	case <-timer.C:
		closeForward()
		return "", nil, fmt.Errorf("port-forward timed out for %s", resource)
	case <-ctx.Done():
		closeForward()
		return "", nil, ctx.Err()
	}
}

// Export captures both portable provider domains into a previously empty
// recovery-set directory. The caller owns the application writer fence.
func (k KubernetesInfrastructure) Export(ctx context.Context, root string, blob, messaging bool) ([]Artifact, error) {
	var artifacts []Artifact
	if blob {
		err := k.withBlob(ctx, func(c *minio.Client) error {
			values, err := ExportBlobObjects(ctx, c, root)
			artifacts = append(artifacts, values...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	if messaging {
		err := k.withMessaging(ctx, func(nc *nats.Conn) error {
			values, err := ExportMessaging(ctx, nc, root)
			artifacts = append(artifacts, values...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return artifacts, nil
}

func (k KubernetesInfrastructure) Restore(ctx context.Context, root string, blob, messaging bool, replicas int) error {
	if blob {
		if err := k.withBlob(ctx, func(c *minio.Client) error { return RestoreBlobObjects(ctx, c, root) }); err != nil {
			return err
		}
	}
	if messaging {
		if err := k.withMessaging(ctx, func(nc *nats.Conn) error { return RestoreMessaging(ctx, nc, root, replicas) }); err != nil {
			return err
		}
		return WaitBrokerReplicationCurrent(ctx, cli.Exec, k.Kubeconfig, replicas)
	}
	return nil
}

// Replace restores only after a verified quiesced recovery point exists. It
// is used for a newly provisioned provider or an explicitly destructive
// recovery command. On retry, partially restored data is safe to discard.
func (k KubernetesInfrastructure) Replace(ctx context.Context, root string, manifest Manifest, blob, messaging bool, replicas int) error {
	if err := VerifyFiles(root, manifest); err != nil {
		return err
	}
	if err := ValidateProviderBackup(root, manifest, blob, messaging); err != nil {
		return err
	}
	if blob {
		if err := k.withBlob(ctx, func(c *minio.Client) error {
			if err := resetBlobObjects(ctx, c); err != nil {
				return err
			}
			return RestoreBlobObjects(ctx, c, root)
		}); err != nil {
			return err
		}
	}
	if messaging {
		if err := k.withMessaging(ctx, func(nc *nats.Conn) error {
			if err := resetMessaging(ctx, nc); err != nil {
				return err
			}
			return RestoreMessaging(ctx, nc, root, replicas)
		}); err != nil {
			return err
		}
		return WaitBrokerReplicationCurrent(ctx, cli.Exec, k.Kubeconfig, replicas)
	}
	return nil
}

// ValidateProviderBackup verifies the nested logical artifact declarations
// before any destructive provider operation, including files inside manifests.
func ValidateProviderBackup(root string, manifest Manifest, blob, messaging bool) error {
	artifacts := map[string]string{}
	for _, artifact := range manifest.Artifacts {
		artifacts[artifact.Path] = artifact.SHA256
	}
	verify := func(path, digest string, size int64) error {
		if artifacts[path] != digest {
			return fmt.Errorf("logical artifact %s is absent from recovery manifest", path)
		}
		return verifyLogicalArtifact(root, path, digest, size)
	}
	if blob {
		if artifacts[BlobManifestPath] == "" {
			return fmt.Errorf("recovery set has no logical blob manifest")
		}
		var objects blobManifest
		if err := loadLogicalManifest(root, BlobManifestPath, &objects); err != nil {
			return err
		}
		seenBuckets := map[string]bool{}
		for _, bucket := range objects.Buckets {
			if bucket.Name == "" || seenBuckets[bucket.Name] {
				return fmt.Errorf("invalid logical bucket declaration")
			}
			seenBuckets[bucket.Name] = true
			keys := map[string]bool{}
			for _, object := range bucket.Objects {
				keyHash := sha256.Sum256([]byte(bucket.Name + "\x00" + object.Key))
				if object.Key == "" || keys[object.Key] || object.Path != "blob-objects/"+hex.EncodeToString(keyHash[:]) {
					return fmt.Errorf("invalid logical object declaration")
				}
				keys[object.Key] = true
				if err := verify(object.Path, object.SHA256, object.Size); err != nil {
					return err
				}
			}
		}
	}
	if messaging {
		if artifacts[MessagingManifestPath] == "" {
			return fmt.Errorf("recovery set has no JetStream manifest")
		}
		var streams messagingManifest
		if err := loadLogicalManifest(root, MessagingManifestPath, &streams); err != nil {
			return err
		}
		seen := map[string]bool{}
		for index, stream := range streams.Streams {
			name := stream.Config.Name
			if name == "" || strings.ContainsAny(name, ".*> \t\r\n") || seen[name] || stream.Path != fmt.Sprintf("messaging-streams/%06d.snapshot", index) {
				return fmt.Errorf("invalid logical stream declaration")
			}
			seen[name] = true
			if err := verify(stream.Path, stream.SHA256, stream.Size); err != nil {
				return err
			}
		}
	}
	return nil
}

// CreateLogicalCheckpoint writes an independently verifiable data-only
// recovery set while application writers are stopped. The current appliance
// receipt is copied so restore can enforce identity and database compatibility.
func CreateLogicalCheckpoint(ctx context.Context, root, id, platformVersion, receiptPath string, exporter KubernetesPostgresExporter, provider KubernetesInfrastructure) (Manifest, error) {
	database, err := exporter.Export(ctx, filepath.Join(root, "database.dump"))
	if err != nil {
		return Manifest{}, err
	}
	if err := exporter.VerifyRestore(ctx, database); err != nil {
		return Manifest{}, err
	}
	artifacts, err := provider.Export(ctx, root, true, true)
	if err != nil {
		return Manifest{}, err
	}
	receipt, err := os.ReadFile(receiptPath)
	if err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(root, "installed-state.json")
	if err := os.WriteFile(path, receipt, 0600); err != nil {
		return Manifest{}, err
	}
	sum, err := ChecksumFile(path)
	if err != nil {
		return Manifest{}, err
	}
	artifacts = append(artifacts, Artifact{Path: "installed-state.json", SHA256: sum})
	manifest := Manifest{Format: Format, ID: id, CreatedAt: time.Now().UTC(), PlatformVersion: platformVersion, Database: DatabaseArtifact{Engine: database.Engine, Format: database.Format, Path: "database.dump", SHA256: database.SHA256}, Artifacts: artifacts}
	if err := VerifyFiles(root, manifest); err != nil {
		return Manifest{}, err
	}
	if err := ValidateProviderBackup(root, manifest, true, true); err != nil {
		return Manifest{}, err
	}
	if err := Save(root, manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}
