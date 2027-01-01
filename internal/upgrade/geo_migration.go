package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

const geoDeployment = "geo-data-api"

type liveGeoSnapshot struct {
	Exists   bool
	Replicas int
	Policy   productconfig.GeoSnapshotConfig
}

// Inspect the live Deployment for pre-receipt installs and interrupted
// cutovers. Secret values are never read into the deployment configuration.
func inspectGeoSnapshot(ctx context.Context, run cli.Runner, kubeconfig string) (liveGeoSnapshot, error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", productconfig.GeoNamespace,
		"get", "deployment", geoDeployment, "--ignore-not-found", "-o", "json")
	if err != nil {
		return liveGeoSnapshot{}, err
	}
	if strings.TrimSpace(out) == "" {
		return liveGeoSnapshot{}, nil
	}
	var deployment struct {
		Metadata struct{ Name string }
		Spec     struct {
			Replicas int
			Template struct {
				Spec struct {
					Containers []struct {
						Name string
						Env  []struct{ Name, Value string }
					}
					Volumes []struct {
						Name   string
						Secret struct{ SecretName string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &deployment); err != nil {
		return liveGeoSnapshot{}, err
	}
	if deployment.Metadata.Name == "" {
		return liveGeoSnapshot{}, nil
	}
	if deployment.Metadata.Name != geoDeployment {
		return liveGeoSnapshot{}, fmt.Errorf("unexpected Geo deployment identity")
	}
	live := liveGeoSnapshot{Exists: true, Replicas: deployment.Spec.Replicas}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name != geoDeployment {
			continue
		}
		for _, env := range container.Env {
			switch env.Name {
			case "GEO_SNAPSHOT_STORAGE_ENDPOINT":
				live.Policy.Endpoint = env.Value
			case "GEO_SNAPSHOT_STORAGE_BUCKET":
				live.Policy.Bucket = env.Value
			case "GEO_SNAPSHOT_STORAGE_REGION":
				live.Policy.Region = env.Value
			case "GEO_SNAPSHOT_STORAGE_PREFIX":
				live.Policy.Prefix = env.Value
			case "GEO_SNAPSHOT_CONSUMER":
				live.Policy.Consumer = env.Value == "true"
			case "GEO_SNAPSHOT_SYNC_INTERVAL":
				live.Policy.SyncInterval = env.Value
			}
		}
	}
	if live.Policy.Endpoint == "" {
		return live, nil
	}
	live.Policy.Enabled = true
	for _, volume := range deployment.Spec.Template.Spec.Volumes {
		if volume.Name == "geo-snapshot-access-key" {
			live.Policy.CredentialsSecret = volume.Secret.SecretName
		}
	}
	// The managed endpoint and credentials have fixed provider identities.
	live.Policy.Managed = live.Policy.Endpoint == "http://blob-storage.ace-infra.svc.cluster.local:9000" &&
		live.Policy.CredentialsSecret == "blob-storage-credentials"
	return live, nil
}

func scaleGeoDeployment(ctx context.Context, run cli.Runner, kubeconfig string, replicas int) error {
	return scaleDeployment(ctx, run, kubeconfig, productconfig.GeoNamespace, geoDeployment, replicas)
}

func scaleChannelDeployment(ctx context.Context, run cli.Runner, kubeconfig string, replicas int) error {
	return scaleDeployment(ctx, run, kubeconfig, productconfig.ControlPlaneAppsNamespace, "channel-integration", replicas)
}

func scaleDeployment(ctx context.Context, run cli.Runner, kubeconfig, namespace, deployment string, replicas int) error {
	_, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", namespace,
		"scale", "deployment/"+deployment, fmt.Sprintf("--replicas=%d", replicas))
	return err
}

func waitGeoQuiesced(ctx context.Context, run cli.Runner, kubeconfig string) error {
	return waitDeploymentQuiesced(ctx, run, kubeconfig, productconfig.GeoNamespace, geoDeployment)
}

func waitChannelQuiesced(ctx context.Context, run cli.Runner, kubeconfig string) error {
	return waitDeploymentQuiesced(ctx, run, kubeconfig, productconfig.ControlPlaneAppsNamespace, "channel-integration")
}

func waitDeploymentQuiesced(ctx context.Context, run cli.Runner, kubeconfig, namespace, deployment string) error {
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		out, err := run(waitCtx, "kubectl", "--kubeconfig", kubeconfig, "-n", namespace,
			"get", "pods", "-l", "app.kubernetes.io/name="+deployment, "-o", "json")
		if err != nil {
			return err
		}
		var pods struct{ Items []json.RawMessage }
		if err := json.Unmarshal([]byte(out), &pods); err != nil {
			return err
		}
		if len(pods.Items) == 0 {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("%s writers did not quiesce: %w", deployment, waitCtx.Err())
		case <-time.After(time.Second):
		}
	}
}

func inspectChannelJournal(ctx context.Context, run cli.Runner, kubeconfig string) (exists, journal bool, err error) {
	out, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", productconfig.ControlPlaneAppsNamespace,
		"get", "deployment", "channel-integration", "--ignore-not-found", "-o", "json")
	if err != nil || strings.TrimSpace(out) == "" {
		return false, false, err
	}
	var deployment struct {
		Metadata struct{ Name string }
		Spec     struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string
						Env  []struct{ Name, Value string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &deployment); err != nil {
		return false, false, err
	}
	if deployment.Metadata.Name == "" {
		return false, false, nil
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name != "channel-integration" {
			continue
		}
		for _, env := range container.Env {
			if env.Name == "CAPP_DELIVERY_LEDGER_URL" && env.Value != "" {
				return true, true, nil
			}
		}
	}
	return true, false, nil
}
