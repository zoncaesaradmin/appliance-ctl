package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

func TestPortableBootstrapAcceptsVerifiedSingleAndClusteredProviders(t *testing.T) {
	for _, pair := range []struct {
		name           string
		source, target bool
	}{
		{"single-to-single", false, false}, {"three-to-three", true, true}, {"single-to-three", false, true}, {"three-to-single", true, false},
	} {
		t.Run(pair.name, func(t *testing.T) {
			clustered := pair.target
			var deployment *deploymentconfig.Config
			if clustered {
				var err error
				deployment, err = deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
				if err != nil {
					t.Fatal(err)
				}
			}
			source, destination := t.TempDir(), t.TempDir()
			version := "2.4.0"
			const applianceID = "appliance-test"
			pg := "registry.local/postgis@sha256:" + strings.Repeat("a", 64)
			cnpg := ""
			if clustered {
				cnpg = "registry.local/cnpg-postgis@sha256:" + strings.Repeat("b", 64)
			}
			sourceDeployment := deployment
			if pair.source != pair.target {
				sourceDeployment = nil
				if pair.source {
					sourceDeployment, _ = deploymentconfig.Parse(`{"profile":"cnpg-postgres-v1","messaging":{"mode":"clustered"},"blob_storage":{"mode":"distributed"}}`)
				}
			}
			sourceCNPG := ""
			if pair.source {
				sourceCNPG = "registry.local/cnpg-postgis@sha256:" + strings.Repeat("b", 64)
			}
			now := time.Now().UTC()
			receipt := &state.InstalledState{SchemaVersion: 1, ApplianceInstanceID: applianceID, InstalledVersion: version, InstalledReleaseID: "test-release", ApplianceProfile: "core", ApplianceName: "zon", DNSZone: "example.test", Deployment: sourceDeployment, Components: state.Components{K3sVersion: "v1.36.8+k3s1", ChartVersion: version, DatabaseEngine: "postgres", PostgresImageReference: pg, CNPGPostgresImageReference: sourceCNPG}, K3sOwnership: state.K3sOwnership{Owned: true, OwnerApplianceVersion: version}, LastOperation: state.Operation{Type: "install", Status: "completed", TransactionID: "txn", StartedAt: now, CompletedAt: &now}, CreatedAt: now, UpdatedAt: now}
			cluster := state.NewSingleServerCluster("source-cluster", "source-a", "10.44.0.0/16", "10.45.0.0/16")
			cluster.DeploymentTopology = state.DeploymentTopologyEmbeddedEtcdV1
			if pair.source {
				cluster.Topology = state.TopologyMultiServer
				for _, node := range []string{"source-b", "source-c"} {
					cluster.Nodes = append(cluster.Nodes, state.ClusterNode{ID: node, Name: node, Role: state.NodeRoleControlPlane, Roles: []string{state.NodeRoleControlPlane}})
				}
			}
			receipt.Cluster = &cluster
			metadata := filepath.Join(t.TempDir(), "appliance-metadata-bundle-2.4.0.0.tar.zst")
			if err := metadatabundle.WriteProfileCatalogArchive(metadata, "2.4.0.0", map[string][]string{"core": {"base"}}); err != nil {
				t.Fatal(err)
			}
			metadataDigest, err := verify.Digest(metadata)
			if err != nil {
				t.Fatal(err)
			}
			receipt.Components.MetadataVersion = "2.4.0.0"
			receipt.Components.MetadataDigest = metadataDigest
			if err := state.Save(filepath.Join(source, "installed-state.json"), receipt); err != nil {
				t.Fatal(err)
			}
			secret := func(ns, name string, keys ...string) recoveryset.RuntimeSecret {
				data := map[string][]byte{}
				for _, key := range keys {
					data[key] = []byte("test-key")
				}
				return recoveryset.RuntimeSecret{Namespace: ns, Name: name, Type: "Opaque", Data: data}
			}
			runtime := recoveryset.RuntimeState{Format: recoveryset.RuntimeFormat, SetID: "test-set", ApplianceInstanceID: applianceID, Secrets: []recoveryset.RuntimeSecret{
				secret("ace-control", "appliance-keys", "session_ed25519_private.key", "registry_ed25519_private.key", "api_token_pepper.key", "refresh_pepper.key", "cursor_hmac.key", "configuration_archive.key"),
				secret("ace-control", "appliance-ca", "ca.crt", "ca.key"),
				secret("ace-infra", "blob-storage-credentials", "accessKey", "secretKey"),
				secret("ace-infra", "controlplane-database-connection", "dsn", "password"),
			}}
			for i := range runtime.Secrets {
				secret := &runtime.Secrets[i]
				if secret.Name != "controlplane-database-connection" {
					continue
				}
				service, ssl := "platform-postgres", "disable"
				if pair.source {
					service, ssl = "platform-postgres-ha-rw", "require"
					secret.Type = "kubernetes.io/basic-auth"
					secret.Data["username"] = []byte("controlplane")
				}
				secret.Data["dsn"] = []byte("postgresql://controlplane:test-key@" + service + ".ace-infra.svc.cluster.local:5432/controlplane?sslmode=" + ssl)
			}
			runtime.EtcdSnapshot = "snapshot.db"
			runtime.EtcdToken = "server-token"
			runtimeArtifact, err := recoveryset.SaveRuntime(source, runtime)
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]string{"database.dump": "logical business rows", "snapshot.db": "native snapshot", "server-token": "secret token", recoveryset.BlobManifestPath: `{"buckets":[]}`, recoveryset.MessagingManifestPath: `{"streams":[]}`}
			artifacts := []recoveryset.Artifact{runtimeArtifact}
			for name, contents := range files {
				if err := os.WriteFile(filepath.Join(source, name), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
				if name != "database.dump" {
					sum, _ := recoveryset.ChecksumFile(filepath.Join(source, name))
					artifacts = append(artifacts, recoveryset.Artifact{Path: name, SHA256: sum})
				}
			}
			sum, _ := recoveryset.ChecksumFile(filepath.Join(source, "installed-state.json"))
			artifacts = append(artifacts, recoveryset.Artifact{Path: "installed-state.json", SHA256: sum})
			db, _ := recoveryset.ChecksumFile(filepath.Join(source, "database.dump"))
			m := recoveryset.Manifest{Format: recoveryset.Format, ID: "test-set", PlatformVersion: version, CreatedAt: now, Database: recoveryset.DatabaseArtifact{Engine: "postgres", Format: "custom", Path: "database.dump", SHA256: db}, Artifacts: artifacts}
			key := []byte(strings.Repeat("k", 32))
			if err := recoveryset.SealPortable(destination, source, m, key); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(keyPath, key, 0600); err != nil {
				t.Fatal(err)
			}
			output, code := captureStdout(t, func() int {
				return run([]string{"verify-recovery-set", "--output", "json", "--recovery-set", destination, "--configuration-archive-key-file", keyPath, "--recovery-metadata-archive", metadata})
			})
			if code != 0 || !json.Valid([]byte(output)) || !containsAll(output, `"status":"succeeded"`, `"releaseId":"test-release"`, `"clusterId":"source-cluster"`) {
				t.Fatalf("off-cluster recovery verification failed: %s (exit %d)", output, code)
			}
			opts := cliOptions{bootstrapMode: "restore-recovery-set", confirm: "restore-recovery-set", applianceName: "zon", dnsZone: "example.test", recoverySetPath: destination, configurationArchiveKeyFile: keyPath, deploymentConfig: deployment}
			resolved := install.Resolved{BundleVersion: version, ReleaseID: "test-release", EffectiveProfile: "core", PostgresImageReference: pg, CNPGPostgresImageReference: cnpg, MetadataBundleArchivePath: metadata}
			got, err := resolveBootstrapRecoveryInputs(opts, resolved)
			if err != nil {
				t.Fatal(err)
			}
			defer got.cleanup()
			if got.runtime == nil || got.runtime.ApplianceInstanceID != applianceID || got.providerRoot == "" || got.databasePath == "" {
				t.Fatal("portable installer inputs missing")
			}
			targetSecret, ok := got.runtime.Secret("ace-infra", "controlplane-database-connection")
			wantService := "platform-postgres."
			wantType := "Opaque"
			if pair.target {
				wantService = "platform-postgres-ha-rw."
				wantType = "kubernetes.io/basic-auth"
			}
			if !ok || targetSecret.Type != wantType || !strings.Contains(string(targetSecret.Data["dsn"]), wantService) || string(targetSecret.Data["password"]) != "test-key" {
				t.Fatal("target provider database credentials were not reconciled")
			}
			bytes, err := os.ReadFile(got.databasePath)
			if err != nil || string(bytes) != "logical business rows" {
				t.Fatal("logical artifact not recovered")
			}
			// The clean-reinstall dry run uses the same restore resolver.
			// A required, enabled asset must be present before reset.
			resolved.ApplicationIdentityEnabled = true
			if _, err := resolveBootstrapRecoveryInputs(opts, resolved); err == nil || !strings.Contains(err.Error(), "application identity keys") {
				t.Fatalf("missing enabled identity asset: %v", err)
			}
			resolved.ApplicationIdentityEnabled = false
			resolved.ReleaseID = "different-signed-release"
			if _, err := resolveBootstrapRecoveryInputs(opts, resolved); err == nil || !strings.Contains(err.Error(), "original signed release ID") {
				t.Fatalf("different release accepted: %v", err)
			}

		})
	}
}
