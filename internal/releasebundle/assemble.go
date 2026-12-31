package releasebundle

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/bundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/deploymentconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/releaseinput"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

type HostBaseline struct {
	OS        string `json:"os"`
	OSVersion string `json:"osVersion"`
	Arch      string `json:"arch"`
}

type EntryConfig struct {
	SourcePath     string `json:"sourcePath"`
	TargetPath     string `json:"targetPath"`
	Component      string `json:"component"`
	Executable     bool   `json:"executable,omitempty"`
	ImageReference string `json:"imageReference,omitempty"`
}

const (
	PackFoundation     = "foundation"
	PackAppStack       = "app-stack"
	PackProviderStack  = "provider-stack"
	PackGeoStack       = "geo-stack"
	PackStorageNetwork = "storage-network"
	PackDeviceUser     = "deviceuser"
	PackStdLLM         = "std-llm"
	PackAccLLM         = "acc-llm"
	PackOpenWebUI      = "open-webui"
)

func IsInferencePack(pack string) bool {
	return pack == PackStdLLM || pack == PackAccLLM
}

func IsOpenWebUIPack(pack string) bool {
	return pack == PackOpenWebUI
}

type Config struct {
	SchemaVersion         int           `json:"schemaVersion"`
	BundleVersion         string        `json:"bundleVersion"`
	ReleaseInputDir       string        `json:"releaseInputDir"`
	BundleDir             string        `json:"bundleDir"`
	SigningKeyID          string        `json:"signingKeyId"`
	SigningPrivateKeyPath string        `json:"signingPrivateKeyPath"`
	HostBaseline          HostBaseline  `json:"hostBaseline"`
	Entries               []EntryConfig `json:"entries"`
	// Pack selects which signed deliverable to assemble.
	// Empty means legacy full bundle (everything). PackFoundation excludes
	// app-stack, storage-network, deviceuser, and the selected inference package artifacts.
	Pack string `json:"pack,omitempty"`
}

type Result struct {
	BundleDir     string
	BundleVersion string
	ReleaseID     string
	ManifestPath  string
	SignaturePath string
	PublicKeyPath string
	EntryCount    int
}

type manifestEntry struct {
	Path           string `json:"path"`
	Component      string `json:"component"`
	Digest         string `json:"digest"`
	SizeBytes      int64  `json:"sizeBytes"`
	Executable     bool   `json:"executable,omitempty"`
	ImageReference string `json:"imageReference,omitempty"`
}

type manifestDoc struct {
	Runtimes      map[string]runtimeconfig.Selection `json:"runtimes,omitempty"`
	SchemaVersion int                                `json:"schemaVersion"`
	BundleVersion string                             `json:"bundleVersion"`
	ReleaseID     string                             `json:"releaseId"`
	HostBaseline  HostBaseline                       `json:"hostBaseline"`
	BuiltAt       string                             `json:"builtAt"`
	Compatibility any                                `json:"compatibility"`
	SigningKeyID  string                             `json:"signingKeyId"`
	Entries       []manifestEntry                    `json:"entries"`
}

func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("releasebundle: read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("releasebundle: parse config %s: %w", path, err)
	}
	if cfg.SchemaVersion != 1 {
		return Config{}, fmt.Errorf("releasebundle: config schemaVersion must be 1")
	}
	if cfg.BundleVersion == "" || cfg.ReleaseInputDir == "" || cfg.BundleDir == "" || cfg.SigningKeyID == "" || cfg.SigningPrivateKeyPath == "" {
		return Config{}, fmt.Errorf("releasebundle: bundleVersion, releaseInputDir, bundleDir, signingKeyId, and signingPrivateKeyPath are required")
	}
	if cfg.HostBaseline.OS == "" || cfg.HostBaseline.OSVersion == "" || cfg.HostBaseline.Arch == "" {
		return Config{}, fmt.Errorf("releasebundle: hostBaseline.os, hostBaseline.osVersion, and hostBaseline.arch are required")
	}
	switch cfg.Pack {
	case "", PackFoundation, PackAppStack, PackProviderStack, PackGeoStack, PackStorageNetwork, PackDeviceUser, PackStdLLM, PackAccLLM, PackOpenWebUI:
	default:
		return Config{}, fmt.Errorf("releasebundle: pack must be empty, %q, %q, %q, %q, %q, %q, %q, %q, or %q", PackFoundation, PackAppStack, PackProviderStack, PackGeoStack, PackStorageNetwork, PackDeviceUser, PackStdLLM, PackAccLLM, PackOpenWebUI)
	}
	if len(cfg.Entries) == 0 {
		return Config{}, fmt.Errorf("releasebundle: at least one entry is required")
	}
	return cfg, nil
}

func Assemble(ctx context.Context, cfg Config) (Result, error) {
	_ = ctx
	input, _, err := releaseinput.Load(cfg.ReleaseInputDir)
	if err != nil {
		return Result{}, err
	}
	if err := prepareBundleDir(cfg.BundleDir); err != nil {
		return Result{}, err
	}

	priv, err := verify.LoadPrivateKey(cfg.SigningPrivateKeyPath)
	if err != nil {
		return Result{}, err
	}

	entryByTarget := map[string]EntryConfig{}
	for _, entry := range cfg.Entries {
		if err := validateConfiguredEntry(entry); err != nil {
			return Result{}, err
		}
		target := filepath.ToSlash(strings.TrimPrefix(entry.TargetPath, "/"))
		if _, exists := entryByTarget[target]; exists {
			return Result{}, fmt.Errorf("releasebundle: duplicate targetPath %q", target)
		}
		entry.TargetPath = target
		if !entryBelongsToPack(entry, cfg.Pack) {
			continue
		}
		entryByTarget[target] = entry
	}

	includeProductAutoAdds := cfg.Pack == "" || cfg.Pack == PackFoundation
	includeFoundationMDNSAutoAdds := cfg.Pack == "" || cfg.Pack == PackFoundation
	includeStorageNetworkAutoAdds := cfg.Pack == "" || cfg.Pack == PackStorageNetwork
	includeDeviceUserAutoAdds := cfg.Pack == "" || cfg.Pack == PackDeviceUser
	includeInferenceAutoAdd := cfg.Pack == "" || IsInferencePack(cfg.Pack)
	includeOpenWebUIAutoAdd := cfg.Pack == "" || IsOpenWebUIPack(cfg.Pack)
	includeEvidenceDirs := cfg.Pack == "" || cfg.Pack == PackFoundation
	if IsInferencePack(cfg.Pack) || IsOpenWebUIPack(cfg.Pack) {
		// Inference and open-webui packs are auto-add only; drop leftover cfg entries.
		entryByTarget = map[string]EntryConfig{}
	}
	if catalogFile := input.Artifacts.MiniAppCatalog; catalogFile.Path != "" {
		catalog, err := miniapp.Load(catalogFile.Path)
		if err != nil {
			return Result{}, err
		}
		for _, app := range catalog.Apps {
			if app.Architecture != cfg.HostBaseline.Arch {
				return Result{}, fmt.Errorf("releasebundle: mini-app %q targets %s, expected %s", app.ID, app.Architecture, cfg.HostBaseline.Arch)
			}
		}
		if includeProductAutoAdds {
			target := "configuration/" + miniapp.CatalogName
			entryByTarget[target] = EntryConfig{SourcePath: catalogFile.Path, TargetPath: target, Component: "configuration"}
		}
		if cfg.Pack == "" || cfg.Pack == PackAppStack {
			for _, image := range input.Artifacts.ExtraOCIImages {
				if !strings.HasPrefix(image.ImageReference, miniapp.ImagePrefix) {
					continue
				}
				target := "oci-images/" + filepath.Base(image.Path)
				entryByTarget[target] = EntryConfig{SourcePath: image.Path, TargetPath: target, Component: "oci-images", ImageReference: image.ImageReference}
			}
		}
	}

	if includeProductAutoAdds {
		// Carry the product configuration schema and evidence directories into the final bundle.
		uiImageTarget := "oci-images/" + filepath.Base(input.Artifacts.UIImage.Path)
		if _, exists := entryByTarget[uiImageTarget]; !exists {
			entryByTarget[uiImageTarget] = EntryConfig{
				SourcePath:     input.Artifacts.UIImage.Path,
				TargetPath:     uiImageTarget,
				Component:      "oci-images",
				ImageReference: input.Artifacts.UIImage.ImageReference,
			}
		}
	}

	if includeFoundationMDNSAutoAdds {
		// The host-side daemon and its offline packages provide the appliance
		// baseline mDNS responder. They do not grant the host capability.
		hostAgentBinaryTarget := "bin/" + filepath.Base(input.Artifacts.HostAgentBinary.Path)
		if _, exists := entryByTarget[hostAgentBinaryTarget]; !exists {
			entryByTarget[hostAgentBinaryTarget] = EntryConfig{
				SourcePath: input.Artifacts.HostAgentBinary.Path,
				TargetPath: hostAgentBinaryTarget,
				Component:  "appliance",
				Executable: true,
			}
		}
	}

	if includeProductAutoAdds && strings.TrimSpace(input.Artifacts.CloudflaredBinary.Path) != "" {
		cloudflaredTarget := "bin/" + filepath.Base(input.Artifacts.CloudflaredBinary.Path)
		if _, exists := entryByTarget[cloudflaredTarget]; !exists {
			entryByTarget[cloudflaredTarget] = EntryConfig{
				SourcePath: input.Artifacts.CloudflaredBinary.Path,
				TargetPath: cloudflaredTarget,
				Component:  "appliance",
				Executable: true,
			}
		}
	}

	if includeDeviceUserAutoAdds {
		if strings.TrimSpace(input.Artifacts.HostAgentImage.Path) == "" {
			return Result{}, fmt.Errorf("releasebundle: deviceuser pack requires hostAgentImage in release-input")
		}
		if strings.TrimSpace(input.Artifacts.DnsImage.Path) == "" || strings.TrimSpace(input.Artifacts.DnsChart.Path) == "" {
			return Result{}, fmt.Errorf("releasebundle: deviceuser pack requires dnsImage and dnsChart in release-input")
		}
		hostAgentImageTarget := "oci-images/" + filepath.Base(input.Artifacts.HostAgentImage.Path)
		if _, exists := entryByTarget[hostAgentImageTarget]; !exists {
			if !isCanonicalHostAgentReference(input.Artifacts.HostAgentImage.ImageReference) {
				return Result{}, fmt.Errorf("releasebundle: host-agent imageReference must be registry.local/appliance-host-agent@sha256:<64 lowercase hex>, got %q", input.Artifacts.HostAgentImage.ImageReference)
			}
			entryByTarget[hostAgentImageTarget] = EntryConfig{
				SourcePath:     input.Artifacts.HostAgentImage.Path,
				TargetPath:     hostAgentImageTarget,
				Component:      "oci-images",
				ImageReference: input.Artifacts.HostAgentImage.ImageReference,
			}
		}
	}

	if includeStorageNetworkAutoAdds {
		if strings.TrimSpace(input.Artifacts.ArtifactServerImage.Path) == "" || strings.TrimSpace(input.Artifacts.ArtifactServerChart.Path) == "" {
			return Result{}, fmt.Errorf("releasebundle: storage-network pack requires artifactServerImage and artifactServerChart in release-input")
		}
		artifactServerImageTarget := "oci-images/" + filepath.Base(input.Artifacts.ArtifactServerImage.Path)
		if _, exists := entryByTarget[artifactServerImageTarget]; !exists {
			if !isCanonicalArtifactServerReference(input.Artifacts.ArtifactServerImage.ImageReference) {
				return Result{}, fmt.Errorf("releasebundle: artifact server imageReference must be registry.local/artifact-server@sha256:<64 lowercase hex>, got %q", input.Artifacts.ArtifactServerImage.ImageReference)
			}
			entryByTarget[artifactServerImageTarget] = EntryConfig{
				SourcePath:     input.Artifacts.ArtifactServerImage.Path,
				TargetPath:     artifactServerImageTarget,
				Component:      "oci-images",
				ImageReference: input.Artifacts.ArtifactServerImage.ImageReference,
			}
		}
		artifactServerChartBase := filepath.Base(input.Artifacts.ArtifactServerChart.Path)
		if !strings.HasPrefix(strings.ToLower(artifactServerChartBase), "appliance-registry-") {
			artifactServerChartBase = "appliance-registry-" + artifactServerChartBase
		}
		artifactServerChartTarget := "chart/" + artifactServerChartBase
		if _, exists := entryByTarget[artifactServerChartTarget]; !exists {
			entryByTarget[artifactServerChartTarget] = EntryConfig{
				SourcePath: input.Artifacts.ArtifactServerChart.Path,
				TargetPath: artifactServerChartTarget,
				Component:  "chart",
			}
		}
		/* DNS is delivered with the deviceuser pack below. */
		/* Keep artifact-server entries isolated from device-user entries. */
	}

	if includeDeviceUserAutoAdds {
		dnsImageTarget := "oci-images/" + filepath.Base(input.Artifacts.DnsImage.Path)
		if _, exists := entryByTarget[dnsImageTarget]; !exists {
			if !isCanonicalDNSReference(input.Artifacts.DnsImage.ImageReference) {
				return Result{}, fmt.Errorf("releasebundle: coredns imageReference must be registry.local/coredns@sha256:<64 lowercase hex>, got %q", input.Artifacts.DnsImage.ImageReference)
			}
			entryByTarget[dnsImageTarget] = EntryConfig{
				SourcePath:     input.Artifacts.DnsImage.Path,
				TargetPath:     dnsImageTarget,
				Component:      "oci-images",
				ImageReference: input.Artifacts.DnsImage.ImageReference,
			}
		}
		dnsChartBase := filepath.Base(input.Artifacts.DnsChart.Path)
		if !strings.HasPrefix(strings.ToLower(dnsChartBase), "appliance-dns-") {
			dnsChartBase = "appliance-dns-" + dnsChartBase
		}
		dnsChartTarget := "chart/" + dnsChartBase
		if _, exists := entryByTarget[dnsChartTarget]; !exists {
			entryByTarget[dnsChartTarget] = EntryConfig{
				SourcePath: input.Artifacts.DnsChart.Path,
				TargetPath: dnsChartTarget,
				Component:  "chart",
			}
		}
	}

	// Candidate CNPG artifacts travel together in the mandatory foundation.
	cnpgImages := map[string]releaseinput.FileArtifact{}
	for _, image := range input.Artifacts.ExtraOCIImages {
		for _, name := range []string{"cnpg-operator", "cnpg-postgis"} {
			if strings.HasPrefix(image.ImageReference, "registry.local/"+name+"@") {
				if !isCanonicalRegistryLocalReference(image.ImageReference, name) || cnpgImages[name].Path != "" {
					return Result{}, fmt.Errorf("releasebundle: invalid or duplicate %s image", name)
				}
				cnpgImages[name] = image
			}
		}
	}
	cnpgChart := input.Artifacts.CNPGOperatorChart
	if input.Compatibility.K3sVersion == deploymentconfig.CNPGK3sVersion || cnpgChart.Path != "" || len(cnpgImages) != 0 {
		if cnpgChart.Path == "" || len(cnpgImages) != 2 {
			return Result{}, fmt.Errorf("releasebundle: CNPG operator chart and both images are required together")
		}
		if includeProductAutoAdds {
			target := "chart/" + filepath.Base(cnpgChart.Path)
			entryByTarget[target] = EntryConfig{SourcePath: cnpgChart.Path, TargetPath: target, Component: "chart"}
			for _, image := range cnpgImages {
				target := "oci-images/" + filepath.Base(image.Path)
				entryByTarget[target] = EntryConfig{SourcePath: image.Path, TargetPath: target, Component: "oci-images", ImageReference: image.ImageReference}
			}
		}
	}

	// The optional LAN ingress provider belongs to the mandatory foundation;
	// the installed deployment policy decides whether it is started.
	if includeProductAutoAdds {
		for _, image := range input.Artifacts.ExtraOCIImages {
			if !strings.HasPrefix(image.ImageReference, "registry.local/kube-vip@") {
				continue
			}
			if !isCanonicalRegistryLocalReference(image.ImageReference, "kube-vip") {
				return Result{}, fmt.Errorf("releasebundle: invalid kube-vip image reference")
			}
			target := "oci-images/" + filepath.Base(image.Path)
			entryByTarget[target] = EntryConfig{SourcePath: image.Path, TargetPath: target, Component: "oci-images", ImageReference: image.ImageReference}
		}
	}

	if includeProductAutoAdds {
		if input.Artifacts.PostgresImage.Path != "" {
			postgresImageTarget := "oci-images/" + filepath.Base(input.Artifacts.PostgresImage.Path)
			if _, exists := entryByTarget[postgresImageTarget]; !exists {
				if !isCanonicalPostgresReference(input.Artifacts.PostgresImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: PostgreSQL imageReference must be registry.local/postgis@sha256:<64 lowercase hex>, got %q", input.Artifacts.PostgresImage.ImageReference)
				}
				entryByTarget[postgresImageTarget] = EntryConfig{SourcePath: input.Artifacts.PostgresImage.Path, TargetPath: postgresImageTarget, Component: "oci-images", ImageReference: input.Artifacts.PostgresImage.ImageReference}
			}
		}
		if input.Artifacts.MessageBrokerImage.Path != "" && input.Artifacts.MessageBrokerChart.Path != "" {
			messageBrokerImageTarget := "oci-images/" + filepath.Base(input.Artifacts.MessageBrokerImage.Path)
			if _, exists := entryByTarget[messageBrokerImageTarget]; !exists {
				if !isCanonicalMessageBrokerReference(input.Artifacts.MessageBrokerImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: message broker imageReference must be registry.local/nats@sha256:<64 lowercase hex>, got %q", input.Artifacts.MessageBrokerImage.ImageReference)
				}
				entryByTarget[messageBrokerImageTarget] = EntryConfig{SourcePath: input.Artifacts.MessageBrokerImage.Path, TargetPath: messageBrokerImageTarget, Component: "oci-images", ImageReference: input.Artifacts.MessageBrokerImage.ImageReference}
			}
			messageBrokerChartTarget := "chart/" + filepath.Base(input.Artifacts.MessageBrokerChart.Path)
			if _, exists := entryByTarget[messageBrokerChartTarget]; !exists {
				entryByTarget[messageBrokerChartTarget] = EntryConfig{SourcePath: input.Artifacts.MessageBrokerChart.Path, TargetPath: messageBrokerChartTarget, Component: "chart"}
			}
		}
		metadataBundleBase := filepath.Base(input.Artifacts.MetadataBundle.Path)
		metadataBundleTarget := "artifacts/" + metadataBundleBase
		if _, exists := entryByTarget[metadataBundleTarget]; !exists {
			entryByTarget[metadataBundleTarget] = EntryConfig{
				SourcePath: input.Artifacts.MetadataBundle.Path,
				TargetPath: metadataBundleTarget,
				Component:  "artifacts",
			}
		}

		configSchemaTarget := "configuration/configuration.schema.json"
		if _, exists := entryByTarget[configSchemaTarget]; !exists {
			entryByTarget[configSchemaTarget] = EntryConfig{
				SourcePath: input.Artifacts.ConfigurationSchema.Path,
				TargetPath: configSchemaTarget,
				Component:  "configuration",
			}
		}
	}

	runtimes := map[string]runtimeconfig.Selection{}
	if includeInferenceAutoAdd {
		if input.Artifacts.InferenceRuntimeImage.Path == "" || input.Artifacts.InferenceManagerImage.Path == "" || input.Artifacts.InferenceChart.Path == "" {
			if IsInferencePack(cfg.Pack) {
				return Result{}, fmt.Errorf("releasebundle: %s pack requires release-input inferenceRuntimeImage, inferenceManagerImage, and inferenceChart", cfg.Pack)
			}
		} else {
			packages, err := metadatabundle.LoadPackageCatalogArchive(input.Artifacts.MetadataBundle.Path)
			if err != nil {
				return Result{}, fmt.Errorf("releasebundle: runtime package metadata: %w", err)
			}
			// The legacy single-bundle form has no pack ID. It represents the
			// standard (Ollama) delivery. Split inference packs use their pack ID.
			// Product architecture comes from hostBaseline, not the pack ID.
			inferencePackage := cfg.Pack
			if inferencePackage == "" {
				inferencePackage = PackStdLLM
			}
			selected, err := metadatabundle.ResolvePackage(packages, "inference", inferencePackage)
			if err != nil {
				return Result{}, err
			}
			selected.Architecture = strings.TrimSpace(cfg.HostBaseline.Arch)
			if err := runtimeconfig.ValidateInference(selected); err != nil {
				return Result{}, err
			}
			runtimes["inference"] = selected
			inferenceImageTarget := "oci-images/" + filepath.Base(input.Artifacts.InferenceRuntimeImage.Path)
			if _, exists := entryByTarget[inferenceImageTarget]; !exists {
				if !isCanonicalInferenceRuntimeReference(input.Artifacts.InferenceRuntimeImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: inference-runtime imageReference must be registry.local/inference-runtime@sha256:<64 lowercase hex>, got %q", input.Artifacts.InferenceRuntimeImage.ImageReference)
				}
				entryByTarget[inferenceImageTarget] = EntryConfig{
					SourcePath:     input.Artifacts.InferenceRuntimeImage.Path,
					TargetPath:     inferenceImageTarget,
					Component:      "oci-images",
					ImageReference: input.Artifacts.InferenceRuntimeImage.ImageReference,
				}
			}
			inferenceManagerTarget := "oci-images/" + filepath.Base(input.Artifacts.InferenceManagerImage.Path)
			if _, exists := entryByTarget[inferenceManagerTarget]; !exists {
				if !isCanonicalInferenceManagerReference(input.Artifacts.InferenceManagerImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: inference-manager imageReference must be registry.local/inference-manager@sha256:<64 lowercase hex>, got %q", input.Artifacts.InferenceManagerImage.ImageReference)
				}
				entryByTarget[inferenceManagerTarget] = EntryConfig{
					SourcePath:     input.Artifacts.InferenceManagerImage.Path,
					TargetPath:     inferenceManagerTarget,
					Component:      "oci-images",
					ImageReference: input.Artifacts.InferenceManagerImage.ImageReference,
				}
			}
			if (input.Artifacts.OpenWebUIImage.Path == "") != (input.Artifacts.OpenWebUIGatewayImage.Path == "") {
				return Result{}, fmt.Errorf("releasebundle: Open WebUI and Open WebUI gateway images must be supplied together")
			}
			inferenceChartBase := filepath.Base(input.Artifacts.InferenceChart.Path)
			if !strings.HasPrefix(strings.ToLower(inferenceChartBase), "appliance-inference-") {
				inferenceChartBase = "appliance-inference-" + inferenceChartBase
			}
			inferenceChartTarget := "chart/" + inferenceChartBase
			if _, exists := entryByTarget[inferenceChartTarget]; !exists {
				entryByTarget[inferenceChartTarget] = EntryConfig{
					SourcePath: input.Artifacts.InferenceChart.Path,
					TargetPath: inferenceChartTarget,
					Component:  "chart",
				}
			}
		}
	}

	if includeOpenWebUIAutoAdd {
		if (input.Artifacts.OpenWebUIImage.Path == "") != (input.Artifacts.OpenWebUIGatewayImage.Path == "") {
			return Result{}, fmt.Errorf("releasebundle: Open WebUI and Open WebUI gateway images must be supplied together")
		}
		if input.Artifacts.OpenWebUIImage.Path == "" {
			if IsOpenWebUIPack(cfg.Pack) {
				return Result{}, fmt.Errorf("releasebundle: open-webui pack requires release-input openWebUIImage and openWebUIGatewayImage")
			}
		} else {
			openWebUITarget := "oci-images/" + filepath.Base(input.Artifacts.OpenWebUIImage.Path)
			if _, exists := entryByTarget[openWebUITarget]; !exists {
				if !isCanonicalOpenWebUIReference(input.Artifacts.OpenWebUIImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: Open WebUI imageReference must be registry.local/open-webui@sha256:<64 lowercase hex>, got %q", input.Artifacts.OpenWebUIImage.ImageReference)
				}
				entryByTarget[openWebUITarget] = EntryConfig{SourcePath: input.Artifacts.OpenWebUIImage.Path, TargetPath: openWebUITarget, Component: "oci-images", ImageReference: input.Artifacts.OpenWebUIImage.ImageReference}
			}
			openWebUIGatewayTarget := "oci-images/" + filepath.Base(input.Artifacts.OpenWebUIGatewayImage.Path)
			if _, exists := entryByTarget[openWebUIGatewayTarget]; !exists {
				if !isCanonicalOpenWebUIGatewayReference(input.Artifacts.OpenWebUIGatewayImage.ImageReference) {
					return Result{}, fmt.Errorf("releasebundle: Open WebUI gateway imageReference must be registry.local/open-webui-gateway@sha256:<64 lowercase hex>, got %q", input.Artifacts.OpenWebUIGatewayImage.ImageReference)
				}
				entryByTarget[openWebUIGatewayTarget] = EntryConfig{SourcePath: input.Artifacts.OpenWebUIGatewayImage.Path, TargetPath: openWebUIGatewayTarget, Component: "oci-images", ImageReference: input.Artifacts.OpenWebUIGatewayImage.ImageReference}
			}
		}
	}

	publicKeyTarget := "public-keys/release-signing.pub"
	publicKeyBytes, err := encodePublicKeyPEM(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(filepath.Join(cfg.BundleDir, filepath.Dir(publicKeyTarget)), 0o750); err != nil {
		return Result{}, fmt.Errorf("releasebundle: create public-key dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.BundleDir, publicKeyTarget), publicKeyBytes, 0o644); err != nil {
		return Result{}, fmt.Errorf("releasebundle: write %s: %w", publicKeyTarget, err)
	}

	var manifestEntries []manifestEntry
	targets := make([]string, 0, len(entryByTarget))
	for target := range entryByTarget {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	knownDigests := knownDigestsFromReleaseInput(input)
	for _, target := range targets {
		entry := entryByTarget[target]
		manifestEntry, err := copyEntry(cfg.BundleDir, entry, knownDigests)
		if err != nil {
			return Result{}, err
		}
		manifestEntries = append(manifestEntries, manifestEntry)
	}

	if includeEvidenceDirs {
		if err := addDirectoryEntries(cfg.BundleDir, input.Artifacts.SBOM.Path, "sbom", &manifestEntries); err != nil {
			return Result{}, err
		}
		if err := addDirectoryEntries(cfg.BundleDir, input.Artifacts.Provenance.Path, "provenance", &manifestEntries); err != nil {
			return Result{}, err
		}
		if err := addDirectoryEntries(cfg.BundleDir, input.Artifacts.Notices.Path, "notices", &manifestEntries); err != nil {
			return Result{}, err
		}
		if err := addDirectoryEntries(cfg.BundleDir, input.Artifacts.Tests.Path, "tests", &manifestEntries); err != nil {
			return Result{}, err
		}
	}
	if includeFoundationMDNSAutoAdds {
		if err := addDirectoryEntries(cfg.BundleDir, input.Artifacts.HostPackages.Path, "host-packages", &manifestEntries); err != nil {
			return Result{}, err
		}
	}

	pubEntry, err := describeFile(filepath.Join(cfg.BundleDir, publicKeyTarget), publicKeyTarget, "public-keys", false, "", "", nil)
	if err != nil {
		return Result{}, err
	}
	manifestEntries = append(manifestEntries, pubEntry)

	if err := validateInstallableBundle(manifestEntries, cfg.Pack); err != nil {
		return Result{}, err
	}
	sort.Slice(manifestEntries, func(i, j int) bool { return manifestEntries[i].Path < manifestEntries[j].Path })

	supportedUpgradeSources := input.Compatibility.SupportedUpgradeSources
	if supportedUpgradeSources == nil {
		supportedUpgradeSources = []string{}
	}
	compatibility := map[string]any{
		"k3sVersion":              input.Compatibility.K3sVersion,
		"chartVersion":            input.Compatibility.ChartVersion,
		"supportedUpgradeSources": supportedUpgradeSources,
	}
	if input.Compatibility.DeploymentTopology != "" {
		compatibility["deploymentTopology"] = input.Compatibility.DeploymentTopology
	}
	if strings.TrimSpace(input.Compatibility.ArtifactServerVersion) != "" {
		compatibility["artifactServerVersion"] = input.Compatibility.ArtifactServerVersion
	}
	if strings.TrimSpace(input.Compatibility.DnsVersion) != "" {
		compatibility["dnsVersion"] = input.Compatibility.DnsVersion
	}
	if strings.TrimSpace(input.Compatibility.InferenceVersion) != "" {
		compatibility["inferenceVersion"] = input.Compatibility.InferenceVersion
	}

	doc := manifestDoc{
		SchemaVersion: 1,
		BundleVersion: cfg.BundleVersion,
		ReleaseID:     input.ReleaseID,
		HostBaseline:  cfg.HostBaseline,
		BuiltAt:       time.Now().UTC().Format(time.RFC3339),
		Compatibility: compatibility,
		Runtimes:      runtimes,
		SigningKeyID:  cfg.SigningKeyID,
		Entries:       manifestEntries,
	}
	manifestBytes, err := json.Marshal(doc)
	if err != nil {
		return Result{}, fmt.Errorf("releasebundle: marshal release manifest: %w", err)
	}
	manifestPath := filepath.Join(cfg.BundleDir, "release-manifest.json")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o640); err != nil {
		return Result{}, fmt.Errorf("releasebundle: write release-manifest.json: %w", err)
	}
	sig, err := verify.Sign(priv, manifestBytes)
	if err != nil {
		return Result{}, err
	}
	sigPath := filepath.Join(cfg.BundleDir, "release-manifest.sig")
	if err := os.WriteFile(sigPath, sig, 0o640); err != nil {
		return Result{}, fmt.Errorf("releasebundle: write release-manifest.sig: %w", err)
	}

	return Result{
		BundleDir:     cfg.BundleDir,
		BundleVersion: cfg.BundleVersion,
		ReleaseID:     input.ReleaseID,
		ManifestPath:  manifestPath,
		SignaturePath: sigPath,
		PublicKeyPath: filepath.Join(cfg.BundleDir, publicKeyTarget),
		EntryCount:    len(manifestEntries),
	}, nil
}

func isCanonicalArtifactServerReference(ref string) bool {
	const prefix = "registry.local/artifact-server@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalHostAgentReference(ref string) bool {
	const prefix = "registry.local/appliance-host-agent@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalDNSReference(ref string) bool {
	const prefix = "registry.local/coredns@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalInferenceRuntimeReference(ref string) bool {
	const prefix = "registry.local/inference-runtime@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalInferenceManagerReference(ref string) bool {
	const prefix = "registry.local/inference-manager@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalOpenWebUIReference(ref string) bool {
	return isCanonicalRegistryLocalReference(ref, "open-webui")
}

func isCanonicalOpenWebUIGatewayReference(ref string) bool {
	return isCanonicalRegistryLocalReference(ref, "open-webui-gateway")
}

func isCanonicalRegistryLocalReference(ref, name string) bool {
	prefix := "registry.local/" + name + "@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalMessageBrokerReference(ref string) bool {
	const prefix = "registry.local/nats@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalPostgresReference(ref string) bool {
	const prefix = "registry.local/postgis@sha256:"
	if !strings.HasPrefix(ref, prefix) || len(ref) != len(prefix)+64 {
		return false
	}
	for _, c := range strings.TrimPrefix(ref, prefix) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func VerifyBundle(bundleDir, publicKeyPath string) (*bundle.Bundle, error) {
	pub, err := verify.LoadPublicKey("release-signing-key", publicKeyPath)
	if err != nil {
		return nil, err
	}
	b, _, err := bundle.Load(bundleDir, &pub)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func prepareBundleDir(root string) error {
	if info, err := os.Stat(root); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("releasebundle: %s exists and is not a directory", root)
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return fmt.Errorf("releasebundle: read %s: %w", root, err)
		}
		if len(entries) > 0 {
			return fmt.Errorf("releasebundle: bundleDir %s must be empty", root)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("releasebundle: stat %s: %w", root, err)
	}
	return os.MkdirAll(root, 0o750)
}

func validateConfiguredEntry(entry EntryConfig) error {
	if entry.SourcePath == "" || entry.TargetPath == "" || entry.Component == "" {
		return fmt.Errorf("releasebundle: every entry requires sourcePath, targetPath, and component")
	}
	switch entry.Component {
	case "appliance", "k3s-binary", "k3s-install", "k3s-images", "oci-images", "chart", "kubernetes-crds", "configuration", "scanner-data", "sbom", "provenance", "notices", "public-keys", "tests", "host-packages", "artifacts":
	default:
		return fmt.Errorf("releasebundle: unsupported component %q", entry.Component)
	}
	if strings.HasPrefix(entry.TargetPath, "../") || strings.Contains(entry.TargetPath, "/../") {
		return fmt.Errorf("releasebundle: targetPath %q escapes the bundle root", entry.TargetPath)
	}
	return nil
}

func copyEntry(bundleDir string, entry EntryConfig, knownDigests map[string]string) (manifestEntry, error) {
	srcInfo, err := os.Stat(entry.SourcePath)
	if err != nil {
		return manifestEntry{}, fmt.Errorf("releasebundle: stat %s: %w", entry.SourcePath, err)
	}
	if srcInfo.IsDir() {
		return manifestEntry{}, fmt.Errorf("releasebundle: configured entry %s must be a file, not a directory", entry.SourcePath)
	}
	destPath := filepath.Join(bundleDir, filepath.FromSlash(entry.TargetPath))
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return manifestEntry{}, fmt.Errorf("releasebundle: create %s: %w", filepath.Dir(destPath), err)
	}
	mode := os.FileMode(0o640)
	if entry.Executable {
		mode = 0o750
	}
	if err := linkOrCopyFile(entry.SourcePath, destPath, mode); err != nil {
		return manifestEntry{}, err
	}
	knownDigest := ""
	if knownDigests != nil {
		knownDigest = knownDigests[entry.SourcePath]
	}
	return describeFile(destPath, entry.TargetPath, entry.Component, entry.Executable, entry.ImageReference, knownDigest, srcInfo)
}

func addDirectoryEntries(bundleDir, sourceDir, component string, manifestEntries *[]manifestEntry) error {
	if strings.TrimSpace(sourceDir) == "" {
		return nil
	}
	return filepath.Walk(sourceDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(sourceDir, path)
		if err != nil {
			return err
		}
		target := filepath.ToSlash(filepath.Join(component, rel))
		dest := filepath.Join(bundleDir, filepath.FromSlash(target))
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return err
		}
		if err := linkOrCopyFile(path, dest, 0o640); err != nil {
			return err
		}
		entry, err := describeFile(dest, target, component, false, "", "", info)
		if err != nil {
			return err
		}
		*manifestEntries = append(*manifestEntries, entry)
		return nil
	})
}

// linkOrCopyFile prefers a same-filesystem hard link so multi-gigabyte OCI
// archives are not rewritten during pack assembly. Falls back to a streamed
// copy when linking is impossible (cross-device, permissions, existing dest).
func linkOrCopyFile(src, dest string, mode os.FileMode) error {
	_ = os.Remove(dest)
	if err := os.Link(src, dest); err == nil {
		if chmodErr := os.Chmod(dest, mode); chmodErr != nil {
			return fmt.Errorf("releasebundle: chmod %s: %w", dest, chmodErr)
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("releasebundle: open %s: %w", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("releasebundle: create %s: %w", dest, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dest)
		return fmt.Errorf("releasebundle: copy %s -> %s: %w", src, dest, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("releasebundle: close %s: %w", dest, err)
	}
	return nil
}

func knownDigestsFromReleaseInput(input *releaseinput.Input) map[string]string {
	out := map[string]string{}
	if input == nil {
		return out
	}
	add := func(artifact releaseinput.FileArtifact) {
		if artifact.Path == "" || artifact.Digest == "" {
			return
		}
		out[artifact.Path] = artifact.Digest
	}
	add(input.Artifacts.ControlPlaneImage)
	add(input.Artifacts.UIImage)
	add(input.Artifacts.HostAgentImage)
	add(input.Artifacts.HostAgentBinary)
	add(input.Artifacts.ApplianceChart)
	add(input.Artifacts.ArtifactServerImage)
	add(input.Artifacts.ArtifactServerChart)
	add(input.Artifacts.DnsImage)
	add(input.Artifacts.DnsChart)
	add(input.Artifacts.BlobStorageImage)
	add(input.Artifacts.InferenceRuntimeImage)
	add(input.Artifacts.InferenceManagerImage)
	add(input.Artifacts.OpenWebUIImage)
	add(input.Artifacts.OpenWebUIGatewayImage)
	add(input.Artifacts.InferenceChart)
	add(input.Artifacts.MetadataBundle)
	add(input.Artifacts.MessageBrokerImage)
	add(input.Artifacts.MessageBrokerChart)
	add(input.Artifacts.CNPGOperatorChart)
	add(input.Artifacts.ConfigurationSchema)
	add(input.Artifacts.MiniAppCatalog)
	add(input.Artifacts.Compatibility)
	add(input.Artifacts.Checksums)
	for _, image := range input.Artifacts.ExtraOCIImages {
		add(image)
	}
	return out
}

func sameInode(left, right os.FileInfo) bool {
	if left == nil || right == nil {
		return false
	}
	ls, ok1 := left.Sys().(*syscall.Stat_t)
	rs, ok2 := right.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && ls.Dev == rs.Dev && ls.Ino == rs.Ino
}

func describeFile(fullPath, relPath, component string, executable bool, imageReference, knownDigest string, sourceInfo os.FileInfo) (manifestEntry, error) {
	info, err := os.Stat(fullPath)
	if err != nil {
		return manifestEntry{}, err
	}
	digest := ""
	// releaseinput.Load already verified knownDigest for the source file. When
	// assembly hard-linked that same inode into the pack, re-hashing would only
	// re-read multi-gigabyte OCI archives.
	if knownDigest != "" && sameInode(sourceInfo, info) && info.Size() == sourceInfo.Size() {
		digest = knownDigest
	} else {
		digest, err = verify.Digest(fullPath)
		if err != nil {
			return manifestEntry{}, err
		}
	}
	return manifestEntry{
		Path:           filepath.ToSlash(relPath),
		Component:      component,
		Digest:         digest,
		SizeBytes:      info.Size(),
		Executable:     executable,
		ImageReference: imageReference,
	}, nil
}

func validateInstallableBundle(entries []manifestEntry, pack string) error {
	counts := map[string]int{}
	for _, entry := range entries {
		counts[entry.Component]++
	}
	switch pack {
	case PackStorageNetwork:
		var registryImage, registryChart bool
		for _, entry := range entries {
			registryImage = registryImage || (entry.Component == "oci-images" && isCanonicalArtifactServerReference(entry.ImageReference))
			base := strings.ToLower(filepath.Base(entry.Path))
			registryChart = registryChart || (entry.Component == "chart" && strings.HasPrefix(base, "appliance-registry-"))
		}
		if !registryImage || !registryChart {
			return fmt.Errorf("releasebundle: storage-network pack requires Artifact Server image and chart")
		}
		return nil
	case PackDeviceUser:
		var hasHostAgentImage, hasDNSImage, hasDNSChart bool
		for _, entry := range entries {
			if entry.Component == "oci-images" && isCanonicalHostAgentReference(entry.ImageReference) {
				hasHostAgentImage = true
			}
			if entry.Component == "oci-images" && isCanonicalDNSReference(entry.ImageReference) {
				hasDNSImage = true
			}
			if entry.Component == "chart" && strings.HasPrefix(strings.ToLower(filepath.Base(entry.Path)), "appliance-dns-") {
				hasDNSChart = true
			}
		}
		if !hasHostAgentImage || !hasDNSImage || !hasDNSChart {
			return fmt.Errorf("releasebundle: deviceuser pack requires host-agent and LAN DNS images and charts")
		}
		return nil
	case PackStdLLM, PackAccLLM:
		if counts["chart"] == 0 {
			return fmt.Errorf("releasebundle: %s pack is missing appliance-inference chart", pack)
		}
		if counts["oci-images"] < 2 {
			return fmt.Errorf("releasebundle: %s pack must include inference-runtime and inference-manager images", pack)
		}
		var hasInferenceChart, hasInferenceImage, hasInferenceManager bool
		for _, entry := range entries {
			base := strings.ToLower(filepath.Base(entry.Path))
			if entry.Component == "chart" && strings.HasPrefix(base, "appliance-inference-") {
				hasInferenceChart = true
			}
			if entry.Component == "oci-images" && isCanonicalInferenceRuntimeReference(entry.ImageReference) {
				hasInferenceImage = true
			}
			if entry.Component == "oci-images" && isCanonicalInferenceManagerReference(entry.ImageReference) {
				hasInferenceManager = true
			}
			if entry.Component == "oci-images" && (isCanonicalOpenWebUIReference(entry.ImageReference) || isCanonicalOpenWebUIGatewayReference(entry.ImageReference)) {
				return fmt.Errorf("releasebundle: %s pack must not include Open WebUI images (use the open-webui pack)", pack)
			}
		}
		if !hasInferenceChart {
			return fmt.Errorf("releasebundle: %s pack is missing appliance-inference chart", pack)
		}
		if !hasInferenceImage {
			return fmt.Errorf("releasebundle: %s pack is missing inference-runtime image", pack)
		}
		if !hasInferenceManager {
			return fmt.Errorf("releasebundle: %s pack is missing inference-manager image", pack)
		}
		return nil
	case PackOpenWebUI:
		var hasOpenWebUI, hasOpenWebUIGateway bool
		for _, entry := range entries {
			if entry.Component == "oci-images" && isCanonicalOpenWebUIReference(entry.ImageReference) {
				hasOpenWebUI = true
			}
			if entry.Component == "oci-images" && isCanonicalOpenWebUIGatewayReference(entry.ImageReference) {
				hasOpenWebUIGateway = true
			}
		}
		if !hasOpenWebUI || !hasOpenWebUIGateway {
			return fmt.Errorf("releasebundle: open-webui pack requires Open WebUI and session-bridge gateway images")
		}
		return nil
	case PackAppStack:
		var hasChannelIntegration, hasOfferingSvc bool
		for _, entry := range entries {
			if entry.Component != "oci-images" {
				continue
			}
			hasChannelIntegration = hasChannelIntegration || isCanonicalChannelIntegrationReference(entry.ImageReference)
			hasOfferingSvc = hasOfferingSvc || isCanonicalOfferingSvcReference(entry.ImageReference)
		}
		if !hasChannelIntegration || !hasOfferingSvc {
			return fmt.Errorf("releasebundle: app-stack pack requires channel-integration and offering-svc images")
		}
		return nil
	case PackProviderStack:
		var hasProviderSvc, hasOfferingSvc bool
		for _, entry := range entries {
			if entry.Component == "oci-images" && isCanonicalProviderSvcReference(entry.ImageReference) {
				hasProviderSvc = true
			}
			if entry.Component == "oci-images" && isCanonicalOfferingSvcReference(entry.ImageReference) {
				hasOfferingSvc = true
			}
		}
		if !hasProviderSvc || !hasOfferingSvc {
			return fmt.Errorf("releasebundle: provider-stack pack requires provider-svc and offering-svc images")
		}
		return nil
	case PackGeoStack:
		var hasGeoImage, hasGeoChart bool
		for _, entry := range entries {
			if entry.Component == "oci-images" && strings.Contains(strings.ToLower(entry.ImageReference), "geo-zone") {
				hasGeoImage = true
			}
			base := strings.ToLower(filepath.Base(entry.Path))
			if entry.Component == "chart" && strings.HasPrefix(base, "geo-zone-") {
				hasGeoChart = true
			}
		}
		// The application-core release carries Geo-Zone as control-plane/UI
		// workloads. Until a separate Geo-Zone image and chart are published,
		// geo-stack is a signed metadata-only pack. If either dedicated runtime
		// artifact is supplied, require the complete pair below.
		if !hasGeoImage && !hasGeoChart {
			for _, entry := range entries {
				if entry.Component == "oci-images" {
					return fmt.Errorf("releasebundle: geo-stack pack requires Geo-Zone image and chart")
				}
			}
			return nil
		}
		if !hasGeoImage || !hasGeoChart {
			return fmt.Errorf("releasebundle: geo-stack pack requires Geo-Zone image and chart")
		}
		return nil
	}
	if pack == PackFoundation {
		var hasHostAgentDaemon, hasMDNSPackage, hasAuthServiceImage bool
		for _, entry := range entries {
			hasHostAgentDaemon = hasHostAgentDaemon || (entry.Component == "appliance" && strings.EqualFold(filepath.Base(entry.Path), "appliance-host-agentd"))
			hasMDNSPackage = hasMDNSPackage || (entry.Component == "host-packages" && strings.Contains(strings.ToLower(filepath.Base(entry.Path)), "avahi-daemon"))
			hasAuthServiceImage = hasAuthServiceImage || (entry.Component == "oci-images" && isCanonicalAuthServiceReference(entry.ImageReference))
		}
		if !hasHostAgentDaemon || !hasMDNSPackage {
			return fmt.Errorf("releasebundle: foundation pack requires host-agent daemon and Avahi mDNS package")
		}
		if !hasAuthServiceImage {
			return fmt.Errorf("releasebundle: foundation pack requires auth-service image")
		}
	}

	requiredSingles := []string{"appliance", "k3s-binary", "chart", "configuration"}
	for _, component := range requiredSingles {
		if counts[component] == 0 {
			return fmt.Errorf("releasebundle: assembled bundle is missing required component %q", component)
		}
	}
	if counts["k3s-images"] == 0 {
		return fmt.Errorf("releasebundle: assembled bundle must include at least one k3s-images archive")
	}
	if pack == PackGeoStack && counts["oci-images"] == 0 && counts["chart"] == 0 {
		// A metadata-only Geo pack intentionally contains only its signed
		// manifest/public key. The foundation pack owns the installable
		// appliance payload until dedicated Geo runtime artifacts are added.
		return nil
	}
	if counts["oci-images"] == 0 {
		return fmt.Errorf("releasebundle: assembled bundle must include at least one oci-images archive")
	}
	return nil
}

// entryBelongsToPack reports whether a configured entry should be included in
// the assembled pack. Empty pack means legacy full bundle (everything).
func entryBelongsToPack(entry EntryConfig, pack string) bool {
	if strings.HasPrefix(entry.ImageReference, miniapp.ImagePrefix) {
		return pack == "" || pack == PackAppStack
	}
	switch pack {
	case "":
		return true
	case PackFoundation:
		return !entryIsAppStack(entry) && !entryIsProviderStack(entry) && !entryIsGeo(entry) && !entryIsStorageNetwork(entry) && !entryIsDeviceUser(entry) && !entryIsInference(entry) && !entryIsOpenWebUI(entry)
	case PackAppStack:
		return entryIsAppStack(entry)
	case PackProviderStack:
		return entryIsProviderStack(entry)
	case PackGeoStack:
		return entryIsGeo(entry)
	case PackStorageNetwork:
		return entryIsStorageNetwork(entry)
	case PackDeviceUser:
		return entryIsDeviceUser(entry)
	case PackStdLLM, PackAccLLM:
		return entryIsInference(entry)
	case PackOpenWebUI:
		return entryIsOpenWebUI(entry)
	default:
		return false
	}
}

func entryIsStorageNetwork(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	base := strings.ToLower(filepath.Base(target))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))
	if strings.Contains(ref, "artifact-server") || strings.Contains(target, "artifact-server") ||
		strings.Contains(sourceBase, "artifact-server") ||
		(entry.Component == "chart" && (strings.HasPrefix(base, "appliance-registry-") || strings.HasPrefix(sourceBase, "appliance-registry-"))) {
		return true
	}
	return false
}

func entryIsGeo(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))
	return strings.Contains(ref, "geo-zone") || strings.Contains(target, "geo-zone") || strings.Contains(sourceBase, "geo-zone") ||
		(entry.Component == "chart" && (strings.HasPrefix(strings.ToLower(filepath.Base(entry.TargetPath)), "geo-zone-") || strings.HasPrefix(strings.ToLower(filepath.Base(entry.SourcePath)), "geo-zone-")))
}

func entryIsDeviceUser(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))

	return strings.Contains(ref, "appliance-host-agent") || strings.Contains(ref, "/coredns@") || strings.Contains(target, "coredns") || strings.Contains(sourceBase, "coredns") ||
		(entry.Component == "chart" && (strings.HasPrefix(strings.ToLower(filepath.Base(target)), "appliance-dns-") || strings.HasPrefix(strings.ToLower(filepath.Base(entry.SourcePath)), "appliance-dns-")))
}

func entryIsInference(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	base := strings.ToLower(filepath.Base(target))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))

	if strings.Contains(ref, "inference-runtime") || strings.Contains(target, "inference-runtime") ||
		strings.Contains(sourceBase, "inference-runtime") ||
		strings.Contains(ref, "inference-manager") || strings.Contains(target, "inference-manager") ||
		strings.Contains(sourceBase, "inference-manager") {
		return true
	}
	if entry.Component == "chart" && (strings.HasPrefix(base, "appliance-inference-") ||
		strings.HasPrefix(sourceBase, "appliance-inference-") || strings.Contains(base, "inference")) {
		return true
	}
	return false
}

func entryIsOpenWebUI(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))
	return strings.Contains(ref, "open-webui") || strings.Contains(target, "open-webui") ||
		strings.Contains(sourceBase, "open-webui")
}

func entryIsAppStack(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))
	return strings.Contains(ref, "channel-integration") || strings.Contains(target, "channel-integration") || strings.Contains(sourceBase, "channel-integration") ||
		strings.Contains(ref, "/offering-svc@") || strings.Contains(target, "offering-svc") || strings.Contains(sourceBase, "offering-svc")
}

func entryIsProviderStack(entry EntryConfig) bool {
	target := strings.ToLower(filepath.ToSlash(entry.TargetPath))
	ref := strings.ToLower(strings.TrimSpace(entry.ImageReference))
	sourceBase := strings.ToLower(filepath.Base(entry.SourcePath))
	return strings.Contains(ref, "/provider-svc@") || strings.Contains(target, "provider-svc") || strings.Contains(sourceBase, "provider-svc") ||
		strings.Contains(ref, "/offering-svc@") || strings.Contains(target, "offering-svc") || strings.Contains(sourceBase, "offering-svc")
}

func isCanonicalChannelIntegrationReference(ref string) bool {
	return isCanonicalRegistryLocalReference(strings.ToLower(strings.TrimSpace(ref)), "channel-integration")
}

func isCanonicalOfferingSvcReference(ref string) bool {
	return isCanonicalRegistryLocalReference(strings.ToLower(strings.TrimSpace(ref)), "offering-svc")
}

func isCanonicalProviderSvcReference(ref string) bool {
	return isCanonicalRegistryLocalReference(strings.ToLower(strings.TrimSpace(ref)), "provider-svc")
}

func isCanonicalAuthServiceReference(ref string) bool {
	return isCanonicalRegistryLocalReference(strings.ToLower(strings.TrimSpace(ref)), "auth-service")
}

func encodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("releasebundle: marshal public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}
