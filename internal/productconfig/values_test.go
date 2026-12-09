package productconfig_test

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"gopkg.in/yaml.v3"
)

func completeValuesConfig() productconfig.ValuesConfig {
	ref := func(name string) string { return "registry.local/" + name + "@sha256:" + strings.Repeat("a", 64) }
	return productconfig.ValuesConfig{
		Profile: "application", ApplianceName: "fixture", DNSZone: "example.internal",
		ProfileCatalog: productconfig.ProfileCatalog{"application": {Capabilities: []productconfig.Capability{
			productconfig.CapabilityBase, productconfig.CapabilityHost, productconfig.CapabilityArtifact,
			productconfig.CapabilityCommerce, productconfig.CapabilityProviderManagement,
			productconfig.CapabilityApplicationIdentity, productconfig.CapabilityApplicationAuth,
			productconfig.CapabilityChannelIntegrations, productconfig.CapabilityGeoSpatialStore,
		}}},
		Origins: productconfig.OriginConfig{PublicOrigin: "https://app.example.test"},
		Images: productconfig.ImageReferences{
			HostAgent: hostAgentImage, ArtifactServer: artifactServerImage, BlobStorage: blobStorageImage,
			Postgres: ref("postgis"), PostGIS: ref("postgis"), ChannelIntegration: channelIntegrationImage,
			OfferingSvc: ref("offering-svc"), ProviderSvc: ref("provider-svc"),
			ApplicationIdentity: ref("application-identity"), AuthService: authServiceImage,
		},
	}
}

func TestValuesConfigRejectsMissingOrMisassignedImagesBeforeFileAccess(t *testing.T) {
	for _, field := range []string{"HostAgent", "ArtifactServer", "BlobStorage", "Postgres", "ChannelIntegration", "OfferingSvc", "ProviderSvc", "ApplicationIdentity", "AuthService"} {
		for _, wrong := range []string{"", "registry.local/unrelated@sha256:" + strings.Repeat("a", 64)} {
			name := "misassigned"
			if wrong == "" {
				name = "missing"
			}
			t.Run(field+"/"+name, func(t *testing.T) {
				cfg := completeValuesConfig()
				reflect.ValueOf(&cfg.Images).Elem().FieldByName(field).SetString(wrong)
				dir := t.TempDir()
				path, cleanup, err := productconfig.PrepareValuesFile(filepath.Join(dir, "absent.yaml"), cfg)
				defer cleanup()
				if err == nil || strings.Contains(err.Error(), "read values") || path != "" {
					t.Fatalf("expected image failure before reading or writing values, got %q, %v", path, err)
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != 0 {
					t.Fatalf("invalid input created files: %v", entries)
				}
			})
		}
	}
	t.Run("PostGIS differs from platform database", func(t *testing.T) {
		cfg := completeValuesConfig()
		cfg.Images.PostGIS = "registry.local/postgis@sha256:" + strings.Repeat("b", 64)
		if _, err := productconfig.RenderValues([]byte("{}"), cfg); err == nil || !strings.Contains(err.Error(), "platform database image") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestRenderValuesNamesEveryServiceImageAndPreservesBase(t *testing.T) {
	cfg := completeValuesConfig()
	base := []byte("custom:\n  retained: true\napplicationServices:\n  identity:\n    environment: fixture\n")
	original := bytes.Clone(base)
	rendered, err := productconfig.RenderValues(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base, original) {
		t.Fatal("renderer changed caller-owned base bytes")
	}
	var values map[string]any
	if err := yaml.Unmarshal(rendered, &values); err != nil {
		t.Fatal(err)
	}
	services := values["applicationServices"].(map[string]any)
	for name, want := range map[string]string{"offeringSvc": cfg.Images.OfferingSvc, "providerSvc": cfg.Images.ProviderSvc, "identity": cfg.Images.ApplicationIdentity, "auth": cfg.Images.AuthService} {
		got := services[name].(map[string]any)["image"].(map[string]any)["reference"]
		if got != want {
			t.Errorf("%s image=%v want=%s", name, got, want)
		}
	}
	if values["custom"].(map[string]any)["retained"] != true {
		t.Fatal("dropped unrelated values")
	}
	if services["auth"].(map[string]any)["environment"] != "fixture" {
		t.Fatal("lost auth environment propagation")
	}
	dir := t.TempDir()
	basePath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(basePath, base, 0600); err != nil {
		t.Fatal(err)
	}
	path, cleanup, err := productconfig.PrepareValuesFile(basePath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file, rendered) {
		t.Fatal("filesystem wrapper differs from pure rendering")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("temporary mode=%v", info.Mode())
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove file: %v", err)
	}
}

func TestValuesConfigValidatesRuntimeBeforeParsingValues(t *testing.T) {
	cfg := productconfig.ValuesConfig{Profile: productconfig.ProfileLANLLM, ProfileCatalog: testProfileCatalog(), ApplianceName: "fixture", Images: productconfig.ImageReferences{BlobStorage: blobStorageImage}, Runtime: &runtimeconfig.Selection{Package: "unsupported"}}
	if _, err := productconfig.RenderValues([]byte(":"), cfg); err == nil || strings.Contains(err.Error(), "parse values") {
		t.Fatalf("expected runtime validation before parsing, got %v", err)
	}
}
