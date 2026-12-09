package productconfig_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/runtimeconfig"
	"gopkg.in/yaml.v3"
)

// C08 matched all 28 pre-refactor semantic fingerprints. C09 updates only the
// audience origin/hostname fields; these fingerprints lock the resulting values
// across all fixture profiles, target architectures and public edges.
func TestValuesCharacterization(t *testing.T) {
	catalog := testProfileCatalog()
	catalog["application"] = productconfig.ProfileDefinition{Capabilities: []productconfig.Capability{
		productconfig.CapabilityBase, productconfig.CapabilityHost, productconfig.CapabilityCommerce,
		productconfig.CapabilityProviderManagement, productconfig.CapabilityApplicationIdentity,
		productconfig.CapabilityApplicationAuth, productconfig.CapabilityChannelIntegrations,
	}}
	expected := map[string]string{
		"core/amd64/traefik":              "19a79425ea6f80b4fa984d3569859970945bd31d6995aab1b85cac8a947e1369",
		"core/amd64/cloudflare":           "787c32da4a69e11dfb2d2eb0dafbf5175dee0341007cf72e5ff708867c7ac143",
		"core/arm64/traefik":              "19a79425ea6f80b4fa984d3569859970945bd31d6995aab1b85cac8a947e1369",
		"core/arm64/cloudflare":           "787c32da4a69e11dfb2d2eb0dafbf5175dee0341007cf72e5ff708867c7ac143",
		"storage/amd64/traefik":           "2258a2fb7d889173577d58e26f3c0a66a0cb93ad6bd5da78c0d459d9814440dc",
		"storage/amd64/cloudflare":        "76eb8285a3d66af2b63d2def94cbecd25f7643655efd3b6870075934bbb4fb60",
		"storage/arm64/traefik":           "2258a2fb7d889173577d58e26f3c0a66a0cb93ad6bd5da78c0d459d9814440dc",
		"storage/arm64/cloudflare":        "76eb8285a3d66af2b63d2def94cbecd25f7643655efd3b6870075934bbb4fb60",
		"landns/amd64/traefik":            "112b613be74863b39d3d8e61b5b5ecfdec1765c3e6ccdaeb37d12f2ec2a2a0b7",
		"landns/amd64/cloudflare":         "50e96838d397a04e70be26382cbca87486a191c1843ae0e46a1f3ff8c691428b",
		"landns/arm64/traefik":            "112b613be74863b39d3d8e61b5b5ecfdec1765c3e6ccdaeb37d12f2ec2a2a0b7",
		"landns/arm64/cloudflare":         "50e96838d397a04e70be26382cbca87486a191c1843ae0e46a1f3ff8c691428b",
		"storage-landns/amd64/traefik":    "c961fe56c5898f5bcf2945a113f09c6350aa61b995f02434059a4f448588f640",
		"storage-landns/amd64/cloudflare": "3284f6a2579aa0037bdc67e1c7ecc54a6f0a2eaa94a7168fbe73ff12101c8884",
		"storage-landns/arm64/traefik":    "c961fe56c5898f5bcf2945a113f09c6350aa61b995f02434059a4f448588f640",
		"storage-landns/arm64/cloudflare": "3284f6a2579aa0037bdc67e1c7ecc54a6f0a2eaa94a7168fbe73ff12101c8884",
		"lanllm/amd64/traefik":            "8c39be362621ab2ce3e1b3e678309480b9ba2796c34ba04f31ddd275d77b9511",
		"lanllm/amd64/cloudflare":         "c5e82200a4416759770b8f1c39350661fbb362634f491b0d684e85b6fc62fed3",
		"lanllm/arm64/traefik":            "32e9e542f4c5c8cdb0b7f8458599574e84b64070c3e9c0da83ef953334711da4",
		"lanllm/arm64/cloudflare":         "bf9f6f8275a37d147e08f891605d03b13ec9a2f46398dbab9e70b139f7e6f447",
		"training/amd64/traefik":          "16e12b0884ae328201fd99b13aa40a5b0aad92034709b9e68c535a5f60b7f019",
		"training/amd64/cloudflare":       "c78af0672007cca2f85ccff68cd33f14ac6e668b4f1a878bcad0a98d41720bc3",
		"training/arm64/traefik":          "16e12b0884ae328201fd99b13aa40a5b0aad92034709b9e68c535a5f60b7f019",
		"training/arm64/cloudflare":       "c78af0672007cca2f85ccff68cd33f14ac6e668b4f1a878bcad0a98d41720bc3",
		"application/amd64/traefik":       "f865d6549e9262c6c4107673ebf85e2fbffc994cc3300cba7e4303b659fdbd95",
		"application/amd64/cloudflare":    "cbab1dd6df489ca5c731d77b8d2e628f8511d8d946bb9075decfb0155f5a5b10",
		"application/arm64/traefik":       "f865d6549e9262c6c4107673ebf85e2fbffc994cc3300cba7e4303b659fdbd95",
		"application/arm64/cloudflare":    "cbab1dd6df489ca5c731d77b8d2e628f8511d8d946bb9075decfb0155f5a5b10",
	}
	for _, profile := range []string{"core", "storage", "landns", "storage-landns", "lanllm", "training", "application"} {
		for _, arch := range []string{"amd64", "arm64"} {
			for _, edge := range []string{"traefik", "cloudflare"} {
				name := profile + "/" + arch + "/" + edge
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					base := filepath.Join(dir, "values.yaml")
					if err := os.WriteFile(base, []byte("config:\n  preserved: fixture\nui:\n  enabled: true\ncustom:\n  retained: true\n"), 0600); err != nil {
						t.Fatal(err)
					}
					ref := func(name string) string {
						return "registry.local/" + name + "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					}
					path, cleanup, err := productconfig.PrepareValuesFile(base, productconfig.ValuesConfig{
						Profile:                    profile,
						ProfileCatalog:             catalog,
						Modules:                    nil,
						ApplianceName:              "fixture",
						DNSZone:                    "appliance.internal",
						NodeIPv4:                   "192.0.2.10",
						Runtime:                    &runtimeconfig.Selection{Package: "std-llm", InferenceEngine: "ollama", Architecture: arch},
						WebUIEnabled:               true,
						Origins:                    productconfig.OriginConfig{PublicOrigin: "https://app.example.test", ChannelIntegrationOrigin: "https://channels.example.test"},
						TLSTermination:             edge,
						AuthServiceOTPDeliveryMode: "",
						Images:                     productconfig.ImageReferences{HostAgent: hostAgentImage, ArtifactServer: artifactServerImage, BlobStorage: blobStorageImage, Postgres: ref("postgis"), ChannelIntegration: channelIntegrationImage, OfferingSvc: ref("offering-svc"), ApplicationIdentity: ref("application-identity"), AuthService: authServiceImage, PostGIS: ref("postgis"), ProviderSvc: ref("provider-svc")},
					})
					if err != nil {
						t.Fatal(err)
					}
					defer cleanup()
					data, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					var values map[string]any
					if err := yaml.Unmarshal(data, &values); err != nil {
						t.Fatal(err)
					}
					canonical, err := json.Marshal(values)
					if err != nil {
						t.Fatal(err)
					}
					got := fmt.Sprintf("%x", sha256.Sum256(canonical))
					if want := expected[name]; got != want {
						t.Errorf("fingerprint %s = %s; want %s", name, got, want)
					}
				})
			}
		}
	}
}
