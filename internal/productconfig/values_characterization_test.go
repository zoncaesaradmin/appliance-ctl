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
		"core/amd64/traefik":              "73a9884fcaf0622d08473c23093185b68b28d4f50c3b5d41afde0c61168d411c",
		"core/amd64/cloudflare":           "b4c73fc305c6491043c5869590b707a907f285280d9642796584fe86df27d927",
		"core/arm64/traefik":              "73a9884fcaf0622d08473c23093185b68b28d4f50c3b5d41afde0c61168d411c",
		"core/arm64/cloudflare":           "b4c73fc305c6491043c5869590b707a907f285280d9642796584fe86df27d927",
		"storage/amd64/traefik":           "57e6c3dbec1183c287a16de3e476484ab703a2b90f0017d44ec52ace65b92f39",
		"storage/amd64/cloudflare":        "dc47c5ed94e78193b1e1a576b5e94465624d6a607bcd205462de732479cf5333",
		"storage/arm64/traefik":           "57e6c3dbec1183c287a16de3e476484ab703a2b90f0017d44ec52ace65b92f39",
		"storage/arm64/cloudflare":        "dc47c5ed94e78193b1e1a576b5e94465624d6a607bcd205462de732479cf5333",
		"landns/amd64/traefik":            "56447118473bcbc827a536dda3556381a3f139e5a33c3d3fbe1e089ec7d777d7",
		"landns/amd64/cloudflare":         "540007877c8a4844d9aa508c39a667fd77300b10cc175c934251702aa32c2e20",
		"landns/arm64/traefik":            "56447118473bcbc827a536dda3556381a3f139e5a33c3d3fbe1e089ec7d777d7",
		"landns/arm64/cloudflare":         "540007877c8a4844d9aa508c39a667fd77300b10cc175c934251702aa32c2e20",
		"storage-landns/amd64/traefik":    "7f811515d0f38cc3ffeb239b1590adbc82308e9928ce4b6deeefe0f77a086e1d",
		"storage-landns/amd64/cloudflare": "38321bf8d3782edfa71c744ff8698d70196be7ee03434737233615b7974abe2c",
		"storage-landns/arm64/traefik":    "7f811515d0f38cc3ffeb239b1590adbc82308e9928ce4b6deeefe0f77a086e1d",
		"storage-landns/arm64/cloudflare": "38321bf8d3782edfa71c744ff8698d70196be7ee03434737233615b7974abe2c",
		"lanllm/amd64/traefik":            "a2f2857ed2a623ba3dd4a93c1dbc992a77af71d658318e16d2660193a31797ac",
		"lanllm/amd64/cloudflare":         "afa10727b9423d856bfaf0329998cd95ae95a483181a814dc479d1ad9898a87a",
		"lanllm/arm64/traefik":            "c65e42c46f14fc1908e4c7123d5d2a5e6740469880e82d97e073e21950691543",
		"lanllm/arm64/cloudflare":         "86fdbfb39f76e3b22f2885499f661afb217afd588a570424ea4748e33b8b2b37",
		"training/amd64/traefik":          "8383ab56a172828b8073a4c721cb90544a22072edf6292be823227cade4b32c4",
		"training/amd64/cloudflare":       "79c9a59d25a83fbbb135d14ffe84363bf6f41d40c2cc49a4bc5b1fd33ae9ef0c",
		"training/arm64/traefik":          "8383ab56a172828b8073a4c721cb90544a22072edf6292be823227cade4b32c4",
		"training/arm64/cloudflare":       "79c9a59d25a83fbbb135d14ffe84363bf6f41d40c2cc49a4bc5b1fd33ae9ef0c",
		"application/amd64/traefik":       "40cba0d7fb7be18230e4635040f189113b20046caf8fc100614d8511a854163f",
		"application/amd64/cloudflare":    "a73b932933be7167d617b4973922674b3f343674d8a297f3a8dc26d1296003d6",
		"application/arm64/traefik":       "40cba0d7fb7be18230e4635040f189113b20046caf8fc100614d8511a854163f",
		"application/arm64/cloudflare":    "a73b932933be7167d617b4973922674b3f343674d8a297f3a8dc26d1296003d6",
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
