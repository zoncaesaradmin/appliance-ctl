package install_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/metadatabundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
	"gopkg.in/yaml.v3"
)

// Add signed application fixtures to the existing base bundle. All image
// references/digests here are synthetic local test inputs, never release pins.
func applicationProfileBundle(t *testing.T, caps []string, omitOffering bool, omitChannel ...bool) (string, verify.PublicKey) {
	t.Helper()
	dir, _ := buildFixtureBundleWithOptions(t, true, true)
	metadata := filepath.Join(dir, testMetadataBundleRel)
	if err := metadatabundle.WriteProfileCatalogArchive(metadata, "2.4.0.0", map[string][]string{"application-test": caps}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "release-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	entries := manifest["entries"].([]any)
	for _, raw := range entries {
		entry := raw.(map[string]any)
		if entry["path"] == testMetadataBundleRel {
			digest, err := verify.Digest(metadata)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(metadata)
			if err != nil {
				t.Fatal(err)
			}
			entry["digest"] = digest
			entry["sizeBytes"] = info.Size()
		}
	}
	for _, name := range []string{"offering-svc", "provider-svc", "application-identity", "auth-service", "channel-integration"} {
		if name == "channel-integration" && len(omitChannel) > 0 && omitChannel[0] {
			continue
		}
		if omitOffering && name == "offering-svc" {
			continue
		}
		path := "oci-images/" + name + ".tar"
		content := []byte("synthetic " + name + " archive")
		if err := os.WriteFile(filepath.Join(dir, path), content, 0644); err != nil {
			t.Fatal(err)
		}
		digest, err := verify.Digest(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, map[string]any{"path": path, "component": "oci-images", "digest": digest, "sizeBytes": len(content), "imageReference": "registry.local/" + name + "@sha256:" + strings.Repeat("a", 64)})
	}
	manifest["entries"] = entries
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release-manifest.json"), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release-manifest.sig"), ed25519.Sign(private, raw), 0644); err != nil {
		t.Fatal(err)
	}
	return dir, verify.PublicKey{ID: "release-signing-key", Key: public}
}

func TestOfflineSourceApplicationRuntimeSelection(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                               string
		caps                               []string
		offering, provider, identity, auth bool
	}{
		{"base", []string{"base"}, false, false, false, false},
		{"provider-core", []string{"base", "provider-management", "application-identity", "application-auth", "channel-integrations"}, true, true, true, true},
		{"application-core", []string{"base", "commerce", "provider-management", "application-identity", "application-auth", "channel-integrations"}, true, true, true, true},
		{"legacy-commerce", []string{"base", "commerce"}, true, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, key := applicationProfileBundle(t, tt.caps, false)
			r, _, err := (install.OfflineSource{BundleDir: dir, PublicKey: &key}).Resolve(context.Background(), "application-test")
			if err != nil {
				t.Fatal(err)
			}
			if r.OfferingEnabled() != tt.offering || r.ProviderManagementEnabled != tt.provider || r.ApplicationIdentityEnabled != tt.identity || r.ApplicationAuthEnabled != tt.auth {
				t.Fatalf("incorrect selected runtime: %+v", r)
			}
			wants := map[string]bool{"offering-svc": tt.offering, "provider-svc": tt.provider, "application-identity": tt.identity, "auth-service": tt.auth, "channel-integration": tt.provider}
			for _, ref := range []struct{ name, value string }{{"offering-svc", r.OfferingSvcImageReference}, {"provider-svc", r.ProviderSvcImageReference}, {"application-identity", r.ApplicationIdentityImageReference}, {"auth-service", r.AuthServiceImageReference}, {"channel-integration", r.ChannelIntegrationImageReference}} {
				if (ref.value != "") != wants[ref.name] {
					t.Fatalf("%s resolution does not match runtime selection", ref.name)
				}
			}
			filtered := r.FilterOCIImages(r.OCIImages)
			for name, want := range wants {
				found := false
				for _, image := range filtered {
					if strings.HasPrefix(image.Name, "registry.local/"+name+"@") {
						found = true
					}
				}
				if found != want {
					t.Fatalf("%s preload=%t want=%t", name, found, want)
				}
			}
			application := r.FilterApplicationOCIImages(filtered)
			if tt.offering {
				found := false
				for _, image := range application {
					if image.Name == r.OfferingSvcImageReference {
						found = true
					}
				}
				if !found {
					t.Fatal("application refresh drops offering image")
				}
			}
			path, cleanup, err := productconfig.PrepareValuesFile(r.ConfigurationPath, r.EffectiveProfile, r.ProfileCatalog, "", "appliance", "appliance.internal", "192.0.2.10",
				r.ArtifactServerImageReference, r.BlobStorageImageReference, r.PostgresImageReference, r.ChannelIntegrationImageReference, r.OfferingSvcImageReference, r.ApplicationIdentityImageReference, r.AuthServiceImageReference, r.PostGISImageReference, r.ProviderSvcImageReference)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var values struct {
				Channel struct {
					Enabled bool `yaml:"enabled"`
				} `yaml:"channelIntegration"`
				Services map[string]struct {
					Enabled bool `yaml:"enabled"`
				} `yaml:"applicationServices"`
			}
			if err := yaml.Unmarshal(content, &values); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]bool{"offeringSvc": tt.offering, "providerSvc": tt.provider, "identity": tt.identity, "auth": tt.auth} {
				if values.Services[name].Enabled != want {
					t.Fatalf("%s values enabled does not match resolved/preload contract", name)
				}
			}
			if values.Channel.Enabled != tt.provider || r.ChannelIntegrationsEnabled != tt.provider {
				t.Fatal("OTP delivery consumer dropped between signed source/preload/values")
			}
			// The database server is a foundation artifact for both application profiles.
			if tt.provider && r.PostgresImageReference == "" {
				t.Fatal("application profile missing database artifact")
			}
		})
	}
}

func TestOfflineSourceProviderOnlyRequiresSignedOfferingArtifact(t *testing.T) {
	dir, key := applicationProfileBundle(t, []string{"base", "provider-management", "application-identity", "application-auth", "channel-integrations"}, true)
	_, _, err := (install.OfflineSource{BundleDir: dir, PublicKey: &key}).Resolve(context.Background(), "application-test")
	if err == nil || !strings.Contains(err.Error(), "offering runtime") {
		t.Fatalf("missing signed offering artifact accepted: %v", err)
	}
}

func TestResolvedOfferingFilterIndependentOfCommerce(t *testing.T) {
	r := install.Resolved{ProviderManagementEnabled: true}
	image := images.Image{Name: "registry.local/offering-svc@sha256:" + strings.Repeat("a", 64)}
	if len(r.FilterOCIImages([]images.Image{image})) != 1 {
		t.Fatal("provider-only runtime image filtered")
	}
}

func TestOfflineSourceProviderRequiresSignedOTPConsumerArtifact(t *testing.T) {
	dir, key := applicationProfileBundle(t, []string{"base", "provider-management", "application-identity", "application-auth", "channel-integrations"}, false, true)
	_, _, err := (install.OfflineSource{BundleDir: dir, PublicKey: &key}).Resolve(context.Background(), "application-test")
	if err == nil || !strings.Contains(err.Error(), "channel-integrations") {
		t.Fatalf("missing signed OTP consumer accepted: %v", err)
	}
}
