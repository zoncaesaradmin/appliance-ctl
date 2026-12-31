package releasebundle_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/releasebundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/verify"
)

func verifyMiniAppDelivery(t *testing.T, cfg releasebundle.Config) {
	t.Helper()
	root := cfg.ReleaseInputDir
	app, archive := appFixture(t)
	imageFilename := "mini-app-" + app.ID + ".oci.tar"
	writeTestFile(t, root, imageFilename, string(archive), 0o640)
	image := inputFile(t, root, imageFilename)
	archiveDigest := strings.TrimPrefix(image["digest"].(string), "sha256:")
	if app.ArchiveSHA256 != "" && app.ArchiveSHA256 != archiveDigest {
		t.Fatal("clean-room archive bytes changed during handoff")
	}
	app.ArchiveSHA256 = archiveDigest
	image["imageReference"] = app.ImageReference
	catalog, err := json.Marshal(miniapp.Catalog{Apps: []miniapp.App{app}})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, miniapp.CatalogName, string(catalog), 0o640)
	manifest, err := os.ReadFile(filepath.Join(root, "release-input.json"))
	if err != nil {
		t.Fatal(err)
	}
	var input map[string]any
	if err := json.Unmarshal(manifest, &input); err != nil {
		t.Fatal(err)
	}
	artifacts := input["artifacts"].(map[string]any)
	artifacts["miniAppCatalog"] = inputFile(t, root, miniapp.CatalogName)
	artifacts["extraOCIImages"] = []any{image}
	updated, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "release-input.json", string(updated), 0o640)
	cfg.HostBaseline.Arch = app.Architecture
	cfg.BundleDir = filepath.Join(t.TempDir(), "signed")
	result, err := releasebundle.Assemble(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := releasebundle.VerifyBundle(result.BundleDir, result.PublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	verifiedCatalog, err := miniapp.Load(filepath.Join(result.BundleDir, "configuration", miniapp.CatalogName))
	if err != nil {
		t.Fatal(err)
	}
	var imageEntries []miniapp.Image
	for _, entry := range signed.Entries("oci-images") {
		imageEntries = append(imageEntries, miniapp.Image{Path: entry.Path, Reference: entry.ImageReference, Digest: entry.Digest})
	}
	if err := verifiedCatalog.ValidateImages(app.Architecture, imageEntries); err != nil {
		t.Fatal(err)
	}
	if len(verifiedCatalog.Apps) != 1 || verifiedCatalog.Apps[0].ImageReference != app.ImageReference {
		t.Fatal("signed artifact differs from the author-provided app")
	}
	if err := verifiedCatalog.ValidateImages(app.Architecture, nil); err == nil {
		t.Fatal("required app archive was allowed to be missing")
	}
	for _, repository := range []string{"auth-service", "channel-integration", "offering-svc"} {
		ref := "registry.local/" + repository + "@sha256:" + strings.Repeat("a", 64)
		path := writeTestFile(t, root, repository+".tar", repository, 0640)
		cfg.Entries = append(cfg.Entries, releasebundle.EntryConfig{SourcePath: path, TargetPath: "oci-images/" + repository + ".tar", Component: "oci-images", ImageReference: ref})
	}
	for _, pack := range []string{releasebundle.PackFoundation, releasebundle.PackAppStack} {
		cfg.Pack = pack
		cfg.BundleDir = filepath.Join(t.TempDir(), pack)
		result, err := releasebundle.Assemble(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		packed, err := releasebundle.VerifyBundle(result.BundleDir, result.PublicKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		catalogIncluded := false
		for _, entry := range packed.Entries("configuration") {
			catalogIncluded = catalogIncluded || filepath.Base(entry.Path) == miniapp.CatalogName
		}
		imageIncluded := false
		for _, entry := range packed.Entries("oci-images") {
			imageIncluded = imageIncluded || entry.ImageReference == app.ImageReference
		}
		if catalogIncluded != (pack == releasebundle.PackFoundation) || imageIncluded != (pack == releasebundle.PackAppStack) {
			t.Fatalf("%s catalog=%v image=%v", pack, catalogIncluded, imageIncluded)
		}
	}
	cfg.HostBaseline.Arch = "amd64"
	if app.Architecture == "amd64" {
		cfg.HostBaseline.Arch = "arm64"
	}
	cfg.BundleDir = filepath.Join(t.TempDir(), "wrong-arch")
	if _, err := releasebundle.Assemble(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "mini-app") {
		t.Fatalf("mismatched app architecture yielded %v", err)
	}
}

func appFixture(t *testing.T) (miniapp.App, []byte) {
	t.Helper()
	if staged := os.Getenv("ZON_TEST_STAGED_MINI_APPS"); staged != "" {
		catalog, err := miniapp.Load(filepath.Join(staged, miniapp.CatalogName))
		if err != nil || len(catalog.Apps) != 1 {
			t.Fatalf("read staged mini-app: %v", err)
		}
		app := catalog.Apps[0]
		archive, err := os.ReadFile(filepath.Join(staged, "mini-app-"+app.ID+".oci.tar"))
		if err != nil {
			t.Fatal(err)
		}
		return app, archive
	}
	digest := strings.Repeat("b", 64)
	app := miniapp.App{APIVersion: "zon.app/v1", ID: "fixture-notes", Title: "Fixture notes", Version: "0.1.0", Audiences: []string{"customer"}, RunAsUser: 12001, Storage: "stateless", ReplicaSafe: true, Architecture: "amd64", ImageReference: miniapp.ImagePrefix + "fixture-notes@sha256:" + digest}
	index := fmt.Sprintf(`{"manifests":[{"digest":"sha256:%s","annotations":{"org.opencontainers.image.ref.name":"registry.local/mini-app-fixture-notes:bundled"}}]}`, digest)
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := writer.WriteHeader(&tar.Header{Name: "index.json", Mode: 0640, Size: int64(len(index))}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(index)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return app, archive.Bytes()
}

func inputFile(t *testing.T, root, name string) map[string]any {
	t.Helper()
	path := filepath.Join(root, name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verify.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"path": name, "digest": digest, "sizeBytes": info.Size()}
}
