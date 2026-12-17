package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/bundle"
	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
)

type miniAppFixtureSource map[string][]bundle.Entry

func (s miniAppFixtureSource) Entries(component string) []bundle.Entry { return s[component] }

func TestFreshInstallMiniAppSelection(t *testing.T) {
	app := miniapp.App{APIVersion: "zon.app/v1", ID: "fixture-notes", Version: "1.0.0", Title: "Notes", Audiences: []string{"customer"}, RunAsUser: 12001,
		Architecture: "arm64", ImageReference: miniapp.ImagePrefix + "fixture-notes@sha256:" + strings.Repeat("b", 64), ArchiveSHA256: strings.Repeat("c", 64)}
	compiled := []string{}
	data, err := json.Marshal(miniapp.Catalog{Apps: []miniapp.App{app}, CompiledApplications: &compiled})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), miniapp.CatalogName)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	source := miniAppFixtureSource{"configuration": {{Path: path}}}
	core, err := resolveMiniApps(source, "arm64", false)
	if err != nil || len(core.Apps) != 0 || core.CompiledApplications == nil || len(*core.CompiledApplications) != 0 {
		t.Fatalf("core must preserve explicit compiled omission without requiring the app pack: %+v, %v", core, err)
	}
	if _, err := resolveMiniApps(source, "arm64", true); err == nil {
		t.Fatal("application profile accepted a missing app archive")
	}
	source["oci-images"] = []bundle.Entry{{ImageReference: app.ImageReference, Digest: "sha256:" + strings.Repeat("d", 64)}}
	if _, err := resolveMiniApps(source, "arm64", true); err == nil {
		t.Fatal("application profile accepted an incorrect archive pin")
	}
	image := images.Image{Name: app.ImageReference}
	if got := (Resolved{MiniApps: core}).FilterOCIImages([]images.Image{image}); len(got) != 0 {
		t.Fatal("core tried to preload an optional application image")
	}
	selected := Resolved{MiniApps: miniapp.Catalog{Apps: []miniapp.App{app}}}
	if got := selected.MiniAppComponents(); len(got) != 1 || got[0].ID != app.ID || got[0].RunAsUser != app.RunAsUser || got[0].ImageReference != app.ImageReference {
		t.Fatalf("install receipt does not reflect the signed app: %+v", got)
	}
	if got := selected.FilterOCIImages([]images.Image{image}); len(got) != 1 || got[0].Name != app.ImageReference {
		t.Fatal("selected app did not preserve the signed digest at preload")
	}
	if len((Resolved{MiniApps: core}).MiniAppDirs()) != 0 {
		t.Fatal("core tried to create directories for an unselected app")
	}
	dirs := selected.MiniAppDirs()
	if len(dirs) != 2 {
		t.Fatalf("incorrect app directories: %+v", dirs)
	}
	for i, want := range []struct {
		path string
		mode os.FileMode
	}{
		{"/data/zon/mini-apps/fixture-notes", 0o770 | os.ModeSetgid},
		{"/data/zon/logs/mini-app-fixture-notes", 0o755 | os.ModeSetgid},
	} {
		if got := dirs[i]; got.UID != 12001 || got.GID != 12001 || got.Path != want.path || got.Mode != want.mode {
			t.Errorf("incorrect app directory: %+v", got)
		}
	}
}
