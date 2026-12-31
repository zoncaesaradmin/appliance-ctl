package install

import (
	"fmt"
	"path/filepath"

	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func resolveMiniApps(source entrySource, arch string, enabled bool) (miniapp.Catalog, error) {
	var path string
	for _, entry := range source.Entries("configuration") {
		if filepath.Base(entry.Path) != miniapp.CatalogName {
			continue
		}
		if path != "" {
			return miniapp.Catalog{}, fmt.Errorf("duplicate signed mini-app catalog")
		}
		path = entry.Path
	}
	catalog, err := miniapp.Load(path)
	if err != nil {
		return miniapp.Catalog{}, err
	}
	if !enabled {
		catalog.Apps = nil // core profiles install without the app-stack pack
		return catalog, nil
	}
	var archiveImages []miniapp.Image
	for _, entry := range source.Entries("oci-images") {
		archiveImages = append(archiveImages, miniapp.Image{Path: entry.Path, Reference: entry.ImageReference, Digest: entry.Digest})
	}
	if err := catalog.ValidateImages(arch, archiveImages); err != nil {
		return miniapp.Catalog{}, err
	}
	return catalog, nil
}

func (r Resolved) includesMiniAppImage(ref string) bool {
	for _, app := range r.MiniApps.Apps {
		if app.ImageReference == ref {
			return true
		}
	}
	return false
}

// MiniAppLogDirs lists host log directories for the selected apps.
func (r Resolved) MiniAppLogDirs() []hostdirs.OwnedDir {
	dirs := make([]hostdirs.OwnedDir, 0, len(r.MiniApps.Apps))
	for _, app := range r.MiniApps.Apps {
		dirs = append(dirs, hostdirs.MiniAppLogDir(app.ID, app.RunAsUser))
	}
	return dirs
}

// MiniAppComponents records the app selection used for installed verification.
func (r Resolved) MiniAppComponents() []state.MiniAppComponent {
	apps := make([]state.MiniAppComponent, 0, len(r.MiniApps.Apps))
	for _, app := range r.MiniApps.Apps {
		apps = append(apps, state.MiniAppComponent{ID: app.ID, ImageReference: app.ImageReference, RunAsUser: app.RunAsUser, Storage: app.Storage, ReplicaSafe: app.ReplicaSafe})
	}
	return apps
}
