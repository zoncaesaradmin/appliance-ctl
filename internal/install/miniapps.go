package install

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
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

func (r Resolved) miniAppDirs() []hostdirs.OwnedDir {
	dirs := make([]hostdirs.OwnedDir, 0, 2*len(r.MiniApps.Apps))
	for _, app := range r.MiniApps.Apps {
		name := "mini-app-" + app.ID
		dirs = append(dirs,
			hostdirs.OwnedDir{
				CheckID: name + "-data-directory-owned", Path: filepath.Join(hostdirs.MiniAppsDataDir, app.ID),
				UID: app.RunAsUser, GID: app.RunAsUser, Mode: 0o770 | os.ModeSetgid,
			},
			hostdirs.OwnedDir{
				CheckID: name + "-log-directory-owned", Path: "/data/zon/logs/" + name,
				UID: app.RunAsUser, GID: app.RunAsUser, Mode: hostdirs.ServiceLogDirMode,
			},
		)
	}
	return dirs
}
