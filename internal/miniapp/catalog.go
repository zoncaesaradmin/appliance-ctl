// Package miniapp validates reviewed application descriptors and their signed image binding.
package miniapp

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zoncaesaradmin/appliance-ctl/internal/images"
)

const CatalogName = "mini-apps.json"
const ImagePrefix = "registry.local/mini-app-"

type Catalog struct {
	Apps []App `json:"apps"`
}

type App struct {
	APIVersion     string   `json:"apiVersion" yaml:"apiVersion"`
	ID             string   `json:"id" yaml:"id"`
	Version        string   `json:"version" yaml:"version"`
	Title          string   `json:"title" yaml:"title"`
	Audiences      []string `json:"audiences" yaml:"audiences"`
	Storage        string   `json:"storage" yaml:"storage"`
	ReplicaSafe    bool     `json:"replicaSafe" yaml:"replicaSafe"`
	RunAsUser      int      `json:"runAsUser" yaml:"runAsUser"`
	Architecture   string   `json:"architecture" yaml:"-"`
	ImageReference string   `json:"imageReference" yaml:"imageReference"`
	ArchiveSHA256  string   `json:"archiveSha256" yaml:"-"`
}

type Image struct {
	Path, Reference, Digest string
}

var (
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	digestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func Load(path string) (Catalog, error) {
	if path == "" {
		return Catalog{}, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return Catalog{}, fmt.Errorf("mini-app catalog: %w", err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 256<<10))
	decoder.DisallowUnknownFields()
	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil || decoder.Decode(new(any)) != io.EOF || catalog.Apps == nil {
		return Catalog{}, fmt.Errorf("mini-app catalog: invalid document")
	}
	ids := map[string]bool{}
	uids := map[int]bool{}
	for _, app := range catalog.Apps {
		prefix := ImagePrefix + app.ID + "@sha256:"
		if app.APIVersion != "zon.app/v1" || !validID(app.ID) || ids[app.ID] || uids[app.RunAsUser] ||
			app.RunAsUser < 12000 || app.RunAsUser > 12999 || !versionPattern.MatchString(app.Version) ||
			!app.validStorage() || !validTitle(app.Title) || !validAudiences(app.Audiences) || (app.Architecture != "arm64" && app.Architecture != "amd64") ||
			!strings.HasPrefix(app.ImageReference, prefix) || !digestPattern.MatchString(strings.TrimPrefix(app.ImageReference, prefix)) ||
			!digestPattern.MatchString(app.ArchiveSHA256) {
			return Catalog{}, fmt.Errorf("mini-app catalog: invalid or duplicate app %q", app.ID)
		}
		ids[app.ID] = true
		uids[app.RunAsUser] = true
	}
	return catalog, nil
}

func (a App) validStorage() bool {
	return a.ReplicaSafe && (a.Storage == "stateless" || a.Storage == "postgres")
}

// DatabaseName is the isolated logical database and login for this app.
func (a App) DatabaseName() string {
	return "zonapp_" + strings.ReplaceAll(a.ID, "-", "_")
}

func (a App) DatabaseSecretName() string {
	return "mini-app-" + a.ID + "-database-connection"
}

func validID(id string) bool { return len(id) >= 2 && len(id) <= 40 && idPattern.MatchString(id) }

func validTitle(title string) bool {
	return title != "" && strings.TrimSpace(title) == title && utf8.RuneCountInString(title) <= 60 && strings.IndexFunc(title, unicode.IsControl) < 0
}

func validAudiences(audiences []string) bool {
	seen := map[string]bool{}
	for _, audience := range audiences {
		if (audience != "customer" && audience != "provider") || seen[audience] {
			return false
		}
		seen[audience] = true
	}
	return len(seen) != 0
}

// ValidateImages matches every descriptor to one archive and verifies the
// manifest reference. The caller decides whether its profile uses this pack.
func (c Catalog) ValidateImages(arch string, source []Image) error {
	byRef := map[string]Image{}
	for _, image := range source {
		if !strings.HasPrefix(image.Reference, ImagePrefix) {
			continue
		}
		if _, exists := byRef[image.Reference]; exists {
			return fmt.Errorf("mini-app catalog: duplicate image %q", image.Reference)
		}
		byRef[image.Reference] = image
	}
	for _, app := range c.Apps {
		if arch != "" && app.Architecture != arch {
			return fmt.Errorf("mini-app catalog: %q targets %s, want %s", app.ID, app.Architecture, arch)
		}
		image, exists := byRef[app.ImageReference]
		if !exists || strings.TrimPrefix(image.Digest, "sha256:") != app.ArchiveSHA256 {
			return fmt.Errorf("mini-app catalog: missing or mismatched archive for %q", app.ID)
		}
		info, ok, err := images.ReadOCIArchiveInfo(image.Path)
		if err != nil || !ok || info.AnnotationRef != ImagePrefix+app.ID+":bundled" || image.Reference != ImagePrefix+app.ID+"@"+info.ManifestDigest {
			return fmt.Errorf("mini-app catalog: invalid OCI archive reference for %q", app.ID)
		}
		delete(byRef, app.ImageReference)
	}
	if len(byRef) != 0 {
		return fmt.Errorf("mini-app catalog: unregistered mini-app image")
	}
	return nil
}
