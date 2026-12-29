package install

import (
	"fmt"
	"path/filepath"
	"strings"
)

func isCNPGImageReference(ref string) bool {
	return strings.HasPrefix(ref, "registry.local/cnpg-operator@") || strings.HasPrefix(ref, "registry.local/cnpg-postgis@")
}

func resolveCNPGArtifacts(source entrySource) (chart, operator, postgres string, err error) {
	for _, entry := range source.Entries("chart") {
		if strings.HasPrefix(filepath.Base(entry.Path), "cloudnative-pg-") {
			if chart != "" {
				return "", "", "", fmt.Errorf("bundle has multiple CNPG operator charts")
			}
			chart = entry.Path
		}
	}
	operator, err = optionalUniqueImageReference(source, func(ref string) bool {
		return strings.HasPrefix(ref, "registry.local/cnpg-operator@sha256:")
	}, "cnpg-operator")
	if err != nil {
		return "", "", "", err
	}
	postgres, err = optionalUniqueImageReference(source, func(ref string) bool {
		return strings.HasPrefix(ref, "registry.local/cnpg-postgis@sha256:")
	}, "cnpg-postgis")
	if err != nil {
		return "", "", "", err
	}
	if chart != "" || operator != "" || postgres != "" {
		if chart == "" || operator == "" || postgres == "" {
			return "", "", "", fmt.Errorf("bundle must include the CNPG operator chart and both digest-pinned images together")
		}
	}
	return
}
