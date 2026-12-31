package install

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"strings"
)

// Use the product's exact verified control-plane image, already preloaded on
// every enrolled server by the normal coordinated release.
func SignedControlPlaneImage(resolved Resolved, valuesPath string) (string, error) {
	data, err := os.ReadFile(valuesPath)
	if err != nil {
		return "", err
	}
	var values struct {
		Image struct{ Repository, Tag, Digest string }
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", err
	}
	ref := values.Image.Repository + ":" + values.Image.Tag
	if values.Image.Digest != "" {
		ref = values.Image.Repository + "@" + values.Image.Digest
	}
	for _, image := range resolved.OCIImages {
		if image.Name == ref || (values.Image.Tag == "" && values.Image.Digest == "" && strings.HasPrefix(image.Name, values.Image.Repository+":")) {
			return image.Name, nil
		}
	}
	return "", fmt.Errorf("control-plane image is not selected from verified signed OCI inputs")
}
