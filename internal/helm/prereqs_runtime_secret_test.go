package helm_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/helm"
)

func TestEnsureSecretFromFileUpdatesStaleRuntimeSecret(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/runtime.json"
	runtime := []byte(`{"customer_whatsapp":{"channels":[]},"provider_whatsapp":{"channels":[]}}`)
	if err := os.WriteFile(path, runtime, 0o600); err != nil {
		t.Fatal(err)
	}
	old := base64.StdEncoding.EncodeToString([]byte(`{"customer_whatsapp":{"channels":[]}}`))
	payload, _ := json.Marshal(map[string]any{"data": map[string]string{"runtime.json": old}})
	var applied []byte
	run := func(_ context.Context, name string, args ...string) (string, error) {
		call := name + " " + strings.Join(args, " ")
		switch {
		case strings.Contains(call, "get secret channel-integration-runtime"):
			return string(payload), nil
		case name == "kubectl" && contains(args, "apply"):
			for i, arg := range args {
				if arg == "-f" && i+1 < len(args) {
					var err error
					applied, err = os.ReadFile(args[i+1])
					return "", err
				}
			}
			return "", fmt.Errorf("missing apply manifest")
		default:
			return "", fmt.Errorf("unexpected call: %s", call)
		}
	}
	prepared, err := helm.EnsureSecretFromFile(context.Background(), run, "/kubeconfig", "ace-apps", "channel-integration-runtime", "runtime.json", path)
	if err != nil {
		t.Fatal(err)
	}
	if !prepared.Changed {
		t.Fatal("stale runtime Secret update must report Changed")
	}
	var manifest struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(applied, &manifest); err != nil {
		t.Fatal(err)
	}
	want := base64.StdEncoding.EncodeToString(runtime)
	if manifest.Data["runtime.json"] != want {
		t.Fatalf("updated runtime Secret data = %q, want %q", manifest.Data["runtime.json"], want)
	}
	if err := prepared.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(applied, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Data["runtime.json"] != old {
		t.Fatalf("rollback runtime Secret data = %q, want %q", manifest.Data["runtime.json"], old)
	}
}
