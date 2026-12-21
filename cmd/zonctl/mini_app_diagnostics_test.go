package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func TestMiniAppChecksUseInstalledSelection(t *testing.T) {
	app := state.MiniAppComponent{ID: "pilot-notes", RunAsUser: 12001, ImageReference: "registry.local/mini-app-pilot-notes@sha256:" + strings.Repeat("a", 64)}
	for _, tt := range []struct {
		name, failedCheck string
	}{
		{"ready", ""},
		{"missing deployment", "workload"},
		{"stale generation", "workload"},
		{"replica unavailable", "workload"},
		{"wrong image", "workload"},
		{"missing ingress", "ingress"},
		{"claim unbound", "storage-claim"},
		{"data ownership", "data-directory-owned"},
		{"log symlink", "log-directory-owned"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(_ context.Context, cmd string, args ...string) (string, error) {
				if cmd != "kubectl" || !strings.Contains(strings.Join(args, " "), "--namespace ace-apps-mini get") {
					t.Fatalf("unexpected command %s %v", cmd, args)
				}
				switch args[5] {
				case "ingressroute.traefik.io":
					if tt.name == "missing ingress" {
						return "", errors.New("missing")
					}
					return "ingressroute.traefik.io/mini-app-pilot-notes", nil
				case "pvc":
					if tt.name == "claim unbound" {
						return "Pending", nil
					}
					return "Bound", nil
				case "deployment":
					if args[6] != app.ID {
						t.Fatalf("diagnostics must use the renamed deployment: %v", args)
					}
					if tt.name == "missing deployment" {
						return "", errors.New("missing")
					}
					generation, available, image := 2, 1, app.ImageReference
					switch tt.name {
					case "stale generation":
						generation = 1
					case "replica unavailable":
						available = 0
					case "wrong image":
						image = "registry.local/mini-app-pilot-notes:bundled"
					}
					return fmt.Sprintf(`{"metadata":{"generation":2},"spec":{"template":{"spec":{"containers":[{"name":"app","image":%q}]}}},"status":{"observedGeneration":%d,"availableReplicas":%d,"updatedReplicas":1}}`, image, generation, available), nil
				default:
					t.Fatalf("unexpected resource %v", args)
					return "", nil
				}
			}
			stat := func(path string) (os.FileInfo, error) {
				info := applicationLogFileInfo{uid: 12001, gid: 12001}
				switch path {
				case "/data/zon/mini-apps/pilot-notes":
					info.mode = os.ModeDir | os.ModeSetgid | 0o770
					if tt.name == "data ownership" {
						info.uid = 0
					}
				case "/data/zon/logs/mini-app-pilot-notes":
					info.mode = os.ModeDir | os.ModeSetgid | 0o755
					if tt.name == "log symlink" {
						info.mode = os.ModeSymlink | 0o755
					}
				default:
					t.Fatalf("unexpected directory %s", path)
				}
				return info, nil
			}
			checks := miniAppChecks(context.Background(), run, "config", []state.MiniAppComponent{app}, stat)
			if len(checks) != 5 {
				t.Fatalf("expected five installed checks: %+v", checks)
			}
			for _, check := range checks {
				want := evidence.StatusPass
				if check.ID == "mini-app-"+app.ID+"-"+tt.failedCheck {
					want = evidence.StatusFail
				}
				if check.Status != want {
					t.Errorf("%s: got %s, want %s", check.ID, check.Status, want)
				}
			}
		})
	}
}

func TestMiniAppChecksSkipApplianceWithoutStandaloneApps(t *testing.T) {
	if got := miniAppChecks(context.Background(), nil, "", nil, nil); len(got) != 0 {
		t.Fatalf("unexpected mini-app checks: %+v", got)
	}
}
