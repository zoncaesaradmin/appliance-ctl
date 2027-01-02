package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
	"github.com/zoncaesaradmin/appliance-ctl/internal/miniapp"
	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func TestMiniAppChecksUseInstalledSelection(t *testing.T) {
	app := state.MiniAppComponent{ID: "pilot-notes", RunAsUser: 12001, Storage: "stateless", ReplicaSafe: true, ImageReference: "registry.local/mini-app-pilot-notes@sha256:" + strings.Repeat("a", 64)}
	for _, tt := range []struct {
		name, failedCheck string
	}{
		{"ready", ""},
		{"missing deployment", "workload"},
		{"stale generation", "workload"},
		{"replica unavailable", "workload"},
		{"wrong image", "workload"},
		{"missing ingress", "ingress"},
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
					return fmt.Sprintf(`{"metadata":{"generation":2},"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":%q}]}}},"status":{"observedGeneration":%d,"availableReplicas":%d,"updatedReplicas":1}}`, image, generation, available), nil
				default:
					t.Fatalf("unexpected resource %v", args)
					return "", nil
				}
			}
			stat := func(path string) (os.FileInfo, error) {
				info := applicationLogFileInfo{uid: 12001, gid: 12001}
				switch path {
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
			checks := miniAppChecks(context.Background(), run, "config", []state.MiniAppComponent{app}, 1, stat)
			if len(checks) != 3 {
				t.Fatalf("expected three installed checks: %+v", checks)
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
	if got := miniAppChecks(context.Background(), nil, "", nil, 1, nil); len(got) != 0 {
		t.Fatalf("unexpected mini-app checks: %+v", got)
	}
}

func TestManagedMiniAppDiagnostics(t *testing.T) {
	app := state.MiniAppComponent{ID: "bills", RunAsUser: 12003, ImageReference: "registry.local/mini-app-bills@sha256:" + strings.Repeat("a", 64), Storage: "postgres", ReplicaSafe: true}
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		switch args[5] {
		case "deployment":
			return fmt.Sprintf(`{"metadata":{"generation":2},"spec":{"replicas":2,"template":{"spec":{"containers":[{"name":"app","image":%q,"env":[{"name":"ZONAPP_DATABASE_DSN","valueFrom":{"secretKeyRef":{"name":"mini-app-bills-database-connection","key":"dsn"}}}]}]}}},"status":{"observedGeneration":2,"availableReplicas":2,"updatedReplicas":2}}`, app.ImageReference), nil
		case "ingressroute.traefik.io", "secret":
			return "present", nil
		default:
			t.Fatalf("managed app must not require its old PVC: %v", args)
			return "", nil
		}
	}
	stat := func(path string) (os.FileInfo, error) {
		if path != "/data/zon/logs/mini-app-bills" {
			t.Fatalf("managed app does not require local data: %s", path)
		}
		return applicationLogFileInfo{uid: 12003, gid: 12003, mode: os.ModeDir | os.ModeSetgid | 0755}, nil
	}
	checks := miniAppChecks(context.Background(), run, "fixture", []state.MiniAppComponent{app}, 2, stat)
	if len(checks) != 4 {
		t.Fatalf("unexpected managed app checks: %+v", checks)
	}
	for _, check := range checks {
		if check.Status != evidence.StatusPass {
			t.Fatalf("managed app check failed: %+v", check)
		}
	}
}

func TestPortableCatalogIncludesStorageContract(t *testing.T) {
	selected := miniapp.App{ID: "bills", RunAsUser: 12003, Storage: "postgres", ReplicaSafe: true}
	resolved := install.Resolved{MiniApps: miniapp.Catalog{Apps: []miniapp.App{selected}}}
	installed := &state.InstalledState{Components: state.Components{MiniApps: resolved.MiniAppComponents()}}
	if err := validatePortableCatalog(installed, resolved, recoveryset.RuntimeState{}); err != nil {
		t.Fatal(err)
	}
	installed.Components.MiniApps[0].Storage = "local"
	if err := validatePortableCatalog(installed, resolved, recoveryset.RuntimeState{}); err == nil {
		t.Fatal("recovery must reject a different storage contract")
	}
}
