package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

type applicationLogFileInfo struct {
	uid, gid uint32
	mode     os.FileMode
}

func (i applicationLogFileInfo) Name() string       { return "service" }
func (i applicationLogFileInfo) Size() int64        { return 0 }
func (i applicationLogFileInfo) Mode() os.FileMode  { return i.mode }
func (i applicationLogFileInfo) ModTime() time.Time { return time.Time{} }
func (i applicationLogFileInfo) IsDir() bool        { return i.mode&os.ModeDir != 0 }
func (i applicationLogFileInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid, Gid: i.gid} }

func TestApplicationLogChecks(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                      string
		uid                       uint32
		mode                      os.FileMode
		missing, inventoryFailure bool
		want                      evidence.Status
	}{
		{"prepared", 10014, os.ModeDir | os.ModeSetgid | 0755, false, false, evidence.StatusPass},
		{"wrong owner", 0, os.ModeDir | os.ModeSetgid | 0755, false, false, evidence.StatusFail},
		{"not writable by service", 10014, os.ModeDir | os.ModeSetgid | 0555, false, false, evidence.StatusFail},
		{"private logs unreadable", 10014, os.ModeDir | os.ModeSetgid | 0700, false, false, evidence.StatusFail},
		{"missing setgid", 10014, os.ModeDir | 0755, false, false, evidence.StatusFail},
		{"missing directory", 10014, os.ModeDir | os.ModeSetgid | 0755, true, false, evidence.StatusFail},
		{"inventory unavailable", 10014, os.ModeDir | os.ModeSetgid | 0755, false, true, evidence.StatusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(_ context.Context, name string, args ...string) (string, error) {
				want := []string{"--kubeconfig", "test-kubeconfig", "get", "deployments", "--namespace", productconfig.ControlPlaneAppsNamespace, "-o", "json"}
				if name != "kubectl" || !slices.Equal(args, want) {
					t.Fatalf("unexpected inventory command: %s %v", name, args)
				}
				if tt.inventoryFailure {
					return "", errors.New("failed")
				}
				return `{"items":[{"metadata":{"name":"offering-svc"}}]}`, nil
			}
			stat := func(path string) (os.FileInfo, error) {
				if path != "/data/zon/logs/offering-svc" {
					t.Fatalf("unexpected stat %s", path)
				}
				if tt.missing {
					return nil, os.ErrNotExist
				}
				return applicationLogFileInfo{tt.uid, 10014, tt.mode}, nil
			}
			checks := applicationLogChecks(context.Background(), run, "test-kubeconfig", stat)
			if len(checks) != 1 || checks[0].Status != tt.want {
				t.Fatalf("checks=%+v", checks)
			}
		})
	}
}
func TestApplicationLogChecksSkipUndeployedServices(t *testing.T) {
	checks := applicationLogChecks(context.Background(), func(context.Context, string, ...string) (string, error) {
		return `{"kind":"List","items":[{"metadata":{"name":"automation-runtime"}},{"metadata":{"name":"ui-server"}}]}`, nil
	}, "test-kubeconfig", func(string) (os.FileInfo, error) {
		t.Fatal("must not inspect undeployed service logs")
		return nil, nil
	})
	if len(checks) != 0 {
		t.Fatalf("unexpected checks: %v", checks)
	}
}
