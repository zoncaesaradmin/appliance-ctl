package hostdirs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
)

func TestApplicationLogDirs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name               string
		offering, provider bool
		want               []string
	}{
		{"neither", false, false, nil}, {"offering", true, false, []string{hostdirs.OfferingSvcLogDir}}, {"provider", false, true, []string{hostdirs.ProviderSvcLogDir}}, {"both", true, true, []string{hostdirs.OfferingSvcLogDir, hostdirs.ProviderSvcLogDir}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dirs := hostdirs.ApplicationLogDirs(tt.offering, tt.provider)
			if len(dirs) != len(tt.want) {
				t.Fatalf("dirs=%v", dirs)
			}
			for i, dir := range dirs {
				uid := 10014
				if dir.Path == hostdirs.ProviderSvcLogDir {
					uid = 10017
				}
				if dir.Path != tt.want[i] || dir.UID != uid || dir.GID != uid || dir.Mode != os.ModeSetgid|0755 || dir.CheckID == "" {
					t.Fatalf("invalid log contract: %+v", dir)
				}
			}
		})
	}
}

func TestApplicationLogPreparationPreservesExistingContent(t *testing.T) {
	t.Parallel()
	for _, dir := range hostdirs.ApplicationLogDirs(true, true) {
		t.Run(filepath.Base(dir.Path), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), filepath.Base(dir.Path))
			chown := func(got string, uid, gid int) error {
				if got != path || uid != dir.UID || gid != dir.GID {
					t.Fatalf("ownership=%s %d:%d", got, uid, gid)
				}
				return nil
			}
			if err := hostdirs.EnsureOwnedDir(path, dir.UID, dir.GID, dir.Mode, chown); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(path, "application.log")
			if err := os.WriteFile(log, []byte("retained history"), 0644); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if err := hostdirs.EnsureOwnedDir(path, dir.UID, dir.GID, dir.Mode, chown); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(log)
			if err != nil || string(data) != "retained history" {
				t.Fatalf("history changed: %q %v", data, err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0755 || info.Mode()&os.ModeSetgid == 0 {
				t.Fatalf("mode=%v", info.Mode())
			}
		})
	}
}
