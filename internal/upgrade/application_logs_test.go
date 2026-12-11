package upgrade_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/install"
)

// Exercise the log-directory stage with verified fixture inputs while injecting
// the resolved service gates; no real host, database or cluster is touched.
type applicationLoggingSource struct{ install.Source }

func (s applicationLoggingSource) Resolve(ctx context.Context, profile string) (install.Resolved, []evidence.Check, error) {
	r, checks, err := s.Source.Resolve(ctx, profile)
	r.CommerceEnabled = false // provider management can deploy the offering foundation without commerce
	r.ProviderManagementEnabled = true
	return r, checks, err
}
func TestUpgradeProviderOnlyApplicationLogsPreparedBeforeWorkloadDeployment(t *testing.T) {
	env := setupEnvironment(t, "2.3.0", "v1.30.0+k3s1", "2.3.0", "core")
	dir, pub := buildBundle(t, bundleSpec{bundleVersion: "2.4.0", k3sVersion: "v1.30.4+k3s1", chartVersion: "2.4.0", supportedSources: []string{"2.3.0"}})
	opts := env.options("2.4.0")
	fake := &fakeK3s{}
	fcli := &fakeCLI{}
	orch := newUpgradeOrchestrator(fake, fcli)
	stop := errors.New("stop before workload deployment")
	prepared := map[string]bool{}
	orch.EnsureOwnedDir = func(path string, uid, gid int, mode os.FileMode) error {
		for _, dir := range hostdirs.ApplicationLogDirs(true, true) {
			if dir.Path == path {
				if uid != dir.UID || gid != dir.GID || mode != dir.Mode {
					t.Fatalf("incorrect log ownership: %s %d:%d %v", path, uid, gid, mode)
				}
				prepared[path] = true
			}
		}
		if path == hostdirs.ProviderSvcLogDir {
			return stop
		}
		return nil
	}
	source := applicationLoggingSource{install.OfflineSource{BundleDir: dir, PublicKey: &pub}}
	_, checks, err := orch.Upgrade(context.Background(), source, opts)
	if err == nil || !strings.Contains(err.Error(), stop.Error()) {
		t.Fatalf("expected controlled stop at log prep, got %v", err)
	}
	if !prepared[hostdirs.OfferingSvcLogDir] || !prepared[hostdirs.ProviderSvcLogDir] {
		t.Fatalf("missing log preparation: %v", prepared)
	}
	found := false
	for _, check := range checks {
		if check.ID == "offering-svc-log-directory-owned" && check.Status == evidence.StatusPass {
			found = true
		}
	}
	if !found {
		t.Fatal("missing service ownership evidence")
	}
	for _, call := range fcli.calls {
		if strings.Contains(call, "upgrade --install appliance-ace-apps ") {
			t.Fatal("application workloads deployed before log ownership")
		}
	}
}
