package install

import (
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
	"github.com/zoncaesaradmin/appliance-ctl/internal/state"
)

func TestPortableRecoveryJournalPreventsReplayingDataAfterWritersStart(t *testing.T) {
	opts := Options{InstalledStatePath: filepath.Join(t.TempDir(), "installed-state.json"), NodeName: "fresh-node", BootstrapMode: BootstrapRestoreRecoverySet, BootstrapRecoverySetID: "set-a", BootstrapRuntimeDigest: "digest-a", BootstrapRuntimeRoot: t.TempDir(), BootstrapRuntimeState: &recoveryset.RuntimeState{SetID: "set-a"}}
	j, err := beginPortableRecovery(opts, nil)
	if err != nil || j.Ready {
		t.Fatalf("initial recovery: %v", err)
	}
	if err := completePortableRecovery(opts, j); err != nil {
		t.Fatal(err)
	}
	j, err = beginPortableRecovery(opts, nil)
	if err != nil || !j.Ready {
		t.Fatal("retry must preserve committed recovery data")
	}
	other := opts
	other.BootstrapRuntimeDigest = "different"
	if _, err := beginPortableRecovery(other, nil); err == nil {
		t.Fatal("different backup accepted in interrupted recovery")
	}
	other = opts
	other.BootstrapRuntimeState = nil
	if _, err := beginPortableRecovery(other, nil); err == nil {
		t.Fatal("ordinary fresh install accepted while recovery pending")
	}
	opts.BootstrapRuntimeState.ApplianceInstanceID = "source-id"
	installed := &state.InstalledState{ApplianceInstanceID: "source-id"}
	if err := verifyPortableCompletion(opts, installed, "fresh-node"); err != nil {
		t.Fatal(err)
	}
	if err := verifyPortableCompletion(opts, installed, "fresh-node"); err != nil {
		t.Fatal("same completed recovery retry failed", err)
	}
	other = opts
	other.BootstrapRecoverySetID = "different"
	if err := verifyPortableCompletion(other, installed, "fresh-node"); err == nil {
		t.Fatal("different recovery set accepted for installed appliance")
	}
	other = opts
	other.BootstrapRuntimeState = nil
	if _, err := beginPortableRecovery(other, installed); err != nil {
		t.Fatal("normal lifecycle blocked after recovery", err)
	}
}
