package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/recoveryset"
)

type fakeFenceAPI struct {
	resource      *backupFenceResource
	version       int
	ownerReady    bool
	failResume    bool
	deploymentUID string
	replicas      int
}

func (f *fakeFenceAPI) run(_ context.Context, _ string, args ...string) (string, error) {
	command := strings.Join(args, " ")
	switch {
	case strings.Contains(command, "get configmap "+backupFenceName):
		if f.resource == nil {
			return "", nil
		}
		out, _ := json.Marshal(f.resource)
		return string(out), nil
	case strings.Contains(command, "get node owner"):
		return fmt.Sprintf(`{"metadata":{"uid":"owner-uid"},"status":{"conditions":[{"type":"Ready","status":%q}]}}`, map[bool]string{true: "True", false: "False"}[f.ownerReady]), nil
	case strings.Contains(command, "get node survivor"):
		return `{"metadata":{"uid":"survivor-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`, nil
	case strings.Contains(command, "get node other"):
		return `{"metadata":{"uid":"other-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`, nil
	case strings.Contains(command, "get deployment api"):
		return fmt.Sprintf(`{"metadata":{"uid":%q,"resourceVersion":"5"},"spec":{"replicas":%d}}`, f.deploymentUID, f.replicas), nil
	case strings.Contains(command, "scale deployment api"):
		if !strings.Contains(command, "--resource-version=5") || !strings.Contains(command, "--current-replicas="+strconv.Itoa(f.replicas)) {
			return "", errors.New("missing scale preconditions")
		}
		if f.failResume {
			return "", errors.New("simulated lost coordinator during resume")
		}
		f.replicas = 2
		return "scaled", nil
	default:
		return "", fmt.Errorf("unexpected Kubernetes call %s", command)
	}
}

func (f *fakeFenceAPI) input(_ context.Context, body []byte, _ string, args ...string) (string, error) {
	var next backupFenceResource
	if err := json.Unmarshal(body, &next); err != nil {
		return "", err
	}
	command := strings.Join(args, " ")
	if strings.Contains(command, "create -f -") {
		if f.resource != nil {
			return "", errors.New("already exists")
		}
		next.Metadata.UID = "configmap-uid"
	} else if strings.Contains(command, "replace -f -") {
		if f.resource == nil || next.Metadata.UID != f.resource.Metadata.UID || next.Metadata.ResourceVersion != f.resource.Metadata.ResourceVersion {
			return "", errors.New("resourceVersion conflict")
		}
	} else {
		return "", errors.New("unexpected write")
	}
	f.version++
	next.Metadata.ResourceVersion = strconv.Itoa(f.version)
	f.resource = &next
	return "configmap/" + backupFenceName, nil
}

func TestSharedBackupFenceRecoveryRequiresExactOwnerAndSerializesSurvivors(t *testing.T) {
	ctx := context.Background()
	api := &fakeFenceAPI{ownerReady: true, deploymentUID: "app-uid", replicas: 0}
	store := backupFenceStore{run: api.run, input: api.input, kubeconfig: "fixture"}
	owner := backupFenceIdentity{"cluster", "inventory", "owner", "owner-uid"}
	survivor := backupFenceIdentity{"cluster", "inventory", "survivor", "survivor-uid"}
	other := backupFenceIdentity{"cluster", "inventory", "other", "other-uid"}
	scales := []recoveryset.DeploymentScale{{Namespace: "ace-apps", Name: "api", UID: "app-uid", Replicas: 2}}
	path := filepath.Join(t.TempDir(), "ha-backup.json")
	first, err := store.claim(ctx, owner, scales)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.claim(ctx, survivor, scales); err == nil {
		t.Fatal("concurrent backup admitted")
	}
	confirm := "fenced-backup-owner:" + first.OwnerID
	if err := recoverSharedBackup(ctx, store, survivor, confirm, path, false); err == nil {
		t.Fatal("ready original coordinator was overtaken")
	}
	api.ownerReady = false
	if err := recoverSharedBackup(ctx, store, survivor, "wrong", path, false); err == nil {
		t.Fatal("incorrect confirmation admitted")
	}
	if err := recoverSharedBackup(ctx, store, survivor, confirm, path, true); err != nil || api.replicas != 0 || api.version != 1 {
		t.Fatalf("dry run mutated fence: %v", err)
	}
	api.failResume = true
	if err := recoverSharedBackup(ctx, store, survivor, confirm, path, false); err == nil {
		t.Fatal("interrupted resume was accepted")
	}
	_, current, err := store.read(ctx)
	if err != nil || current.Phase != "recovering" || current.RecoveryNode != survivor.Node {
		t.Fatalf("recovery ownership missing: %#v %v", current, err)
	}
	if err := recoverSharedBackup(ctx, store, other, confirm, path, false); err == nil {
		t.Fatal("second survivor overtook recovery")
	}
	if err := resumeSharedBackup(ctx, store, first, path); err == nil {
		t.Fatal("old coordinator resumed writers")
	}
	api.failResume = false
	api.deploymentUID = "different-pod-controller"
	if err := recoverSharedBackup(ctx, store, survivor, confirm, path, false); err == nil {
		t.Fatal("replacement deployment accepted for old replica receipt")
	}
	api.deploymentUID = "app-uid"
	if err := recoverSharedBackup(ctx, store, survivor, confirm, path, false); err != nil {
		t.Fatal(err)
	}
	_, current, err = store.read(ctx)
	if err != nil || current.Phase != "released" || api.replicas != 2 {
		t.Fatalf("exact replicas not recovered: %#v %v", current, err)
	}
	second, err := store.claim(ctx, survivor, scales)
	if err != nil || second.OwnerID == first.OwnerID {
		t.Fatalf("new backup did not get unique ownership: %v", err)
	}
	if err := resumeSharedBackup(ctx, store, first, path); err == nil {
		t.Fatal("released journal replayed during new backup")
	}
	if err := store.transition(ctx, second.OwnerID, "quiescing", "cutover", "recovery-set-id"); err != nil {
		t.Fatal(err)
	}
	if err := recoverSharedBackup(ctx, store, other, "fenced-backup-owner:"+second.OwnerID, path, false); err == nil {
		t.Fatal("planned cutover released by ordinary recovery")
	}
}

func TestSharedBackupFenceCommandEnvelope(t *testing.T) {
	out, code := captureStdout(t, func() int { return run([]string{"backup-fence-recover", "--output", "json", "--dry-run"}) })
	if code != 2 || !json.Valid([]byte(out)) || !strings.Contains(out, `"command":"backup-fence-recover"`) {
		t.Fatalf("unexpected command result: %s (exit %d)", out, code)
	}
}
