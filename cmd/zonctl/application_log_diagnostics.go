package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

// Observe deployed services rather than guessing capabilities from profile
// names. This is read-only and contributes the same checks to status, verify,
// and support diagnostics. Runtime log contents are never collected here.
func applicationLogChecks(ctx context.Context, run cli.Runner, kubeconfig string, stat func(string) (os.FileInfo, error)) []evidence.Check {
	now := time.Now().UTC()
	failure := func(message string) []evidence.Check {
		return []evidence.Check{{ID: "application-log-workloads", Category: "storage", Status: evidence.StatusFail, Message: message, Timestamp: now, Idempotent: true, SecretsRedacted: true}}
	}
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "deployments", "--namespace", productconfig.ControlPlaneAppsNamespace, "-o", "json")
	if err != nil {
		return failure("could not identify application services for log ownership checks")
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return failure("invalid application service inventory for log ownership checks")
	}
	offering, provider := false, false
	for _, item := range list.Items {
		switch item.Metadata.Name {
		case "offering-svc":
			offering = true
		case "provider-svc":
			provider = true
		}
	}
	var checks []evidence.Check
	for _, dir := range hostdirs.ApplicationLogDirs(offering, provider) {
		check := evidence.Check{ID: dir.CheckID, Category: "storage", Status: evidence.StatusPass, Message: fmt.Sprintf("%s owned by %d:%d mode 2755; service-owner writable and host-user readable", dir.Path, dir.UID, dir.GID), Timestamp: now, Idempotent: true, SecretsRedacted: true}
		info, err := stat(dir.Path)
		if err != nil {
			check.Status = evidence.StatusFail
			check.Message = dir.Path + " is missing or cannot be inspected"
		} else {
			if !matchesOwnedDir(info, dir) {
				check.Status = evidence.StatusFail
				check.Message = fmt.Sprintf("%s must be owned by %d:%d mode 2755 for service writes and host inspection", dir.Path, dir.UID, dir.GID)
			}
		}
		checks = append(checks, check)
	}
	return checks
}

func matchesOwnedDir(info os.FileInfo, dir hostdirs.OwnedDir) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && int(owner.Uid) == dir.UID && int(owner.Gid) == dir.GID &&
		info.Mode()&(os.ModePerm|os.ModeSetgid) == dir.Mode
}
