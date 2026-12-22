package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/cli"
	"github.com/zoncaesaradmin/appliance-ctl/internal/evidence"
	"github.com/zoncaesaradmin/appliance-ctl/internal/hostdirs"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

func geoSnapshotChecks(ctx context.Context, run cli.Runner, kubeconfig string, stat func(string) (os.FileInfo, error)) []evidence.Check {
	now := time.Now().UTC()
	failure := func(message string) []evidence.Check {
		return []evidence.Check{{ID: "geo-snapshot-workloads", Category: "storage", Status: evidence.StatusFail, Message: message, Timestamp: now, Idempotent: true, SecretsRedacted: true}}
	}
	output, err := run(ctx, "kubectl", "--kubeconfig", kubeconfig, "get", "deployments", "--namespace", productconfig.GeoNamespace, "-o", "json")
	if err != nil {
		return failure("could not identify Geo services for snapshot directory checks")
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return failure("invalid Geo service inventory for snapshot directory checks")
	}
	deployed := false
	for _, item := range list.Items {
		if item.Metadata.Name == "geo-data-api" {
			deployed = true
			break
		}
	}
	if !deployed {
		return nil
	}
	var checks []evidence.Check
	for _, dir := range hostdirs.GeoSnapshotDirs(true) {
		check := evidence.Check{ID: dir.CheckID, Category: "storage", Status: evidence.StatusPass, Message: fmt.Sprintf("%s owned by %d:%d mode 0700; Geo service-private snapshot storage", dir.Path, dir.UID, dir.GID), Timestamp: now, Idempotent: true, SecretsRedacted: true}
		info, err := stat(dir.Path)
		if err != nil {
			check.Status = evidence.StatusFail
			check.Message = dir.Path + " is missing or cannot be inspected"
		} else if !matchesOwnedDir(info, dir) {
			check.Status = evidence.StatusFail
			check.Message = fmt.Sprintf("%s must be owned by %d:%d mode 0700 for private Geo snapshot storage", dir.Path, dir.UID, dir.GID)
		}
		checks = append(checks, check)
	}
	return checks
}
