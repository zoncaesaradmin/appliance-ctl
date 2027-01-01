package recoveryset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"
)

// Only the reviewed source patch provides a non-mutating, complete-drive
// dry-run traversal. Never send the heal request to the original release.
const minioAdminPrefix = "/minio/admin/v3"
const minioAuditCommit = "2d7af5ee992461dbe01f5a6f9fa0ad2a65e948fd1"

type blobAdmin struct {
	endpoint, access, secret string
	client                   *http.Client
}

func (a blobAdmin) request(ctx context.Context, method, path string, query url.Values, body []byte, result any) error {
	endpoint := "http://" + a.endpoint + minioAdminPrefix + path
	if len(query) != 0 {
		endpoint += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("build MinIO admin request")
	}
	digest := sha256.Sum256(body)
	request.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(digest[:]))
	response, err := a.client.Do(signer.SignV4(*request, a.access, a.secret, "", ""))
	if err != nil {
		// HTTP errors may contain the scan token or request URL. Do not log it.
		return errors.New("MinIO admin request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("MinIO admin %s returned HTTP %d; a prior heal may need reconciliation", path, response.StatusCode)
	}
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, result) != nil {
		return errors.New("invalid or incomplete MinIO admin response")
	}
	return nil
}

type blobDrive struct {
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
	UUID     string `json:"uuid"`
	Healing  bool   `json:"healing"`
}

func (a blobAdmin) verifyDrives(ctx context.Context, replicas int) error {
	_, err := a.driveInventory(ctx, replicas)
	return err
}

func (a blobAdmin) driveInventory(ctx context.Context, replicas int) (map[string]string, error) {
	var info struct {
		Disks   []blobDrive `json:"disks"`
		Backend struct {
			TotalSets    []int `json:"TotalSets"`
			DrivesPerSet []int `json:"DrivesPerSet"`
		} `json:"backend"`
	}
	if err := a.request(ctx, http.MethodGet, "/storageinfo", nil, nil, &info); err != nil {
		return nil, err
	}
	if len(info.Disks) != replicas || len(info.Backend.TotalSets) != 1 || info.Backend.TotalSets[0] != 1 ||
		len(info.Backend.DrivesPerSet) != 1 || info.Backend.DrivesPerSet[0] != replicas {
		return nil, errors.New("MinIO drive inventory does not match the complete retained replica set")
	}
	endpoints, ids := map[string]string{}, map[string]bool{}
	for _, disk := range info.Disks {
		if disk.State != "ok" || disk.Healing || disk.UUID == "" || disk.Endpoint == "" || ids[disk.UUID] || endpoints[disk.Endpoint] != "" {
			return nil, errors.New("MinIO has an unavailable, healing or duplicate retained drive")
		}
		ids[disk.UUID], endpoints[disk.Endpoint] = true, disk.UUID
	}
	return endpoints, nil
}

func (a blobAdmin) verifyPatchedServers(ctx context.Context, replicas int) (map[string]int64, error) {
	var info struct {
		Servers []struct {
			State    string `json:"state"`
			Endpoint string `json:"endpoint"`
			Commit   string `json:"commitID"`
			Uptime   int64  `json:"uptime"`
		} `json:"servers"`
	}
	if err := a.request(ctx, http.MethodGet, "/info", nil, nil, &info); err != nil {
		return nil, err
	}
	if len(info.Servers) != replicas {
		return nil, errors.New("MinIO server inventory does not match retained membership")
	}
	servers := make(map[string]int64, replicas)
	for _, server := range info.Servers {
		if _, exists := servers[server.Endpoint]; exists || server.State != "online" || server.Endpoint == "" || server.Commit != minioAuditCommit || server.Uptime < 0 {
			return nil, errors.New("every MinIO server must be online and run the reviewed dry-run audit patch")
		}
		servers[server.Endpoint] = server.Uptime
	}
	return servers, nil
}

type blobScanSettings struct {
	Recursive    bool `json:"recursive"`
	DryRun       bool `json:"dryRun"`
	Remove       bool `json:"remove"`
	Recreate     bool `json:"recreate"`
	ScanMode     int  `json:"scanMode"`
	UpdateParity bool `json:"updateParity"`
	NoLock       bool `json:"nolock"`
	Pool         *int `json:"pool,omitempty"`
	Set          *int `json:"set,omitempty"`
}

type blobScanItem struct {
	Index     int64  `json:"resultId"`
	Type      string `json:"type"`
	Detail    string `json:"detail"`
	DiskCount int    `json:"diskCount"`
	SetCount  int    `json:"setCount"`
	Before    struct {
		Drives []blobDrive `json:"drives"`
	} `json:"before"`
	After struct {
		Drives []blobDrive `json:"drives"`
	} `json:"after"`
}

func completeScanDrives(drives []blobDrive, inventory map[string]string) bool {
	if len(drives) != len(inventory) {
		return false
	}
	seen := make(map[string]bool, len(drives))
	for _, drive := range drives {
		if drive.State != "ok" || inventory[drive.Endpoint] == "" || seen[drive.Endpoint] {
			return false
		}
		seen[drive.Endpoint] = true
	}
	return true
}

func (a blobAdmin) verifyRedundancy(ctx context.Context, replicas int) error {
	servers, err := a.verifyPatchedServers(ctx, replicas)
	if err != nil {
		return err
	}
	inventory, err := a.driveInventory(ctx, replicas)
	if err != nil {
		return err
	}
	settings := blobScanSettings{Recursive: true, DryRun: true, ScanMode: 2}
	body, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	var started struct {
		Token string    `json:"clientToken"`
		Start time.Time `json:"startTime"`
	}
	if err := a.request(ctx, http.MethodPost, "/heal/", nil, body, &started); err != nil {
		return err
	}
	if started.Token == "" || started.Start.IsZero() {
		return errors.New("MinIO audit has no valid start receipt")
	}
	query := url.Values{"clientToken": {started.Token}}
	var index int64
	var scanStart time.Time
	var dataItems int
	var incomplete bool
	for {
		var status struct {
			Summary  string           `json:"summary"`
			Detail   string           `json:"detail"`
			Start    time.Time        `json:"startTime"`
			Settings blobScanSettings `json:"settings"`
			Items    []blobScanItem   `json:"items"`
		}
		if err := a.request(ctx, http.MethodPost, "/heal/", query, nil, &status); err != nil {
			return err
		}
		if status.Settings != settings || status.Detail != "" {
			return errors.New("MinIO returned different audit settings or reported an interrupted scan")
		}
		if status.Summary != "not started" {
			if status.Start.IsZero() || status.Start.Before(started.Start) || (!scanStart.IsZero() && !scanStart.Equal(status.Start)) {
				return errors.New("MinIO audit sequence identity changed or disappeared")
			}
			scanStart = status.Start
		}
		for _, item := range status.Items {
			index++
			if item.Index != index {
				return errors.New("MinIO audit results are missing or duplicated")
			}
			// Bucket responses have SetCount=-1 and DiskCount=0 in the pinned
			// peer aggregator. The patched server emits a result for every drive.
			validCount := item.DiskCount == replicas
			switch item.Type {
			case "bucket":
				validCount = item.DiskCount == 0 && item.SetCount == -1
			case "object", "bucket-metadata":
				dataItems++
			default:
				validCount = false
			}
			if item.Detail != "" || !validCount || !completeScanDrives(item.Before.Drives, inventory) || !completeScanDrives(item.After.Drives, inventory) {
				incomplete = true
			}
		}
		switch status.Summary {
		case "finished":
			if incomplete || dataItems == 0 {
				return errors.New("MinIO audit found missing, corrupt or uncertified shards")
			}
			after, err := a.driveInventory(ctx, replicas)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(inventory, after) {
				return errors.New("MinIO drive identity changed during audit")
			}
			finalServers, err := a.verifyPatchedServers(ctx, replicas)
			if err != nil {
				return err
			}
			for endpoint, uptime := range servers {
				if final, exists := finalServers[endpoint]; !exists || final < uptime {
					return errors.New("MinIO server restarted or membership changed during audit")
				}
			}
			return nil
		case "not started", "running":
		default:
			return errors.New("MinIO redundancy scan did not finish successfully")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (k KubernetesInfrastructure) VerifyBlobRedundancy(ctx context.Context, replicas int) error {
	access, secret, err := k.blobCredentials(ctx)
	if err != nil {
		return err
	}
	address, closeForward, err := k.forward(ctx, "pod/blob-storage-0", 9000)
	if err != nil {
		return err
	}
	defer closeForward()
	admin := blobAdmin{endpoint: address, access: access, secret: secret, client: &http.Client{
		Timeout:       45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	return admin.verifyRedundancy(ctx, replicas)
}
