package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zoncaesaradmin/appliance-ctl/internal/configarchive"
)

var configurationHTTPClient = &http.Client{Timeout: 30 * time.Second}

const configurationBackupsPath = "/api/v1/system-backups/configuration"

var errConfigurationRouteMissing = errors.New("configuration API route unavailable")

type configurationRevisionResponse struct {
	ID            string          `json:"id"`
	SchemaVersion string          `json:"schemaVersion"`
	Payload       json.RawMessage `json:"payload"`
}

func runConfigurationExport(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	endpoint, token, key, err := configurationCommandInputs(opts)
	if err != nil {
		return finish(result, "failed", 1, "configuration-export: "+err.Error(), nil)
	}
	if opts.configurationArchivePath == "" {
		return finish(result, "failed", 1, "configuration-export: --configuration-archive is required", nil)
	}
	revision, err := captureConfiguration(ctx, endpoint, token)
	if err != nil {
		if logger != nil {
			logger.Error("configuration export capture failed", "error", err)
		}
		return finish(result, "failed", 1, "configuration-export: "+err.Error(), nil)
	}
	archive, manifest, err := configarchive.Seal(revision.ID, revision.SchemaVersion, revision.Payload, key)
	if err != nil {
		return finish(result, "failed", 1, "configuration-export: "+err.Error(), nil)
	}
	if opts.dryRun {
		return finish(result, "succeeded", 0, "configuration archive validated (dry run)", configurationData(manifest.ArchiveID, manifest.RevisionID, ""))
	}
	if err := writeProtectedArchive(opts.configurationArchivePath, archive); err != nil {
		return finish(result, "failed", 1, "configuration-export: "+err.Error(), nil)
	}
	return finish(result, "succeeded", 0, "configuration archive exported", configurationData(manifest.ArchiveID, manifest.RevisionID, opts.configurationArchivePath))
}

func runConfigurationImport(ctx context.Context, opts cliOptions, logger *slog.Logger, result commandResult) commandResult {
	endpoint, token, key, err := configurationCommandInputs(opts)
	if err != nil {
		return finish(result, "failed", 1, "configuration-import: "+err.Error(), nil)
	}
	if opts.configurationArchivePath == "" {
		return finish(result, "failed", 1, "configuration-import: --configuration-archive is required", nil)
	}
	if !opts.replaceConfiguration {
		return finish(result, "failed", 1, "configuration-import: --replace-configuration is required because importing replaces the active desired configuration", nil)
	}
	data, err := os.ReadFile(opts.configurationArchivePath)
	if err != nil {
		return finish(result, "failed", 1, "configuration-import: read archive: "+err.Error(), nil)
	}
	manifest, payload, err := configarchive.Open(data, key)
	if err != nil {
		return finish(result, "failed", 1, "configuration-import: "+err.Error(), nil)
	}
	if opts.dryRun {
		return finish(result, "succeeded", 0, "configuration archive verified (dry run)", configurationData(manifest.ArchiveID, manifest.RevisionID, ""))
	}
	if err := importConfiguration(ctx, endpoint, token, payload); err != nil {
		if logger != nil {
			logger.Error("configuration import failed", "error", err)
		}
		return finish(result, "failed", 1, "configuration-import: "+err.Error(), nil)
	}
	return finish(result, "succeeded", 0, "configuration archive restored", configurationData(manifest.ArchiveID, manifest.RevisionID, ""))
}

func runConfigurationList(ctx context.Context, opts cliOptions, result commandResult) commandResult {
	endpoint, token, err := configurationEndpointToken(opts)
	if err != nil {
		return finish(result, "failed", 1, "configuration-list: "+err.Error(), nil)
	}
	body, err := listConfigurationArchives(ctx, endpoint, token)
	if err != nil {
		return finish(result, "failed", 1, "configuration-list: "+err.Error(), nil)
	}
	return finish(result, "succeeded", 0, "configuration backups listed", body)
}

func configurationData(archiveID, revisionID, path string) json.RawMessage {
	data, _ := json.Marshal(map[string]string{"archiveId": archiveID, "revisionId": revisionID, "path": path})
	return data
}

func configurationCommandInputs(opts cliOptions) (string, string, []byte, error) {
	endpoint, token, err := configurationEndpointToken(opts)
	if err != nil {
		return "", "", nil, err
	}
	if opts.configurationArchiveKeyFile == "" {
		return "", "", nil, fmt.Errorf("--configuration-endpoint, --configuration-token-file, and --configuration-archive-key-file are required")
	}
	key, err := readConfigurationArchiveKey(opts.configurationArchiveKeyFile)
	if err != nil {
		return "", "", nil, err
	}
	return endpoint, token, key, nil
}

func configurationEndpointToken(opts cliOptions) (string, string, error) {
	if opts.configurationEndpoint == "" || opts.configurationTokenFile == "" {
		return "", "", fmt.Errorf("--configuration-endpoint and --configuration-token-file are required")
	}
	u, err := url.Parse(opts.configurationEndpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", fmt.Errorf("--configuration-endpoint must be an absolute HTTPS URL")
	}
	tokenData, err := os.ReadFile(opts.configurationTokenFile)
	if err != nil || strings.TrimSpace(string(tokenData)) == "" {
		return "", "", fmt.Errorf("read non-empty configuration token file")
	}
	return strings.TrimRight(opts.configurationEndpoint, "/"), strings.TrimSpace(string(tokenData)), nil
}

func readConfigurationArchiveKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read configuration archive key file: %w", err)
	}
	if len(data) == 32 {
		return data, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data)))
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("configuration archive key file must contain exactly 32 raw bytes or base64 for 32 bytes")
	}
	return decoded, nil
}

func captureConfiguration(ctx context.Context, endpoint, token string) (configurationRevisionResponse, error) {
	payload := json.RawMessage(`{}`)
	body, err := configurationRequest(ctx, endpoint, token, http.MethodPost, configurationBackupsPath+"/export", payload, http.StatusCreated)
	if errors.Is(err, errConfigurationRouteMissing) {
		body, err = configurationRequest(ctx, endpoint, token, http.MethodPost, "/api/v1/configuration/revisions", payload, http.StatusCreated)
	}
	if err != nil {
		return configurationRevisionResponse{}, err
	}
	var revision configurationRevisionResponse
	if err := json.Unmarshal(body, &revision); err != nil || revision.ID == "" || revision.SchemaVersion == "" || !json.Valid(revision.Payload) {
		return configurationRevisionResponse{}, fmt.Errorf("invalid configuration capture response")
	}
	return revision, nil
}

func importConfiguration(ctx context.Context, endpoint, token string, payload []byte) error {
	source := struct {
		Payload      json.RawMessage `json:"payload"`
		Confirmation string          `json:"confirmation,omitempty"`
	}{Payload: payload}
	body, err := configurationRequest(ctx, endpoint, token, http.MethodPost, configurationBackupsPath+"/restore-preview", source, http.StatusOK)
	// Only probe a read-only operation before selecting the compatibility path.
	// A rejected or interrupted restore must never trigger a second write.
	if errors.Is(err, errConfigurationRouteMissing) {
		_, err = configurationRequest(ctx, endpoint, token, http.MethodPost, "/api/v1/configuration/revisions/import",
			map[string]any{"payload": json.RawMessage(payload), "replace": true}, http.StatusCreated)
		return err
	}
	if err != nil {
		return err
	}
	var preview struct {
		Confirmation string `json:"confirmation"`
	}
	if err := json.Unmarshal(body, &preview); err != nil || preview.Confirmation == "" {
		return fmt.Errorf("invalid configuration restore preview")
	}
	source.Confirmation = preview.Confirmation
	_, err = configurationRequest(ctx, endpoint, token, http.MethodPost, configurationBackupsPath+"/restore", source, http.StatusCreated)
	return err
}

func listConfigurationArchives(ctx context.Context, endpoint, token string) (json.RawMessage, error) {
	body, err := configurationRequest(ctx, endpoint, token, http.MethodGet, configurationBackupsPath, nil, http.StatusOK)
	if errors.Is(err, errConfigurationRouteMissing) {
		body, err = configurationRequest(ctx, endpoint, token, http.MethodGet, "/api/v1/configuration/archives", nil, http.StatusOK)
		if err == nil && !json.Valid(body) {
			return nil, fmt.Errorf("invalid archive list response")
		}
		return body, err
	}
	if err != nil {
		return nil, err
	}
	var inventory struct {
		Backups []struct {
			Archive json.RawMessage `json:"archive"`
		} `json:"backups"`
		Unavailable []string `json:"unavailable"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil || inventory.Backups == nil {
		return nil, fmt.Errorf("invalid configuration backup list response")
	}
	archives := make([]json.RawMessage, 0, len(inventory.Backups))
	for _, backup := range inventory.Backups {
		if !json.Valid(backup.Archive) || len(backup.Archive) == 0 || backup.Archive[0] != '{' {
			return nil, fmt.Errorf("invalid configuration backup manifest")
		}
		archives = append(archives, backup.Archive)
	}
	return json.Marshal(struct {
		Archives    []json.RawMessage `json:"archives"`
		Unavailable []string          `json:"unavailable,omitempty"`
	}{archives, inventory.Unavailable})
}

func configurationRequest(ctx context.Context, endpoint, token, method, path string, payload any, wantStatus int) (json.RawMessage, error) {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint+path, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := configurationHTTPClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != wantStatus {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		message := fmt.Sprintf("control-plane API returned %s: %s", response.Status, strings.TrimSpace(string(data)))
		if response.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s: %w", message, errConfigurationRouteMissing)
		}
		return nil, errors.New(message)
	}
	const maxResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponse {
		return nil, fmt.Errorf("configuration API response exceeds size limit")
	}
	return data, nil
}

func writeProtectedArchive(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".configuration-archive-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryName, path)
}
