package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/configarchive"
)

func TestConfigurationExportAndImportOverHTTPS(t *testing.T) {
	t.Run("common backup API", func(t *testing.T) { testConfigurationExportAndImport(t, false) })
	t.Run("older appliance", func(t *testing.T) { testConfigurationExportAndImport(t, true) })
}

func testConfigurationExportAndImport(t *testing.T, olderAppliance bool) {
	t.Helper()
	payload := json.RawMessage(`{"apiVersion":"configuration.zon/v1","customProfiles":[],"profileActivation":{},"dnsRecords":[]}`)
	imported := make(chan json.RawMessage, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer operator-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		path := r.URL.Path
		if olderAppliance && (path == configurationBackupsPath || path == configurationBackupsPath+"/export" || path == configurationBackupsPath+"/restore-preview") {
			http.NotFound(w, r)
			return
		}
		if !olderAppliance && (path == "/api/v1/configuration/revisions" || path == "/api/v1/configuration/revisions/import" || path == "/api/v1/configuration/archives") {
			t.Error("common API bypassed")
		}
		switch path {
		case configurationBackupsPath + "/export", "/api/v1/configuration/revisions":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "revision-1", "schemaVersion": "configuration.zon/v1", "payload": payload})
		case configurationBackupsPath + "/restore-preview", configurationBackupsPath + "/restore", "/api/v1/configuration/revisions/import":
			var body struct {
				Payload      json.RawMessage `json:"payload"`
				Replace      bool            `json:"replace"`
				Confirmation string          `json:"confirmation"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if path == configurationBackupsPath+"/restore-preview" {
				if !bytes.Equal(body.Payload, payload) {
					t.Error("preview received a different payload")
				}
				_, _ = w.Write([]byte(`{"confirmation":"reviewed"}`))
				return
			}
			if (olderAppliance && !body.Replace) || (!olderAppliance && body.Confirmation != "reviewed") {
				http.Error(w, "replacement confirmation required", http.StatusConflict)
				return
			}
			imported <- body.Payload
			w.WriteHeader(http.StatusCreated)
		case configurationBackupsPath:
			_, _ = w.Write([]byte(`{"backups":[{"archive":{"archiveId":"saved"}}],"unavailable":["damaged"]}`))
		case "/api/v1/configuration/archives":
			_, _ = w.Write([]byte(`{"archives":[{"archiveId":"saved"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	oldClient := configurationHTTPClient
	configurationHTTPClient = server.Client()
	t.Cleanup(func() { configurationHTTPClient = oldClient })

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	keyPath := filepath.Join(dir, "archive.key")
	archivePath := filepath.Join(dir, "configuration.archive")
	if err := os.WriteFile(tokenPath, []byte("operator-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	key[0], key[len(key)-1] = ' ', '\n'
	keyFile := key
	if olderAppliance {
		keyFile = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	}
	if err := os.WriteFile(keyPath, keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := cliOptions{configurationEndpoint: server.URL, configurationTokenFile: tokenPath, configurationArchiveKeyFile: keyPath, configurationArchivePath: archivePath, replaceConfiguration: true}
	if result := runConfigurationExport(context.Background(), opts, nil, commandResult{}); result.Status != "succeeded" {
		t.Fatalf("export result = %+v", result)
	}
	data, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(archivePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode info=%v err=%v", info, err)
	}
	if _, opened, err := configarchive.Open(data, key); err != nil || string(opened) != string(payload) {
		t.Fatalf("archive open = %s, %v", opened, err)
	}
	if result := runConfigurationImport(context.Background(), opts, nil, commandResult{}); result.Status != "succeeded" {
		t.Fatalf("import result = %+v", result)
	}
	if got := <-imported; !bytes.Equal(got, payload) {
		t.Fatalf("imported payload = %s", got)
	}
	list, err := listConfigurationArchives(context.Background(), server.URL, "operator-token")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"archives":[{"archiveId":"saved"}],"unavailable":["damaged"]}`
	if olderAppliance {
		want = `{"archives":[{"archiveId":"saved"}]}`
	}
	if string(list) != want {
		t.Fatalf("list = %s", list)
	}
}

func TestConfigurationImportDoesNotFallBackAfterRestoreRejection(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case configurationBackupsPath + "/restore-preview":
			_, _ = w.Write([]byte(`{"confirmation":"reviewed"}`))
		case configurationBackupsPath + "/restore":
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected fallback request: %s", r.URL.Path)
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer server.Close()
	oldClient := configurationHTTPClient
	configurationHTTPClient = server.Client()
	t.Cleanup(func() { configurationHTTPClient = oldClient })
	if err := importConfiguration(context.Background(), server.URL, "operator-token", []byte(`{}`)); err == nil {
		t.Fatal("restore rejection was ignored")
	}
}
