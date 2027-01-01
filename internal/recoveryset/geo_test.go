package recoveryset

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/zoncaesaradmin/appliance-ctl/internal/productconfig"
)

func TestManagedGeoSnapshotsEmpty(t *testing.T) {
	config := productconfig.GeoSnapshotConfig{Bucket: "appliance", Prefix: "geo/zones"}
	for _, tc := range []struct {
		name       string
		headStatus int
		objects    string
		wantEmpty  bool
		wantError  bool
	}{
		{name: "bucket absent", headStatus: http.StatusNotFound, wantEmpty: true},
		{name: "prefix empty", headStatus: http.StatusOK, wantEmpty: true},
		{name: "has snapshot", headStatus: http.StatusOK, objects: "<Contents><Key>geo/zones/current.json</Key><Size>12</Size></Contents>"},
		{name: "cannot verify", headStatus: http.StatusForbidden, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodHead:
					w.WriteHeader(tc.headStatus)
				case http.MethodGet:
					if r.URL.Query().Get("prefix") != "geo/zones/" {
						t.Errorf("unexpected listing prefix: %s", r.URL.RawQuery)
					}
					w.Header().Set("Content-Type", "application/xml")
					_, _ = w.Write([]byte("<ListBucketResult><IsTruncated>false</IsTruncated>" + tc.objects + "</ListBucketResult>"))
				default:
					t.Errorf("unexpected mutation: %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()
			client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
				Creds: credentials.NewStaticV4("fixture", "fixture-secret", ""), Region: "us-east-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			empty, err := managedGeoSnapshotsEmpty(context.Background(), client, config)
			if empty != tc.wantEmpty || (err != nil) != tc.wantError {
				t.Fatalf("empty=%v, error=%v", empty, err)
			}
		})
	}
}

func TestRecoveredGeoSnapshotsEmpty(t *testing.T) {
	root := t.TempDir()
	config := productconfig.GeoSnapshotConfig{Bucket: "appliance", Prefix: "geo/zones"}
	for _, tc := range []struct {
		name      string
		buckets   []blobBucket
		wantEmpty bool
	}{
		{name: "bucket absent", buckets: []blobBucket{{Name: "appliance-internal"}}, wantEmpty: true},
		{name: "unrelated objects", buckets: []blobBucket{{Name: "appliance", Objects: []blobObject{{Key: "files/a"}, {Key: "geo/zones-other/a"}}}}, wantEmpty: true},
		{name: "snapshot history", buckets: []blobBucket{{Name: "appliance", Objects: []blobObject{{Key: "geo/zones/current.json"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(blobManifest{Buckets: tc.buckets})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, BlobManifestPath), data, 0600); err != nil {
				t.Fatal(err)
			}
			empty, err := RecoveredGeoSnapshotsEmpty(root, config)
			if err != nil || empty != tc.wantEmpty {
				t.Fatalf("empty=%v, error=%v", empty, err)
			}
		})
	}
}
