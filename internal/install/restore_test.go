package install

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreBootstrapBlobStorageRestoresRelativeEntries(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "blob-storage.tar")
	out, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(out)
	if err := w.WriteHeader(&tar.Header{Name: "objects/item", Mode: 0o600, Size: int64(len("data"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "blob-storage")
	stale := filepath.Join(destination, ".minio.sys", "buckets", ".bloomcycle.bin", "xl.meta")
	if err := os.MkdirAll(filepath.Dir(stale), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreBootstrapBlobStorage(archive, destination); err != nil {
		t.Fatalf("restore: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(destination, "objects", "item"))
	if err != nil || string(data) != "data" {
		t.Fatalf("data = %q, %v", data, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale blob entry still exists: %v", err)
	}
}

func TestRestoreBootstrapPostgresCopiesThenRestores(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "database.dump")
	if err := os.WriteFile(dump, []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	var copied string
	err := restoreBootstrapPostgres(context.Background(), func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}, func(_ context.Context, source, name string, args ...string) error {
		copied = source + " -> " + name + " " + strings.Join(args, " ")
		return nil
	}, "/kube", "ace-infra", dump)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "pg_restore --no-owner --no-acl") {
		t.Fatalf("expected protected copy and restore, got:\n%s", joined)
	}
	if !strings.Contains(copied, dump+" -> kubectl --kubeconfig /kube --namespace ace-infra exec -i platform-postgres-0 -c postgres") || !strings.Contains(copied, "cat > /tmp/recovery-set.dump") {
		t.Fatalf("expected streamed protected copy, got: %s", copied)
	}
}

func TestRestoreBootstrapPostgresRefusesMissingArtifact(t *testing.T) {
	if err := restoreBootstrapPostgres(context.Background(), nil, nil, "/kube", "ace-infra", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing artifact accepted")
	}
}
