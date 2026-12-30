package recoveryset

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPortableRecoveryRoundTripAndAuthentication(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	key := bytes.Repeat([]byte{91}, 32)
	// Span several authenticated records and include data that must remain secret.
	database := bytes.Repeat([]byte("unit-payment-confirmation-secret\n"), 100000)
	if err := os.WriteFile(filepath.Join(source, "database.dump"), database, 0600); err != nil {
		t.Fatal(err)
	}
	state := []byte(`{"secrets":{"private-key":"not-for-publication"}}`)
	if err := os.WriteFile(filepath.Join(source, RuntimeManifestPath), state, 0600); err != nil {
		t.Fatal(err)
	}
	db, _ := ChecksumFile(filepath.Join(source, "database.dump"))
	sum, _ := ChecksumFile(filepath.Join(source, RuntimeManifestPath))
	manifest := Manifest{Format: Format, ID: "portable-test", PlatformVersion: "2.4.0", CreatedAt: time.Now().UTC(), Database: DatabaseArtifact{Engine: "postgres", Format: "custom", Path: "database.dump", SHA256: db}, Artifacts: []Artifact{{Path: RuntimeManifestPath, SHA256: sum}}}
	if err := SealPortable(dest, source, manifest, key); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected published files: %v %v", entries, err)
	}
	ciphertext, err := os.ReadFile(filepath.Join(dest, portablePayload))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("unit-payment-confirmation-secret")) || bytes.Contains(ciphertext, []byte("not-for-publication")) {
		t.Fatal("plaintext escaped the portable envelope")
	}
	root, loaded, cleanup, err := OpenPortable(dest, key)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != manifest.ID {
		t.Fatal("recovery identity changed")
	}
	restored, err := os.ReadFile(filepath.Join(root, "database.dump"))
	if err != nil || !bytes.Equal(restored, database) {
		t.Fatal("database bytes changed")
	}
	cleanup()
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("decrypted staging was retained")
	}
	if _, _, _, err := OpenPortable(dest, bytes.Repeat([]byte{92}, 32)); err == nil {
		t.Fatal("wrong recovery key accepted")
	}
	// Even a rewritten outer checksum cannot authenticate modified content.
	ciphertext[len(ciphertext)/2] ^= 1
	path := filepath.Join(dest, portablePayload)
	if err := os.WriteFile(path, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	outerBytes, err := os.ReadFile(manifestPath(dest))
	if err != nil {
		t.Fatal(err)
	}
	var outer portableManifest
	if err := json.Unmarshal(outerBytes, &outer); err != nil {
		t.Fatal(err)
	}
	outer.PayloadSHA256, _ = ChecksumFile(path)
	outerBytes, _ = json.Marshal(outer)
	if err := os.WriteFile(manifestPath(dest), outerBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := OpenPortable(dest, key); err == nil {
		t.Fatal("modified encrypted payload accepted")
	}
}

func TestPortableTreeRestorePreservesDataAndRefusesConflict(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "bills"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "bills", "receipt"), []byte("payment received"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bills/receipt", filepath.Join(source, "latest")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "tree.tar")
	if err := ArchiveDirectory(source, file); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "fresh")
	if err := RestoreDirectory(file, target); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(target, "latest")); err != nil || string(got) != "payment received" {
		t.Fatalf("recovery mismatch: %s %v", got, err)
	}
	if err := RestoreDirectory(file, target); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(target, "bills", "receipt"), []byte("new transaction"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := RestoreDirectory(file, target); err == nil {
		t.Fatal("existing newer transaction was overwritten")
	}
}

func TestPortableVolumeArchiveVerifiesRestoredData(t *testing.T) {
	write := func(contents string, extra *tar.Header) string {
		path := filepath.Join(t.TempDir(), "volume.tar")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		writer := tar.NewWriter(file)
		for _, header := range []tar.Header{{Name: "./", Typeflag: tar.TypeDir, Mode: 0750}, {Name: "./dir/", Typeflag: tar.TypeDir, Mode: 0750}, {Name: "./dir/record", Typeflag: tar.TypeReg, Mode: 0640, Size: int64(len(contents))}} {
			if err := writer.WriteHeader(&header); err != nil {
				t.Fatal(err)
			}
			if header.Typeflag == tar.TypeReg {
				if _, err := writer.Write([]byte(contents)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if extra != nil {
			if err := writer.WriteHeader(extra); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	source := write("payment", nil)
	importPath, cleanup, err := volumeImportArchive(source)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	entries, err := readVolumeArchive(importPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := entries["."]; ok {
		t.Fatal("import archive can modify provisioned PVC root")
	}
	if err := compareVolumeArchives(source, importPath); err != nil {
		t.Fatal(err)
	}
	if err := compareVolumeArchives(source, write("payment", nil)); err != nil {
		t.Fatal(err)
	}
	if err := compareVolumeArchives(source, write("changed", nil)); err == nil {
		t.Fatal("changed persistent content accepted")
	}
	for _, header := range []tar.Header{{Name: "../escaped", Typeflag: tar.TypeReg}, {Name: "dir/record", Typeflag: tar.TypeReg}, {Name: "./dir/record/child", Typeflag: tar.TypeReg}} {
		if err := validateVolumeTar(write("payment", &header)); err == nil {
			t.Fatalf("unsafe archive member %s accepted", header.Name)
		}
	}
}
