package recoveryset

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zoncaesaradmin/appliance-ctl/internal/lifecycle"
)

const PortableFormat = "zon.recovery-set/v2"
const portablePayload = "recovery.tar.zon"
const chunkSize = 1024 * 1024

type portableManifest struct {
	Format          string `json:"format"`
	ID              string `json:"id"`
	PlatformVersion string `json:"platformVersion"`
	PayloadSHA256   string `json:"payloadSha256"`
}

// SealPortable publishes a verified recovery set as one authenticated encrypted
// file. Plaintext files remain only in the caller's protected staging directory.
func SealPortable(destination, source string, manifest Manifest, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("portable recovery key must be 32 bytes")
	}
	if err := VerifyFiles(source, manifest); err != nil {
		return err
	}
	if !manifest.DeclaresArtifact(RuntimeManifestPath) {
		return fmt.Errorf("portable recovery requires runtime state")
	}
	if err := Save(source, manifest); err != nil {
		return err
	}
	outer := portableManifest{Format: PortableFormat, ID: manifest.ID, PlatformVersion: manifest.PlatformVersion}
	path := filepath.Join(destination, portablePayload)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	success := false
	defer func() {
		file.Close()
		if !success {
			os.Remove(path)
		}
	}()
	writer, err := newChunkWriter(file, key, portableAAD(outer))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(writer)
	for _, name := range recoveryPaths(manifest) {
		if err := addPortableFile(tw, source, name); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	outer.PayloadSHA256, err = ChecksumFile(path)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(outer, "", "  ")
	if err != nil {
		return err
	}
	if err := lifecycle.WriteFileAtomic(manifestPath(destination), append(data, '\n'), 0600); err != nil {
		return err
	}
	success = true
	return nil
}

func recoveryPaths(m Manifest) []string {
	paths := []string{"manifest.json", m.Database.Path}
	if m.ConfigurationArchive != "" {
		paths = append(paths, m.ConfigurationArchive)
	}
	for _, a := range m.Artifacts {
		paths = append(paths, a.Path)
	}
	return paths
}

func addPortableFile(tw *tar.Writer, root, name string) error {
	path, err := regularArtifactPath(root, name)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: stat.Size(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func portableAAD(m portableManifest) []byte {
	// The outer checksum is computed after encryption. Bind the format and
	// recovery identity to every authenticated chunk instead.
	m.PayloadSHA256 = ""
	data, _ := json.Marshal(m)
	return data
}

// IsPortable identifies the encrypted envelope without opening its contents.
func IsPortable(root string) (bool, error) {
	data, err := os.ReadFile(manifestPath(root))
	if err != nil {
		return false, err
	}
	var outer portableManifest
	if err := json.Unmarshal(data, &outer); err != nil {
		return false, err
	}
	return outer.Format == PortableFormat, nil
}

// OpenPortable verifies and decrypts a portable set into private temporary
// storage. Every declared artifact is verified before the caller can mutate
// a destination. Legacy sets retain their existing verified-file path.
func OpenPortable(root string, key []byte) (string, Manifest, func(), error) {
	portable, err := IsPortable(root)
	if err != nil {
		return "", Manifest{}, nil, err
	}
	if !portable {
		m, err := Load(root)
		if err == nil {
			err = VerifyFiles(root, m)
		}
		return root, m, func() {}, err
	}
	if len(key) != 32 {
		return "", Manifest{}, nil, fmt.Errorf("portable recovery requires the operator's 32-byte recovery key")
	}
	data, err := os.ReadFile(manifestPath(root))
	if err != nil {
		return "", Manifest{}, nil, err
	}
	var outer portableManifest
	if err := json.Unmarshal(data, &outer); err != nil {
		return "", Manifest{}, nil, err
	}
	if outer.ID == "" || outer.PlatformVersion == "" || len(outer.PayloadSHA256) != 64 {
		return "", Manifest{}, nil, fmt.Errorf("invalid portable recovery manifest")
	}
	payload, err := regularArtifactPath(root, portablePayload)
	if err != nil {
		return "", Manifest{}, nil, err
	}
	sum, err := ChecksumFile(payload)
	if err != nil || sum != outer.PayloadSHA256 {
		return "", Manifest{}, nil, fmt.Errorf("portable recovery ciphertext checksum mismatch")
	}
	f, err := os.Open(payload)
	if err != nil {
		return "", Manifest{}, nil, err
	}
	defer f.Close()
	reader, err := newChunkReader(f, key, portableAAD(outer))
	if err != nil {
		return "", Manifest{}, nil, err
	}
	tmp, err := os.MkdirTemp("", "zon-portable-recovery-")
	if err != nil {
		return "", Manifest{}, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	ok := false
	defer func() {
		if !ok {
			cleanup()
		}
	}()
	tr := tar.NewReader(reader)
	seen := map[string]bool{}
	for {
		entry, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", Manifest{}, nil, err
		}
		if !filepath.IsLocal(entry.Name) || filepath.Clean(entry.Name) != entry.Name || entry.Name == "." || entry.Typeflag != tar.TypeReg || seen[entry.Name] {
			return "", Manifest{}, nil, fmt.Errorf("unsafe portable recovery entry")
		}
		seen[entry.Name] = true
		target := filepath.Join(tmp, entry.Name)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return "", Manifest{}, nil, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", Manifest{}, nil, err
		}
		_, copyErr := io.Copy(out, tr)
		if err := errors.Join(copyErr, out.Close()); err != nil {
			return "", Manifest{}, nil, err
		}
	}
	// tar.Reader stops at the tar end blocks; consume the final authenticated
	// record as well so a truncated ciphertext can never appear complete.
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return "", Manifest{}, nil, err
	}
	m, err := Load(tmp)
	if err != nil {
		return "", Manifest{}, nil, err
	}
	if m.ID != outer.ID || m.PlatformVersion != outer.PlatformVersion || !m.DeclaresArtifact(RuntimeManifestPath) {
		return "", Manifest{}, nil, fmt.Errorf("portable recovery identity or runtime state mismatch")
	}
	if err := VerifyFiles(tmp, m); err != nil {
		return "", Manifest{}, nil, err
	}
	if len(seen) != len(recoveryPaths(m)) {
		return "", Manifest{}, nil, fmt.Errorf("portable recovery contains undeclared files")
	}
	ok = true
	return tmp, m, cleanup, nil
}

// Each one-MiB record uses AES-GCM with a cryptographically random nonce
// prefix and strictly increasing counter. The authenticated empty final
// record binds the complete stream length. Only bounded chunks are held in RAM.
type chunkCipher struct {
	aead    cipher.AEAD
	prefix  [16]byte
	counter uint64
	aad     []byte
}

func makeChunkCipher(key, aad []byte, salt [16]byte) (chunkCipher, error) {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(PortableFormat))
	mac.Write(salt[:])
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return chunkCipher{}, err
	}
	aead, err := cipher.NewGCM(block)
	return chunkCipher{aead: aead, aad: aad, prefix: salt}, err
}
func (c *chunkCipher) nonce() ([]byte, error) {
	if c.counter > uint64(^uint32(0)) {
		return nil, fmt.Errorf("portable recovery size limit exceeded")
	}
	nonce := make([]byte, 12)
	copy(nonce, c.prefix[:8])
	binary.BigEndian.PutUint32(nonce[8:], uint32(c.counter))
	c.counter++
	return nonce, nil
}

type chunkWriter struct {
	chunkCipher
	out    io.Writer
	buffer []byte
}

func newChunkWriter(out io.Writer, key, aad []byte) (*chunkWriter, error) {
	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, err
	}
	c, err := makeChunkCipher(key, aad, salt)
	if err != nil {
		return nil, err
	}
	if _, err = out.Write(c.prefix[:]); err != nil {
		return nil, err
	}
	return &chunkWriter{chunkCipher: c, out: out, buffer: make([]byte, 0, chunkSize)}, nil
}
func (w *chunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		count := min(chunkSize-len(w.buffer), len(p))
		w.buffer = append(w.buffer, p[:count]...)
		p = p[count:]
		if len(w.buffer) == chunkSize {
			if err := w.flush(w.buffer); err != nil {
				return total - len(p), err
			}
			w.buffer = w.buffer[:0]
		}
	}
	return total, nil
}
func (w *chunkWriter) flush(plain []byte) error {
	nonce, err := w.nonce()
	if err != nil {
		return err
	}
	data := w.aead.Seal(nil, nonce, plain, w.aad)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if _, err = w.out.Write(size[:]); err != nil {
		return err
	}
	_, err = w.out.Write(data)
	return err
}
func (w *chunkWriter) Close() error {
	if len(w.buffer) > 0 {
		if err := w.flush(w.buffer); err != nil {
			return err
		}
	}
	return w.flush(nil)
}

type chunkReader struct {
	chunkCipher
	in     io.Reader
	buffer *bytes.Reader
	done   bool
}

func newChunkReader(in io.Reader, key, aad []byte) (*chunkReader, error) {
	var salt [16]byte
	if _, err := io.ReadFull(in, salt[:]); err != nil {
		return nil, err
	}
	c, err := makeChunkCipher(key, aad, salt)
	if err != nil {
		return nil, err
	}
	return &chunkReader{chunkCipher: c, in: in, buffer: bytes.NewReader(nil)}, nil
}
func (r *chunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.buffer.Len() > 0 {
		return r.buffer.Read(p)
	}
	if r.done {
		return 0, io.EOF
	}
	var size [4]byte
	if _, err := io.ReadFull(r.in, size[:]); err != nil {
		return 0, fmt.Errorf("incomplete portable recovery ciphertext: %w", err)
	}
	n := int(binary.BigEndian.Uint32(size[:]))
	if n < r.aead.Overhead() || n > chunkSize+r.aead.Overhead() {
		return 0, fmt.Errorf("invalid portable recovery record length")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r.in, data); err != nil {
		return 0, err
	}
	nonce, err := r.nonce()
	if err != nil {
		return 0, err
	}
	plain, err := r.aead.Open(nil, nonce, data, r.aad)
	if err != nil {
		return 0, fmt.Errorf("portable recovery authentication failed")
	}
	if len(plain) == 0 {
		var b [1]byte
		if n, err := r.in.Read(b[:]); n != 0 || err != io.EOF {
			return 0, fmt.Errorf("trailing data after portable recovery")
		}
		r.done = true
		return 0, io.EOF
	}
	r.buffer.Reset(plain)
	return r.buffer.Read(p)
}
