package recoveryset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/tags"
)

const BlobManifestPath = "blob-objects.json"

type blobManifest struct {
	Buckets []blobBucket `json:"buckets"`
}

type blobBucket struct {
	Name    string            `json:"name"`
	Policy  string            `json:"policy,omitempty"`
	Tags    map[string]string `json:"tags,omitempty"`
	Objects []blobObject      `json:"objects"`
}

type blobObject struct {
	Key      string            `json:"key"`
	Path     string            `json:"path"`
	Size     int64             `json:"size"`
	SHA256   string            `json:"sha256"`
	Metadata map[string]string `json:"metadata,omitempty"`
	Tags     map[string]string `json:"tags,omitempty"`
	Headers  http.Header       `json:"headers,omitempty"`
}

// ExportBlobObjects exports the logical S3 namespace. The caller must pause
// writers before calling it. No filesystem layout or erasure shard is copied.
func ExportBlobObjects(ctx context.Context, client *minio.Client, root string) ([]Artifact, error) {
	buckets, err := client.ListBuckets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list blob buckets: %w", err)
	}
	manifest := blobManifest{}
	var artifacts []Artifact
	for _, bucket := range buckets {
		versioning, err := client.GetBucketVersioning(ctx, bucket.Name)
		if err != nil {
			return nil, fmt.Errorf("inspect bucket %q versioning: %w", bucket.Name, err)
		}
		if versioning.Status != "" {
			return nil, fmt.Errorf("bucket %q has version history; logical migration requires an unversioned bucket", bucket.Name)
		}
		policy, err := client.GetBucketPolicy(ctx, bucket.Name)
		if err != nil && minio.ToErrorResponse(err).Code != "NoSuchBucketPolicy" {
			return nil, err
		}
		entry := blobBucket{Name: bucket.Name, Policy: policy}
		bucketTags, err := client.GetBucketTagging(ctx, bucket.Name)
		if err != nil && minio.ToErrorResponse(err).Code != "NoSuchTagSet" {
			return nil, err
		}
		if bucketTags != nil {
			entry.Tags = bucketTags.ToMap()
		}
		lifecycle, err := client.GetBucketLifecycle(ctx, bucket.Name)
		if err != nil && minio.ToErrorResponse(err).Code != "NoSuchLifecycleConfiguration" {
			return nil, err
		}
		if lifecycle != nil && len(lifecycle.Rules) != 0 {
			return nil, fmt.Errorf("bucket %q has lifecycle rules; portable recovery of that policy is not qualified", bucket.Name)
		}
		for object := range client.ListObjects(ctx, bucket.Name, minio.ListObjectsOptions{Recursive: true}) {
			if object.Err != nil {
				return nil, object.Err
			}
			info, err := client.StatObject(ctx, bucket.Name, object.Key, minio.StatObjectOptions{})
			if err != nil {
				return nil, err
			}
			tags, err := client.GetObjectTagging(ctx, bucket.Name, object.Key, minio.GetObjectTaggingOptions{})
			if err != nil {
				return nil, err
			}
			keyHash := sha256.Sum256([]byte(bucket.Name + "\x00" + object.Key))
			relative := "blob-objects/" + hex.EncodeToString(keyHash[:])
			path := filepath.Join(root, relative)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return nil, err
			}
			source, err := client.GetObject(ctx, bucket.Name, object.Key, minio.GetObjectOptions{})
			if err != nil {
				return nil, err
			}
			checksum, size, err := writeLogicalArtifact(path, source)
			source.Close()
			if err != nil {
				return nil, err
			}
			if size != info.Size {
				return nil, fmt.Errorf("blob %s/%s changed during backup", bucket.Name, object.Key)
			}
			entry.Objects = append(entry.Objects, blobObject{Key: object.Key, Path: relative, Size: size, SHA256: checksum, Metadata: info.UserMetadata, Tags: tags.ToMap(), Headers: copyBlobHeaders(info.Metadata)})
			artifacts = append(artifacts, Artifact{Path: relative, SHA256: checksum})
		}
		manifest.Buckets = append(manifest.Buckets, entry)
	}
	artifact, err := saveLogicalManifest(root, BlobManifestPath, manifest)
	if err != nil {
		return nil, err
	}
	return append(artifacts, artifact), nil
}

func copyBlobHeaders(headers http.Header) http.Header {
	result := http.Header{}
	for _, name := range []string{"Content-Type", "Content-Disposition", "Content-Encoding", "Content-Language", "Cache-Control", "Expires", "X-Amz-Website-Redirect-Location"} {
		if value := headers.Get(name); value != "" {
			result.Set(name, value)
		}
	}
	return result
}

// RestoreBlobObjects accepts empty or partially restored destinations only.
// A conflicting object is never overwritten and an extra object is rejected.
func RestoreBlobObjects(ctx context.Context, client *minio.Client, root string) error {
	var manifest blobManifest
	if err := loadLogicalManifest(root, BlobManifestPath, &manifest); err != nil {
		return err
	}
	expectedBuckets := map[string]bool{}
	for _, bucket := range manifest.Buckets {
		if bucket.Name == "" || expectedBuckets[bucket.Name] {
			return fmt.Errorf("invalid duplicate blob bucket")
		}
		expectedBuckets[bucket.Name] = true
		expected := map[string]blobObject{}
		for _, object := range bucket.Objects {
			keyHash := sha256.Sum256([]byte(bucket.Name + "\x00" + object.Key))
			if object.Key == "" || object.Path != "blob-objects/"+hex.EncodeToString(keyHash[:]) || object.Size < 0 || expected[object.Key].Key != "" {
				return fmt.Errorf("invalid blob manifest entry")
			}
			expected[object.Key] = object
			if err := verifyLogicalArtifact(root, object.Path, object.SHA256, object.Size); err != nil {
				return err
			}
		}
		exists, err := client.BucketExists(ctx, bucket.Name)
		if err != nil {
			return err
		}
		if !exists {
			if err := client.MakeBucket(ctx, bucket.Name, minio.MakeBucketOptions{}); err != nil {
				return err
			}
		}
		present := map[string]bool{}
		for object := range client.ListObjects(ctx, bucket.Name, minio.ListObjectsOptions{Recursive: true}) {
			if object.Err != nil {
				return object.Err
			}
			item, ok := expected[object.Key]
			if !ok {
				return fmt.Errorf("destination contains unexpected blob %s/%s", bucket.Name, object.Key)
			}
			if err := verifyRemoteBlob(ctx, client, bucket.Name, item); err != nil {
				return err
			}
			present[object.Key] = true
		}
		for _, object := range bucket.Objects {
			if present[object.Key] {
				continue
			}
			if err := restoreBlob(ctx, client, root, bucket.Name, object); err != nil {
				return err
			}
			if err := verifyRemoteBlob(ctx, client, bucket.Name, object); err != nil {
				return err
			}
		}
		if len(bucket.Tags) != 0 {
			bucketTags, err := tags.MapToBucketTags(bucket.Tags)
			if err != nil {
				return err
			}
			if err := client.SetBucketTagging(ctx, bucket.Name, bucketTags); err != nil {
				return err
			}
		}
		if bucket.Policy != "" {
			if err := client.SetBucketPolicy(ctx, bucket.Name, bucket.Policy); err != nil {
				return err
			}
		}
	}
	buckets, err := client.ListBuckets(ctx)
	if err != nil {
		return err
	}
	for _, bucket := range buckets {
		if !expectedBuckets[bucket.Name] {
			return fmt.Errorf("destination contains unexpected bucket %q", bucket.Name)
		}
	}
	return nil
}

func restoreBlob(ctx context.Context, client *minio.Client, root, bucket string, object blobObject) error {
	file, err := os.Open(filepath.Join(root, object.Path))
	if err != nil {
		return err
	}
	defer file.Close()
	h := object.Headers
	expires, _ := http.ParseTime(h.Get("Expires"))
	_, err = client.PutObject(ctx, bucket, object.Key, file, object.Size, minio.PutObjectOptions{
		UserMetadata: object.Metadata, UserTags: object.Tags, ContentType: h.Get("Content-Type"),
		ContentDisposition: h.Get("Content-Disposition"), ContentEncoding: h.Get("Content-Encoding"), ContentLanguage: h.Get("Content-Language"),
		CacheControl: h.Get("Cache-Control"), Expires: expires, WebsiteRedirectLocation: h.Get("X-Amz-Website-Redirect-Location"),
	})
	return err
}

func verifyRemoteBlob(ctx context.Context, client *minio.Client, bucket string, object blobObject) error {
	source, err := client.GetObject(ctx, bucket, object.Key, minio.GetObjectOptions{})
	if err != nil {
		return err
	}
	defer source.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, source)
	if err != nil {
		return err
	}
	if size != object.Size || hex.EncodeToString(hash.Sum(nil)) != object.SHA256 {
		return fmt.Errorf("blob verification failed for %s/%s", bucket, object.Key)
	}
	info, err := client.StatObject(ctx, bucket, object.Key, minio.StatObjectOptions{})
	if err != nil {
		return err
	}
	tags, err := client.GetObjectTagging(ctx, bucket, object.Key, minio.GetObjectTaggingOptions{})
	if err != nil {
		return err
	}
	if !maps.Equal(info.UserMetadata, object.Metadata) || !maps.Equal(tags.ToMap(), object.Tags) {
		return fmt.Errorf("blob metadata or tags differ for %s/%s", bucket, object.Key)
	}
	for name, values := range object.Headers {
		if len(values) > 0 && info.Metadata.Get(name) != values[0] {
			return fmt.Errorf("blob header %s differs for %s/%s", name, bucket, object.Key)
		}
	}
	return nil
}

func writeLogicalArtifact(path string, source io.Reader) (checksum string, size int64, err error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	hash := sha256.New()
	size, err = io.Copy(io.MultiWriter(file, hash), source)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	return hex.EncodeToString(hash.Sum(nil)), size, err
}

func verifyLogicalArtifact(root, relative, digest string, size int64) error {
	if err := validateArtifact(Artifact{Path: relative, SHA256: digest}); err != nil {
		return err
	}
	path, err := regularArtifactPath(root, relative)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != size {
		return fmt.Errorf("invalid logical artifact %s", relative)
	}
	actual, err := ChecksumFile(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(actual, digest) {
		return fmt.Errorf("logical artifact checksum mismatch %s", relative)
	}
	return nil
}

func saveLogicalManifest(root, name string, value any) (Artifact, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return Artifact{}, err
	}
	path := filepath.Join(root, name)
	checksum, _, err := writeLogicalArtifact(path, strings.NewReader(string(data)))
	return Artifact{Path: name, SHA256: checksum}, err
}
func loadLogicalManifest(root, name string, value any) error {
	file, err := os.Open(filepath.Join(root, name))
	if err != nil {
		return err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func resetBlobObjects(ctx context.Context, client *minio.Client) error {
	buckets, err := client.ListBuckets(ctx)
	if err != nil {
		return err
	}
	// Validate every bucket before deleting any object.
	for _, bucket := range buckets {
		config, err := client.GetBucketVersioning(ctx, bucket.Name)
		if err != nil {
			return err
		}
		if config.Status != "" {
			return fmt.Errorf("cannot replace versioned bucket %s", bucket.Name)
		}
	}
	for _, bucket := range buckets {
		for object := range client.ListObjects(ctx, bucket.Name, minio.ListObjectsOptions{Recursive: true}) {
			if object.Err != nil {
				return object.Err
			}
			if err := client.RemoveObject(ctx, bucket.Name, object.Key, minio.RemoveObjectOptions{}); err != nil {
				return err
			}
		}
		if err := client.RemoveBucket(ctx, bucket.Name); err != nil {
			return err
		}
	}
	return nil
}
