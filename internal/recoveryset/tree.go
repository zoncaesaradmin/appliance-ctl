package recoveryset

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

func CaptureRuntimeTrees(root string) ([]RuntimeTree, []Artifact, error) {
	targets := runtimeTreeTargets()
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	slices.Sort(names)
	var trees []RuntimeTree
	var artifacts []Artifact
	for _, name := range names {
		source := targets[name]
		if root == source || strings.HasPrefix(root, source+string(filepath.Separator)) {
			return nil, nil, fmt.Errorf("backup destination is inside the captured host tree %s", name)
		}
		st, err := os.Lstat(source)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !st.IsDir() {
			return nil, nil, fmt.Errorf("recovery: invalid host tree %s", name)
		}
		artifact := "runtime/trees/" + name + ".tar"
		path := filepath.Join(root, artifact)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, nil, err
		}
		if err := ArchiveDirectory(source, path); err != nil {
			return nil, nil, fmt.Errorf("recovery: backup %s: %w", name, err)
		}
		sum, err := ChecksumFile(path)
		if err != nil {
			return nil, nil, err
		}
		trees = append(trees, RuntimeTree{Name: name, Artifact: artifact})
		artifacts = append(artifacts, Artifact{Path: artifact, SHA256: sum})
	}
	return trees, artifacts, nil
}

func ArchiveDirectory(source, archive string) error {
	out, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	tw := tar.NewWriter(out)
	err = filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		if !info.IsDir() && !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("unsupported persistent file type: %s", relative)
		}
		header, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relative)
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			return closeErr
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return out.Sync()
}

func RestoreRuntimeTrees(root string, r RuntimeState) error {
	targets := runtimeTreeTargets()
	for _, tree := range r.Trees {
		target := targets[tree.Name]
		if target == "" {
			return fmt.Errorf("unknown recovery tree")
		}
		if err := RestoreDirectory(filepath.Join(root, tree.Artifact), target); err != nil {
			return fmt.Errorf("restore %s: %w", tree.Name, err)
		}
	}
	return nil
}

// RestoreDirectory stages the tree with original numerical ownership and modes.
// Existing identical files (including staged signed metadata) are accepted.
// Conflicting data on the destination is refused, including on partial retries.
func RestoreDirectory(archive, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0750); err != nil {
		return err
	}
	staged, err := os.MkdirTemp(filepath.Dir(target), ".zon-tree-recovery-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	if err := extractDirectory(archive, staged); err != nil {
		return err
	}
	return mergeDirectory(staged, target)
}
func extractDirectory(archive, root string) error {
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	tr := tar.NewReader(file)
	type directory struct {
		path   string
		header tar.Header
	}
	var directories []directory
	seen := map[string]bool{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(header.Name)
		if !filepath.IsLocal(name) || seen[name] || (name == "." && header.Typeflag != tar.TypeDir) || header.Uid < 0 || header.Gid < 0 {
			return fmt.Errorf("unsafe recovery tree member")
		}
		seen[name] = true
		path := filepath.Join(root, name)
		if name != "." {
			if err := safeParents(root, name); err != nil {
				return err
			}
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(path, 0700); err != nil {
				return err
			}
			directories = append(directories, directory{path, *header})
		case tar.TypeReg, tar.TypeRegA:
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			if err := restoreTreeMode(path, header, false); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(header.Linkname, path); err != nil {
				return err
			}
			if err := os.Lchown(path, header.Uid, header.Gid); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported recovery tree entry")
		}
	}
	for i := len(directories) - 1; i >= 0; i-- {
		d := directories[i]
		if err := restoreTreeMode(d.path, &d.header, true); err != nil {
			return err
		}
	}
	return nil
}
func safeParents(root, name string) error {
	current := root
	for _, part := range strings.Split(filepath.Dir(name), string(filepath.Separator)) {
		if part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0700); err != nil {
				return err
			}
			continue
		}
		if err != nil || !info.IsDir() {
			return fmt.Errorf("unsafe recovery parent")
		}
	}
	return nil
}
func restoreTreeMode(path string, h *tar.Header, dir bool) error {
	if err := os.Chown(path, h.Uid, h.Gid); err != nil {
		return err
	}
	mode := h.FileInfo().Mode() & os.ModePerm
	if dir {
		mode |= h.FileInfo().Mode() & (os.ModeSetgid | os.ModeSticky)
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return os.Chtimes(path, h.ModTime, h.ModTime)
}
func mergeDirectory(source, target string) error {
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		return os.Rename(source, target)
	} else if err != nil {
		return err
	}
	// Preflight every existing member before publishing any new files.
	if err := filepath.WalkDir(source, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		dest := filepath.Join(target, rel)
		if rel != "." {
			if err := existingParents(target, rel); err != nil {
				return err
			}
		}
		info, err := os.Lstat(dest)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if e.IsDir() && info.IsDir() {
			return nil
		}
		if e.Type()&os.ModeSymlink != 0 && info.Mode()&os.ModeSymlink != 0 {
			a, err := os.Readlink(path)
			if err != nil {
				return err
			}
			b, err := os.Readlink(dest)
			if err == nil && a == b {
				return nil
			}
		}
		if e.Type().IsRegular() && info.Mode().IsRegular() {
			a, err := ChecksumFile(path)
			if err != nil {
				return err
			}
			b, err := ChecksumFile(dest)
			if err == nil && a == b {
				return nil
			}
		}
		return fmt.Errorf("recovery target has conflicting data at %s", rel)
	}); err != nil {
		return err
	}
	return filepath.WalkDir(source, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dest := filepath.Join(target, rel)
		if _, err := os.Lstat(dest); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		if e.IsDir() {
			info, err := e.Info()
			if err != nil {
				return err
			}
			h, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				h.Uid = int(stat.Uid)
				h.Gid = int(stat.Gid)
			}
			if err := os.Mkdir(dest, 0700); err != nil {
				return err
			}
			return restoreTreeMode(dest, h, true)
		}
		return os.Rename(path, dest)
	})
}
func existingParents(root, name string) error {
	current := root
	for _, part := range strings.Split(filepath.Dir(name), string(filepath.Separator)) {
		if part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil || !info.IsDir() {
			return fmt.Errorf("unsafe existing recovery parent")
		}
	}
	return nil
}
