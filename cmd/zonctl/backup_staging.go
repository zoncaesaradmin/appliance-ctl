package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const backupStagingJournal = "ha-backup-staging.json"
const backupPlaintextPrefix = ".zon-recovery-plaintext-"

type backupStagingRecord struct {
	Path   string `json:"path"`
	Parent string `json:"parent"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

func portableBackupStaging(stateDir, destination string) (string, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(destination))
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(filepath.Join(stateDir, backupStagingJournal)); !os.IsNotExist(err) {
		return "", errors.New("unreconciled portable backup plaintext staging exists")
	}
	root, err := os.MkdirTemp(parent, backupPlaintextPrefix)
	if err != nil {
		return "", err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(root)
		}
	}()
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int(stat.Uid) != os.Geteuid() {
		return "", errors.New("portable backup staging is not a protected owner directory")
	}
	record := backupStagingRecord{Path: root, Parent: parent, Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
	if err := writeRecoveryJournal(filepath.Join(stateDir, backupStagingJournal), record); err != nil {
		return "", err
	}
	success = true
	return root, nil
}

// Cleanup can run only under the existing host-wide lifecycle lock after the
// writer fence has been reconciled. Delete exactly the protected recorded
// directory, never an arbitrary path or a replacement with a different inode.
func cleanupPortableBackupStaging(stateDir string) error {
	journal := filepath.Join(stateDir, backupStagingJournal)
	data, err := os.ReadFile(journal)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var record backupStagingRecord
	if json.Unmarshal(data, &record) != nil || !filepath.IsAbs(record.Path) || record.Path != filepath.Clean(record.Path) ||
		filepath.Dir(record.Path) != record.Parent || !strings.HasPrefix(filepath.Base(record.Path), backupPlaintextPrefix) || record.Inode == 0 {
		return errors.New("invalid portable backup staging identity")
	}
	parent, err := filepath.EvalSymlinks(record.Parent)
	if err != nil || parent != record.Parent {
		return errors.New("portable backup staging parent identity changed")
	}
	info, err := os.Lstat(record.Path)
	if os.IsNotExist(err) {
		return removeBackupJournal(journal)
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int(stat.Uid) != os.Geteuid() || uint64(stat.Dev) != record.Device || uint64(stat.Ino) != record.Inode {
		return fmt.Errorf("portable backup staging identity changed; inspect the protected staging directory")
	}
	if err := os.RemoveAll(record.Path); err != nil {
		return err
	}
	return removeBackupJournal(journal)
}
