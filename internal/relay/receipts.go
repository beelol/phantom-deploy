package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The receipt key survives alias changes, code changes and fresh event IDs.
// A resubmission with a different Apple build gets a separate receipt.
func receiptName(r *Release) string {
	c := r.Candidate
	hash := sha256.Sum256([]byte(c.AppID + "\x00" + strings.ToLower(c.VersionID) + "\x00" + c.BuildID))
	return hex.EncodeToString(hash[:]) + ".receipt"
}

func checkDirectory(dir string) error {
	file, err := os.CreateTemp(dir, ".probe-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Close(); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// Reserve before the only side effect. Even a crash between enqueue and
// recording its result must leave a visible hold for operator reconciliation.
func reserve(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = writeStatus(f, "reserved"); err != nil {
		return false, err
	}
	return true, syncDirectory(filepath.Dir(path))
}

func record(path, status string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return writeStatus(f, status)
}

func writeStatus(f *os.File, status string) error {
	_, err := f.WriteString(time.Now().UTC().Format(time.RFC3339) + " " + status + "\n")
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
