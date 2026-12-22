// Package private protects the current user's local SSH and WireGuard state.
package private

import (
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Stage writes a private sibling via the caller's pinned directory. The
// caller compares the original file again before committing and cleans up
// the returned name if the commit fails.
func Stage(dir *os.Root, data []byte) (string, error) {
	name := ".sskeys-" + rand.Text()
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	if err := save(f, data); err != nil {
		dir.Remove(name)
		return "", err
	}
	return name, nil
}

// Dir prepares a directory owned exclusively by this application.
func Dir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("expected a private directory at %s", path)
	}
	return protect(path, true)
}

// Read refuses to follow a link or read from a device.
func Read(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 4<<20 {
		return nil, fmt.Errorf("expected a regular file under 4 MiB at %s", path)
	}
	return os.ReadFile(path)
}

// Create never overwrites a key, even if the registry is missing.
func Create(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := save(f, data); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// Write stages a private file in the destination directory before replacing it.
func Write(path string, data []byte) error {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to replace %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sskeys-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := save(f, data); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func save(f *os.File, data []byte) error {
	err := protect(f.Name(), false)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Lock serializes changes across concurrent CLI sessions. Closing releases it
// even if the process exited without running its deferred cleanup.
func Lock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = tryLock(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot lock sskeys state (another session may be editing it): %w", err)
	}
	return f, nil
}
