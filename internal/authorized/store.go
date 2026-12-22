package authorized

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/50UM3N/sskeys/internal/private"
)

const (
	name    = "authorized_keys"
	maxSize = 4 << 20
)

var (
	errUnsafe  = errors.New("check ownership and permissions on your home, .ssh and authorized_keys, and remove links before continuing")
	errChanged = errors.New("authorized_keys or its directory changed, review again")
)

// Snapshot is bound to a specific home, directory and file. No path is
// created until the operator has approved an actual change.
type Snapshot struct {
	home      string
	dir, file fs.FileInfo
	data      []byte
}

func directory(path string) (*os.Root, fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() || !safe(path, info, nil) {
		return nil, nil, errUnsafe
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, nil, errUnsafe
	}
	return root, actual, nil
}

func (s *Snapshot) read(root *os.Root) error {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return errors.New("expected a regular authorized_keys file of at most 4 MiB")
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !safe(f.Name(), actual, f) {
		return errUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize || bytes.IndexByte(data, 0) >= 0 {
		return errors.New("cannot safely read authorized_keys, expected a text file of at most 4 MiB")
	}
	s.file, s.data = actual, data
	return nil
}

// Read does not follow a linked home, .ssh, or key file. In particular,
// a missing .ssh directory is distinct from an inaccessible one.
func Read(home string) (*Snapshot, error) {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Dir(home) == home {
		return nil, errUnsafe
	}
	base, _, err := directory(home)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	s := &Snapshot{home: home}
	root, dir, err := directory(filepath.Join(home, ".ssh"))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	s.dir = dir
	if err = s.read(root); err != nil {
		return nil, err
	}
	return s, nil
}

// commit runs under the same lock as other sskeys writes. Pin the verified
// directory, recheck identity and exact bytes after staging, then replace
// atomically. First creation uses an exclusive link to avoid clobbering a
// concurrently installed file.
func (s *Snapshot) commit(next []byte) error {
	if len(next) > maxSize {
		return errors.New("authorized_keys would exceed 4 MiB")
	}
	base, _, err := directory(s.home)
	if err != nil {
		return err
	}
	defer base.Close()
	path := filepath.Join(s.home, ".ssh")
	if s.dir == nil {
		if err := base.Mkdir(".ssh", 0700); err != nil {
			return errChanged
		}
		if err := private.Dir(path); err != nil {
			return err
		}
	}
	root, info, err := directory(path)
	if err != nil {
		return err
	}
	defer root.Close()
	if s.dir != nil && !os.SameFile(s.dir, info) {
		return errChanged
	}
	temp, err := private.Stage(root, next)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	now := new(Snapshot)
	if err := now.read(root); err != nil {
		return err
	}
	current, err := base.Lstat(".ssh")
	if err != nil || !os.SameFile(current, info) || (s.file == nil) != (now.file == nil) ||
		s.file != nil && !os.SameFile(s.file, now.file) || !bytes.Equal(s.data, now.data) {
		return errChanged
	}
	if s.file == nil {
		return root.Link(temp, name)
	}
	return root.Rename(temp, name)
}
