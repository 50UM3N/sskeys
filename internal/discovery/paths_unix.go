//go:build !windows

package discovery

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
)

func localName(name string) bool {
	// A foreign drive or share in a copied config needs manual location.
	return !strings.ContainsAny(name, "\\:")
}

func localDrive(string) bool { return true }

func linked(info fs.FileInfo) bool { return info.Mode()&fs.ModeSymlink != 0 }

func singleLink(_ *os.File, info fs.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Stat_t)
	return ok && data.Nlink == 1
}
