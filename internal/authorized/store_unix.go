//go:build !windows

package authorized

import (
	"io/fs"
	"os"
	"syscall"
)

// Refuse any directory or file another user could replace or edit.
// Regular files must have just one name.
func safe(_ string, info fs.FileInfo, f *os.File) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0022 == 0 && (f == nil || stat.Nlink == 1)
}
