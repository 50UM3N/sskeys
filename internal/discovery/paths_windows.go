package discovery

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

var deviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(\.|$)`)

// Validate paths lexically, before any drive or file lookup. UNC shares,
// device namespaces, drive-relative names and alternate streams are invalid.
func localName(name string) bool {
	if vol := filepath.VolumeName(name); vol != "" {
		if len(vol) != 2 || vol[1] != ':' || !filepath.IsAbs(name) {
			return false
		}
		letter := vol[0] | 0x20
		if letter < 'a' || letter > 'z' {
			return false
		}
		name = name[3:]
	}
	if strings.ContainsAny(name, ":<>\"|") || !filepath.IsLocal(name) {
		return false
	}
	for component := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		if component != "." && (strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") || deviceName.MatchString(component)) {
			return false
		}
	}
	return true
}

// Only run after the user has selected a directory or approved one file.
func localDrive(dir string) bool {
	volume, err := windows.UTF16PtrFromString(filepath.VolumeName(dir) + "\\")
	if err != nil {
		return false
	}
	switch windows.GetDriveType(volume) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
		return true
	}
	return false
}

func linked(info fs.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func singleLink(f *os.File, _ fs.FileInfo) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1
}
