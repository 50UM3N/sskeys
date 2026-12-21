package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const installerKey = `Software\sskeys\Installer`

// A portable copy must not inherit another copy's update preference. Never
// launch per-user code as an administrator or take a command from the registry.
func installedWindows() *installation {
	root, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return nil
	}
	dir := filepath.Join(root, "Programs", "sskeys")
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, filepath.Join(dir, "sskeys.exe")) {
		return nil
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || !strings.EqualFold(dir, resolved) {
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, installerKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	saved, _, err := k.GetStringValue("InstallDir")
	if err != nil || !strings.EqualFold(dir, saved) {
		return nil
	}
	tag, _, err := k.GetStringValue("Version")
	if err != nil || tag != version {
		return nil
	}
	enabled, kind, _ := k.GetIntegerValue("AutoUpdate")
	previous, _, _ := k.GetStringValue("LastCheck")
	last, _ := time.Parse(time.RFC3339, previous)
	return &installation{
		elevated: windows.GetCurrentProcessToken().IsElevated(),
		dir:      dir, auto: enabled == 1 && kind == registry.DWORD, last: last,
		setAuto: func(enable bool) error {
			return writeSetting(func(k registry.Key) error {
				var value uint32
				if enable {
					value = 1
				}
				return k.SetDWordValue("AutoUpdate", value)
			})
		},
		checked: func(now time.Time) error {
			return writeSetting(func(k registry.Key) error {
				return k.SetStringValue("LastCheck", now.UTC().Format(time.RFC3339))
			})
		},
		launch: launchSetup,
	}
}

func writeSetting(write func(registry.Key) error) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, installerKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return write(k)
}

// Keep a read-only sharing handle open from verification through process
// creation so the staged installer cannot be replaced during that interval.
func launchSetup(path, expected string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return errors.New("invalid Windows installer file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("Windows installer changed after download")
	}
	cmd := exec.Command(path, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOCLOSEAPPLICATIONS",
		"/NORESTARTAPPLICATIONS", "/SP-", "/UPDATE", "/WAITPID="+strconv.Itoa(os.Getpid()))
	cmd.Dir = filepath.Dir(path)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
