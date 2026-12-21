package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/50UM3N/sskeys/internal/release"
)

// Only a registered per-user Windows installation provides these hooks.
// Portable binaries, direct commands and offline sessions never auto-update.
type installation struct {
	dir      string
	auto     bool
	elevated bool
	last     time.Time
	setAuto  func(bool) error
	checked  func(time.Time) error
	launch   func(string, string) error
}

type pendingUpdate struct {
	path, digest, tag string
	automatic         bool
	file              os.FileInfo
}

func (a *app) updateSettings(setup *installation) error {
	field("Installed", setup.dir)
	if setup.elevated {
		return errors.New("open sskeys without administrator privileges to manage updates")
	}
	if setup.auto {
		field("Updates", "Automatic   Once a day when opening the menu")
	} else {
		field("Updates", "Manual   9 to check GitHub")
	}
	if !a.tty {
		return nil
	}
	prompt := "Enable automatic Windows updates from GitHub on exit?"
	if setup.auto {
		prompt = "Turn off automatic Windows updates?"
	}
	ok, err := a.confirm(prompt)
	if err != nil || !ok {
		return err
	}
	enable := !setup.auto
	if err = setup.setAuto(enable); err != nil {
		return err
	}
	if !enable && a.update != nil && a.update.automatic {
		a.update.discard()
		a.update = nil
		fmt.Println("  Pending update cancelled.")
	}
	fmt.Println("  Update preference saved.")
	return nil
}

// automaticUpdate runs only on interactive menu entry with explicit opt-in.
// The short metadata deadline keeps startup bounded when GitHub is offline.
func (a *app) automaticUpdate(setup *installation) {
	if setup == nil || setup.elevated || a.localOnly || !a.tty {
		return
	}
	s, err := a.boxSettings()
	if err != nil || s.Offline {
		return
	}
	now := time.Now()
	if !setup.auto || !setup.last.After(now) && now.Sub(setup.last) < 24*time.Hour {
		return
	}
	if err := setup.checked(now); err != nil {
		fmt.Println("  Cannot save the update check time. Use 9 to check manually.")
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 4*time.Second)
	defer cancel()
	info, err := release.Latest(ctx)
	if err != nil {
		fmt.Println("  Update check unavailable. Use 9 to retry.")
		return
	}
	if yes, err := newer(info.Tag, version); err != nil || !yes {
		return
	}
	if s.IP != "" && !a.health.acceptsCLI(info.Tag) {
		field("Update", info.Tag+"   Check Box compatibility before updating with 9")
		return
	}
	if err := a.stageUpdate(setup, info); err != nil {
		fmt.Fprintln(os.Stderr, "  Update skipped:", err)
	} else {
		a.update.automatic = true
	}
}

// stageUpdate never touches the running executable. Setup is launched only
// after normal session and tunnel cleanup and a second integrity check.
func (a *app) stageUpdate(setup *installation, info release.Info) error {
	if setup.elevated {
		return errors.New("updates require a non-administrator terminal")
	}
	if a.update != nil {
		field("Update", a.update.tag+" already scheduled for exit")
		return nil
	}
	if ok, err := newer(info.Tag, version); err != nil || !ok {
		return errors.New("expected a newer release")
	}
	fmt.Println("  Downloading Windows setup for", info.Tag)
	tmp, err := os.CreateTemp(setup.dir, ".sskeys-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	ctx, cancel := context.WithTimeout(a.ctx, 2*time.Minute)
	defer cancel()
	sum, err := info.WindowsSetup(ctx, runtime.GOARCH, tmp)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	path := filepath.Join(setup.dir, "sskeys-update.exe")
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() {
		return errors.New("staged Windows setup is unavailable")
	}
	a.update = &pendingUpdate{path: path, digest: sum, tag: info.Tag, file: file}
	field("Update", info.Tag+" verified   Installs after normal exit")
	return nil
}

func (u pendingUpdate) install() error {
	setup := installedWindows()
	if setup == nil || setup.elevated || u.path != filepath.Join(setup.dir, "sskeys-update.exe") {
		return errors.New("Windows installation changed, open sskeys again to update")
	}
	if u.automatic && !setup.auto {
		u.discard()
		return nil
	}
	if err := setup.launch(u.path, u.digest); err != nil {
		return err
	}
	fmt.Println("  Windows setup started. Reopen sskeys after the update finishes.")
	return nil
}

// Another CLI may have staged its own copy in the meantime.
func (u pendingUpdate) discard() {
	if f, err := os.Lstat(u.path); err == nil && os.SameFile(u.file, f) {
		_ = os.Remove(u.path)
	}
}
