package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/release"
)

func (a *app) install() error {
	if setup := installedWindows(); setup != nil {
		return a.updateSettings(setup)
	}
	source, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Join(a.home, ".local", "bin")
	name := "sskeys"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dest := filepath.Join(dir, name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if fi, err := os.Lstat(dest); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace %s", dest)
		}
		src, err := os.Stat(source)
		if err != nil {
			return err
		}
		if os.SameFile(src, fi) {
			fmt.Println("Already installed at", dest)
			return nil
		}
		ok, err := a.confirm("Replace " + dest + " with " + version + "?")
		if err != nil || !ok {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(dir, ".sskeys-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, src)
	if err == nil {
		err = tmp.Chmod(0755)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return err
	}
	fmt.Println("Installed", version, "at", dest)
	for _, part := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.Clean(part) == dir || runtime.GOOS == "windows" && strings.EqualFold(filepath.Clean(part), dir) {
			return nil
		}
	}
	if runtime.GOOS == "windows" {
		fmt.Println("Add the directory to your user Path in Environment Variables. For this PowerShell session run")
		fmt.Println(`  $env:Path = "$HOME\.local\bin;$env:Path"`)
	} else {
		fmt.Println("Add this to your shell profile and run it in this terminal")
		fmt.Println(`  export PATH="$HOME/.local/bin:$PATH"`)
	}
	return nil
}

func newer(latest, current string) (bool, error) {
	a, okLatest := release.Parse(latest)
	b, okCurrent := release.CLI(current)
	if !okLatest || !okCurrent {
		return false, errors.New("expected a release tag such as v1.0.0")
	}
	return a.Compare(b) > 0 || a == b && strings.HasSuffix(current, "-dev"), nil
}

// An explicit check exchanges no inventory or machine identifiers with GitHub.
func (a *app) checkUpdate() error {
	ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
	defer cancel()
	info, err := release.Latest(ctx)
	if err != nil {
		return err
	}
	available, err := newer(info.Tag, version)
	if err != nil {
		return err
	}
	fmt.Printf("Installed %s  |  Latest %s\n", version, info.Tag)
	if available {
		fmt.Println(info.Page())
		if setup := installedWindows(); setup != nil && a.tty && !a.localOnly {
			if setup.elevated {
				fmt.Println("  Open sskeys without administrator privileges to install this update.")
				return nil
			}
			if s, err := a.boxSettings(); err == nil && s.IP != "" && !a.health.acceptsCLI(info.Tag) {
				fmt.Println("  Compatibility with the configured Box is unconfirmed. Online access may require a Box update.")
			}
			ok, err := a.confirm("Download this Windows update and install it when you exit?")
			if err != nil || !ok {
				return err
			}
			return a.stageUpdate(setup, info)
		}
	} else {
		fmt.Println("No newer release available.")
	}
	return nil
}
