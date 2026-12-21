package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/release"
)

func (a *app) install() error {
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

const repository = "50UM3N/sskeys"

func newer(latest, current string) (bool, error) {
	a, okLatest := release.Parse(latest)
	b, okCurrent := release.CLI(current)
	if !okLatest || !okCurrent {
		return false, errors.New("expected a release tag such as v1.0.0")
	}
	return a.Compare(b) > 0 || a == b && strings.HasSuffix(current, "-dev"), nil
}

// An explicit check exchanges no inventory or machine identifiers with GitHub.
func checkUpdate() error {
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("https://api.github.com/repos/" + repository + "/releases/latest")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("no public release found for " + repository + " yet")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	var release struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&release); err != nil {
		return err
	}
	available, err := newer(release.Tag, version)
	if err != nil {
		return err
	}
	fmt.Printf("Installed %s  |  Latest %s\n", version, release.Tag)
	if available {
		fmt.Println("Run the bootstrap script with install to update, or download from")
		fmt.Printf("https://github.com/%s/releases/tag/%s\n", repository, release.Tag)
	} else {
		fmt.Println("No newer release available.")
	}
	return nil
}
