package vpn

import (
	"context"
	"crypto/sha256"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// Keep these pins in sync with Microsoft's WireGuard.WireGuard manifest
// and the matching MSIs from download.wireguard.com/windows-client/.
const wireGuardVersion = "1.1.1"

// setupPlan checks the native OS architecture even under x64 emulation.
// Only the two release architectures have an approved installer.
func setupPlan(_ Config) (Setup, error) {
	var plan Setup
	for _, name := range []string{"wireguard", "wg"} {
		if _, err := wireGuardTool(name); err != nil {
			plan.Missing = append(plan.Missing, name+".exe")
		}
	}
	if len(plan.Missing) == 0 {
		return plan, nil
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return plan, errAdministrator
	}
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		return plan, fmt.Errorf("cannot detect Windows architecture: %w", err)
	}
	var arch, digest string
	switch native {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		arch, digest = "amd64", "7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		arch, digest = "arm64", "8336335c738d4aff040fa9d11b752da65a80b6f41d3262d6ba5e82f97ebd1bd4"
	default:
		return plan, errors.New("automatic WireGuard setup requires x64 or ARM64 Windows")
	}
	plan.Method = "WireGuard for Windows " + wireGuardVersion + " (" + arch + ") from download.wireguard.com"
	plan.install = func(ctx context.Context) error {
		msi, err := downloadMSI(ctx, arch, digest)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return installMSI(msi)
	}
	return plan, nil
}

// downloadMSI accepts only the pinned installer bytes. No redirects, profile
// fields, local paths or credentials enter the request.
func downloadMSI(ctx context.Context, arch, digest string) ([]byte, error) {
	client := http.Client{
		Timeout:       2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	url := "https://download.wireguard.com/windows-client/wireguard-" + arch + "-" + wireGuardVersion + ".msi"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading WireGuard: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("WireGuard download returned HTTP %d", resp.StatusCode)
	}
	const maxSize = 16 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return nil, errors.New("WireGuard installer failed SHA-256 verification")
	}
	return data, nil
}

// installMSI stages the verified bytes under Program Files, outside user
// writable TEMP. Wait for Windows Installer without launching a tray app.
func installMSI(data []byte) error {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(root, "sskeys-wireguard-")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	path := filepath.Join(dir, "wireguard.msi")
	defer os.Remove(path)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(system, "msiexec.exe"), "/i", path, "/quiet", "/norestart", "DO_NOT_LAUNCH=1")
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 3010 {
			return errors.New("WireGuard requires a Windows restart before use")
		}
		return fmt.Errorf("Windows Installer: %w", err)
	}
	return nil
}
