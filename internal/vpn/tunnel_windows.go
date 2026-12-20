package vpn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A tunnel service may reload the user-owned file as SYSTEM at boot. Refuse
// to start if the machine allows hooks, even though Parse always rejects them.
// Leave status and removal available so an existing service can be stopped.
func canStart() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\WireGuard`, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot verify WireGuard script policy: %w", err)
	}
	defer key.Close()
	enabled, _, err := key.GetIntegerValue("DangerousScriptExecution")
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot read DangerousScriptExecution: %w", err)
	}
	if enabled == 1 {
		return errors.New("disable WireGuard DangerousScriptExecution before connecting with sskeys")
	}
	return nil
}

// wireGuardTool uses the official installation directory even in an elevated
// terminal. A PATH entry could otherwise replace the service executable.
func wireGuardTool(name string) (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "WireGuard", name+".exe")
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("install WireGuard for Windows in Program Files")
	}
	return path, nil
}

// WireGuard replaces stopped services during installation. Check the original
// profile path even if the interface is down so another user's service survives.
func serviceInstalled(path string) (bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\WireGuardTunnel$`+tunnel, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer key.Close()
	wireguard, err := wireGuardTool("wireguard")
	if err != nil {
		return false, err
	}
	line, _, err := key.GetStringValue("ImagePath")
	if err != nil {
		return false, err
	}
	args, err := windows.DecomposeCommandLine(line)
	if err != nil || len(args) != 3 || !strings.EqualFold(args[0], wireguard) ||
		args[1] != "/tunnelservice" || !strings.EqualFold(args[2], path) {
		return false, errors.New("another WireGuard service uses the name sskeys, leaving it unchanged")
	}
	return true, nil
}

func (q query) activeInterface(path string) (string, bool, error) {
	installed, err := serviceInstalled(path)
	if err != nil || !installed {
		return "", false, err
	}
	list, err := q.show("interfaces")
	if err != nil {
		return "", true, err
	}
	for _, name := range strings.Fields(list) {
		if strings.EqualFold(name, tunnel) {
			return tunnel, true, nil
		}
	}
	return "", true, nil
}

func (query) show(args ...string) (string, error) {
	wg, err := wireGuardTool("wg")
	if err != nil {
		return "", err
	}
	text, err := run("", true, wg, append([]string{"show"}, args...)...)
	if err != nil {
		return "", fmt.Errorf("cannot query WireGuard, try a terminal running as Administrator: %w", err)
	}
	return text, nil
}

func switchTunnel(path string, _ Config, up bool) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("start a terminal as Administrator to change the WireGuard tunnel")
	}
	wireguard, err := wireGuardTool("wireguard")
	if err != nil {
		return err
	}
	action, target := "/uninstalltunnelservice", tunnel
	if up {
		action, target = "/installtunnelservice", path
	}
	if _, err = run("", false, wireguard, action, target); err != nil {
		return fmt.Errorf("WireGuard %s failed, check the WireGuard log: %w", action, err)
	}
	if !up {
		deadline := time.Now().Add(10 * time.Second)
		for {
			installed, err := serviceInstalled(path)
			if err != nil || !installed {
				return err
			}
			if time.Now().After(deadline) {
				return errors.New("WireGuard service is still stopping, check its status before replacing the profile")
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}
