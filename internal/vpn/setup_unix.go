//go:build linux || darwin

package vpn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// setupPlan uses only fixed executable paths and package names. A profile
// cannot select a repository, command, option or installation location.
func setupPlan(cfg Config) (Setup, error) {
	var plan Setup
	check := func(tool string) {
		if _, err := wireGuardTool(tool); err != nil {
			plan.Missing = append(plan.Missing, tool)
		}
	}
	check("wg")
	check("wg-quick")
	if runtime.GOOS == "darwin" {
		check("wireguard-go")
	} else {
		check("bash")
		check("ip")
		if cfg.DNS != "" {
			check("resolvconf")
		}
		if _, err := wireGuardTool("iptables-restore"); cfg.FullTunnel && err != nil {
			check("nft")
		}
	}
	if os.Geteuid() != 0 {
		if _, err := exec.LookPath("/usr/bin/sudo"); err != nil {
			plan.Missing = append(plan.Missing, "sudo")
			return plan, errors.New("this account needs sudo to configure the WireGuard tunnel")
		}
	}
	if len(plan.Missing) == 0 {
		return plan, nil
	}
	if runtime.GOOS == "darwin" {
		return macSetup(plan)
	}
	return linuxSetup(plan)
}

// macSetup keeps Homebrew under the logged-in user. Its wireguard-tools
// formula supplies both wireguard-go and the newer Bash used by wg-quick.
func macSetup(plan Setup) (Setup, error) {
	for _, path := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if _, err := exec.LookPath(path); err == nil && os.Geteuid() != 0 {
			plan.Method = "Homebrew · wireguard-tools"
			plan.install = func(context.Context) error {
				return packageCommand(path, false, "install", "wireguard-tools")
			}
			return plan, nil
		}
	}
	if _, err := exec.LookPath("/opt/local/bin/port"); err == nil {
		plan.Method = "MacPorts · wireguard-tools and wireguard-go"
		plan.install = func(context.Context) error {
			return packageCommand("/opt/local/bin/port", true, "install", "wireguard-tools", "wireguard-go")
		}
		return plan, nil
	}
	return plan, errors.New("automatic setup needs Homebrew under your normal account or MacPorts")
}

// linuxSetup installs only the missing pieces of wg-quick. Refresh APT
// metadata on minimal machines and refuse removals when adding a DNS helper.
func linuxSetup(plan Setup) (Setup, error) {
	type manager struct {
		path, ip, dns string
		args          []string
	}
	for _, m := range []manager{
		{"/usr/bin/apt-get", "iproute2", "openresolv", []string{"install", "--no-remove", "-y"}},
		{"/usr/bin/dnf", "iproute", "systemd-resolved", []string{"install", "-y"}},
		{"/usr/bin/pacman", "iproute2", "openresolv", []string{"-S", "--needed", "--noconfirm"}},
		{"/usr/bin/zypper", "iproute2", "openresolv", []string{"--non-interactive", "install"}},
		{"/sbin/apk", "iproute2", "openresolv", []string{"add"}},
	} {
		if _, err := exec.LookPath(m.path); err != nil {
			continue
		}
		names := map[string]string{
			"wg": "wireguard-tools", "wg-quick": "wireguard-tools",
			"bash": "bash", "ip": m.ip, "resolvconf": m.dns, "nft": "nftables",
		}
		var packages []string
		for _, tool := range plan.Missing {
			name := names[tool]
			if !slices.Contains(packages, name) {
				packages = append(packages, name)
			}
		}
		plan.Method = filepath.Base(m.path) + " · " + strings.Join(packages, ", ")
		plan.install = func(ctx context.Context) error {
			if m.path == "/usr/bin/apt-get" {
				if err := packageCommand(m.path, true, "update"); err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			return packageCommand(m.path, true, append(m.args, packages...)...)
		}
		return plan, nil
	}
	return plan, errors.New("automatic setup needs apt, dnf, pacman, zypper or apk on this system")
}

// packageCommand runs in the foreground. Only an installer requiring system
// access is elevated. The CLI's buffered input and saved profile stay private.
func packageCommand(path string, privileged bool, args ...string) error {
	name := filepath.Base(path)
	if privileged && os.Geteuid() != 0 {
		args = append([]string{"--", path}, args...)
		path = "/usr/bin/sudo"
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
