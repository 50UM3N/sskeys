package vpn

import (
	"context"
	"os/exec"
	"time"
)

// Access to other WireGuard public identities can require privileges.
// Interface and prefix checks remain mandatory when wg is unavailable.
func wireGuardIdentities(localKey string) string {
	if localKey == "" {
		return ""
	}
	wg, err := wireGuardTool("wg")
	if err != nil {
		return ""
	}
	return readStatus(wg, "show", "all", "public-key")
}

// readStatus runs a best-effort read-only query with a fixed executable,
// no shell, no prompts and a short limit. Never expose command diagnostics.
func readStatus(path string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}
