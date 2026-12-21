//go:build linux || darwin

package vpn

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// ExternalUp never elevates to discover a tunnel. Failure to list
// independently managed interfaces is not evidence that Box is offline.
func ExternalUp() bool {
	wg, err := wireGuardTool("wg")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, wg, "show", "interfaces").Output()
	return err == nil && len(strings.Fields(string(out))) > 0
}
