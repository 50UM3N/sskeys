package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
	"golang.org/x/term"
)

func cancelRequest(c *box.Client, token []byte, key ed25519.PrivateKey, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = c.Exchange(ctx, token, key, version, "cancel", id)
}

// waitApproval only builds links from the verified HTTPS endpoint and a
// validated request UUID. Polling never needs a browser token or password.
func (a *app) waitApproval(c *box.Client, s boxSettings, token []byte, key ed25519.PrivateKey, request box.Approval) (box.Approval, error) {
	url := "https://" + s.endpoint() + "/approve/device/" + request.RequestID
	heading("Approve this device")
	field("Device", box.DeviceName())
	fingerprint := sha256.Sum256(key.Public().(ed25519.PublicKey))
	field("Device ID", "SHA256:"+base64.RawStdEncoding.EncodeToString(fingerprint[:]))
	field("Match code", paint(accent, request.Code))
	fmt.Println("\n  Open this link on a trusted device with access to Box.\n  Check the device ID and code before approving.")
	fmt.Printf("  %s\n\n", paint("4;36", url))
	var input <-chan struct{}
	if a.tty {
		fmt.Println("  [O] Open browser   [C] Copy link   [B] Cancel")
		fd := int(os.Stdin.Fd())
		state, err := term.MakeRaw(fd)
		if err != nil {
			cancelRequest(c, token, key, request.RequestID)
			return box.Approval{}, err
		}
		defer term.Restore(fd, state)
		input = a.input.wait()
	}
	done := false
	defer func() {
		if !done {
			cancelRequest(c, token, key, request.RequestID)
		}
		if a.tty {
			fmt.Print("\r\n")
		}
	}()
	deadline := min(time.Until(request.ExpiresAt), 5*time.Minute)
	ctx, cancel := context.WithTimeout(a.ctx, deadline)
	defer cancel()
	pulse := time.NewTicker(time.Second)
	defer pulse.Stop()
	poll := time.NewTimer(3 * time.Second)
	defer poll.Stop()
	fmt.Print("  Waiting for approval...")
	for {
		select {
		case <-ctx.Done():
			if a.ctx.Err() != nil {
				return box.Approval{}, a.ctx.Err()
			}
			return box.Approval{}, errors.New("approval expired, sign in again for a new link")
		case <-input:
			for {
				b, err := a.in.ReadByte()
				if err != nil {
					return box.Approval{}, err
				}
				switch b {
				case 'b', 'B', 3, 4, 27:
					return box.Approval{}, errCancelled
				case 'o', 'O', 'c', 'C':
					copyLink := b == 'c' || b == 'C'
					if err := linkAction(ctx, url, copyLink); err != nil {
						fmt.Print("\r\n  Use the printed link in your browser.\r\n")
					} else if copyLink {
						fmt.Print("\r\n  Link copied.\r\n")
					}
				}
				if a.in.Buffered() == 0 {
					break
				}
			}
			input = a.input.wait()
		case <-pulse.C:
			if a.tty {
				left := max(0, int(time.Until(request.ExpiresAt).Seconds()))
				fmt.Printf("\r  Waiting for approval   %02d:%02d   ", left/60, left%60)
			}
		case <-poll.C:
			pollCtx, stop := context.WithTimeout(ctx, 5*time.Second)
			result, err := c.Exchange(pollCtx, token, key, version, "poll", request.RequestID)
			stop()
			if err != nil {
				return box.Approval{}, err
			}
			poll.Reset(3 * time.Second)
			switch result.Status {
			case "pending":
				continue
			case "ready":
				done = true
				return result, nil
			default:
				done = true
				return box.Approval{}, errors.New("approval denied or expired, check the request in Box Security")
			}
		}
	}
}

// linkAction opens a trusted HTTPS URL or copies non-secret text using a system
// handler. Avoid a shell, command interpolation and the operator's PATH.
func linkAction(ctx context.Context, url string, copyLink bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		dir := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if !filepath.IsAbs(dir) {
			return errors.New("no system directory")
		}
		cmd = exec.CommandContext(ctx, filepath.Join(dir, "rundll32.exe"), "url.dll,FileProtocolHandler", url)
		if copyLink {
			cmd = exec.CommandContext(ctx, filepath.Join(dir, "clip.exe"))
		}
	case "darwin":
		cmd = exec.CommandContext(ctx, "/usr/bin/open", url)
		if copyLink {
			cmd = exec.CommandContext(ctx, "/usr/bin/pbcopy")
		}
	default:
		cmd = exec.CommandContext(ctx, "/usr/bin/xdg-open", url)
		if copyLink {
			if os.Getenv("WAYLAND_DISPLAY") != "" {
				cmd = exec.CommandContext(ctx, "/usr/bin/wl-copy")
			} else {
				cmd = exec.CommandContext(ctx, "/usr/bin/xclip", "-selection", "clipboard")
			}
		}
	}
	if copyLink {
		cmd.Stdin = strings.NewReader(url)
	}
	return cmd.Run()
}
