package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// Keep prompts legible in plain text. A redirected command and consoles
// without known ANSI support never receive terminal control sequences.
var color = term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("NO_COLOR") == "" &&
	os.Getenv("TERM") != "dumb" && (runtime.GOOS != "windows" ||
	os.Getenv("WT_SESSION") != "" || os.Getenv("TERM") != "")

const (
	accent  = "1;36"
	bold    = "1"
	muted   = "2"
	good    = "32"
	caution = "33"
)

// paint adds emphasis only after column widths have been calculated.
func paint(style, value string) string {
	if !color {
		return value
	}
	return "\x1b[" + style + "m" + value + "\x1b[0m"
}

// width follows terminal resizes between screens and keeps pipes predictable.
func width() int {
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 0 {
		return w
	}
	return 100
}

// heading starts a new section without clearing the user's scrollback.
func heading(title string) {
	fmt.Printf("\n  %s\n  %s\n", paint(accent, title), paint(muted, strings.Repeat("-", min(max(width()-4, 1), 64))))
}

// field aligns a short label and its value across status and detail screens.
func field(label, value string) {
	fmt.Printf("  %s  %s\n", paint(muted, fmt.Sprintf("%-11s", label)), value)
}
