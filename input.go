package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

var errCancelled = errors.New("cancelled")

// terminalInput lets an exit signal interrupt a blocked prompt on all three
// platforms. At most one read is pending. Cancellation ends this invocation
// and never hands the buffered reader to another prompt.
type terminalInput struct{ context.Context }

func (r terminalInput) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	buf := make([]byte, len(p))
	go func() {
		n, err := os.Stdin.Read(buf)
		done <- result{n, err}
	}()
	select {
	case <-r.Done():
		return 0, r.Err()
	case read := <-done:
		copy(p, buf[:read.n])
		clear(buf)
		return read.n, read.err
	}
}

// prompt keeps redirected transcripts readable even when the input is a pipe.
func (a *app) prompt(label string) {
	fmt.Printf("  %s %s ", label, paint(accent, ">"))
	if !a.tty {
		fmt.Println()
	}
}

// ask accepts :back only on ordinary terminal prompts. Secret values
// bypass this method and are never interpreted as menu commands.
func (a *app) ask(label, def string) (string, error) {
	if def != "" {
		label += paint(muted, " ["+def+"]")
	}
	a.prompt(label)
	line, err := a.in.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if a.tty && line == ":back" {
		return "", errCancelled
	}
	if line == "" {
		line = def
	}
	return line, nil
}

// checked retries only the invalid field on a terminal. Scripts fail on
// the first bad field so later input cannot shift into the wrong prompt.
func (a *app) checked(label, def string, check func(string) error) (string, error) {
	for {
		value, err := a.ask(label, def)
		if err != nil {
			return "", err
		}
		if err = check(value); err == nil || !a.tty {
			return value, err
		}
		fmt.Fprintln(os.Stderr, "  "+err.Error())
	}
}

// confirm defaults to declining the action.
func (a *app) confirm(label string) (bool, error) {
	s, err := a.checked(label+" (y/N)", "", func(s string) error {
		switch strings.ToLower(s) {
		case "", "yes", "no", "y", "n":
			return nil
		}
		return errors.New("enter y or n")
	})
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"), err
}

// Keep echo disabled throughout a multi-line paste, including blank lines.
// Raw mode also lets us handle Ctrl-C here and restore the terminal on exit.
func (a *app) secret(label string, multiline bool) ([]byte, error) {
	if a.tty {
		fd := int(os.Stdin.Fd())
		state, err := term.MakeRaw(fd)
		if err != nil {
			return nil, err
		}
		defer term.Restore(fd, state)
	} else {
		fmt.Fprintln(os.Stderr, "  No native terminal detected. Input may be visible.")
		label = strings.Replace(label, "hidden", "echo unknown", 1)
	}
	a.prompt(label)
	if a.tty {
		defer fmt.Print("\r\n")
	}
	var data []byte
	start := 0
	var prev byte
	for {
		b, err := a.in.ReadByte()
		if err != nil {
			clear(data)
			return nil, err
		}
		if !a.tty && b == '\r' {
			continue
		}
		if b == '\n' && prev == '\r' {
			prev = b
			continue
		}
		prev = b
		switch b {
		case 3, 4:
			clear(data)
			return nil, errCancelled
		case 8, 127:
			if len(data) > start {
				_, size := utf8.DecodeLastRune(data[start:])
				clear(data[len(data)-size:])
				data = data[:len(data)-size]
			}
		case '\r', '\n':
			if !multiline {
				return data, nil
			}
			if bytes.Equal(bytes.TrimSpace(data[start:]), []byte("END")) {
				return data[:start], nil
			}
			data = append(data, '\n')
			start = len(data)
		default:
			data = append(data, b)
		}
		if len(data) > 65540 {
			clear(data)
			return nil, errors.New("input too long")
		}
	}
}

// passphrase asks twice. Only local creation without a required validator
// allows an empty passphrase, with an explicit confirmation.
func (a *app) passphrase(label string, required func([]byte) error) ([]byte, error) {
	for {
		pass, err := a.secret(label, false)
		if err != nil {
			return nil, err
		}
		if required != nil {
			if err := required(pass); err != nil {
				clear(pass)
				if !a.tty {
					return nil, err
				}
				fmt.Fprintln(os.Stderr, "  "+err.Error())
				continue
			}
		} else if len(pass) == 0 {
			ok, err := a.confirm("Save this private key without a passphrase?")
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, errCancelled
			}
			return pass, nil
		}
		again, err := a.secret("Repeat passphrase", false)
		match := bytes.Equal(pass, again)
		clear(again)
		if err != nil {
			clear(pass)
			return nil, err
		}
		if match {
			return pass, nil
		}
		clear(pass)
		if !a.tty {
			return nil, errors.New("passphrases do not match")
		}
		fmt.Fprintln(os.Stderr, "  Passphrases differ. Enter both again, or press Ctrl+C to cancel.")
	}
}
