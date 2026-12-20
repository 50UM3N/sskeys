package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

func (a *app) ask(label, def string) (string, error) {
	if def != "" {
		label += " [" + def + "]"
	}
	fmt.Print(label, " > ")
	line, err := a.in.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		line = def
	}
	return line, nil
}

func (a *app) confirm(label string) (bool, error) {
	s, err := a.ask(label+" (y/N)", "")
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
		fmt.Println("No native terminal detected. Input may be visible. Use a native terminal for secrets.")
		label = strings.Replace(label, "hidden", "echo unknown", 1)
	}
	fmt.Print(label, " > ")
	defer fmt.Print("\r\n")
	var data []byte
	start := 0
	var prev byte
	for {
		b, err := a.in.ReadByte()
		if err != nil {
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
			return nil, errors.New("cancelled")
		case 8, 127:
			if len(data) > start {
				_, size := utf8.DecodeLastRune(data[start:])
				data = data[:len(data)-size]
			}
		case '\r', '\n':
			if !multiline {
				return data, nil
			}
			if string(bytes.TrimSpace(data[start:])) == "END" {
				return data[:start], nil
			}
			data = append(data, '\n')
			start = len(data)
		default:
			data = append(data, b)
		}
		if len(data) > 65540 {
			return nil, errors.New("input too long")
		}
	}
}

func (a *app) passphrase() ([]byte, error) {
	pass, err := a.secret("Key passphrase (hidden, Enter for none)", false)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		ok, err := a.confirm("Save this private key without a passphrase?")
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("cancelled")
		}
	} else {
		again, err := a.secret("Repeat passphrase", false)
		defer clear(again)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pass, again) {
			return nil, errors.New("passphrases do not match")
		}
	}
	return pass, nil
}
