package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// selectRows starts with every row unchecked, including an identity that
// previously synced. An empty answer or interrupted selection never means all.
func (a *app) selectRows(title string, rows []string) ([]bool, error) {
	return a.selectDetailedRows(title, rows, nil)
}

// In line mode, show details inline. In a terminal keep the list compact
// and allow inspection of a highlighted group without selecting anything.
func (a *app) selectDetailedRows(title string, rows []string, details [][]string) ([]bool, error) {
	heading(title)
	if len(rows) == 0 {
		return nil, errCancelled
	}
	chosen := make([]bool, len(rows))
	setAll := func(value bool) {
		for i := range chosen {
			chosen[i] = value
		}
	}
	selected := func() ([]bool, error) {
		for _, v := range chosen {
			if v {
				return chosen, nil
			}
		}
		return nil, errCancelled
	}
	w, h, _ := term.GetSize(int(os.Stdout.Fd()))
	fd := int(os.Stdin.Fd())
	var state *term.State
	if a.tty && color && w >= 56 && h >= 10 {
		state, _ = term.MakeRaw(fd)
	}
	if state == nil {
		for i, row := range rows {
			fmt.Printf("  %3d  %s\n", i+1, row)
			if details != nil {
				for _, line := range details[i] {
					fmt.Printf("       %s\n", line)
				}
			}
		}
		value, err := a.ask("Select numbers separated by commas, A for all, Enter to cancel", "")
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(value) {
		case "a", "all":
			setAll(true)
		case "", "q", "0":
			return nil, errCancelled
		default:
			for _, s := range strings.Split(value, ",") {
				n, e := strconv.Atoi(strings.TrimSpace(s))
				if e != nil || n < 1 || n > len(rows) {
					return nil, errors.New("choose listed row numbers, for example 1,3")
				}
				chosen[n-1] = true
			}
		}
		return selected()
	}
	defer term.Restore(fd, state)
	defer fmt.Print("\r\n")
	count := min(len(rows), h-5)
	cursor, top := 0, 0
	hint := "  Space toggle   A all   N none   Enter review   Q back"
	if details != nil {
		hint = "  Space toggle   D details   A all   N none   Enter   Q"
	}
	for {
		top = max(cursor-count+1, min(top, cursor))
		var out strings.Builder
		for i := top; i < top+count; i++ {
			box := "[ ]"
			if chosen[i] {
				box = "[x]"
			}
			row := fmt.Sprintf("%s %3d  %s", box, i+1, rows[i])
			if len(row) > w-4 {
				cut := w - 7
				for cut > 0 && !utf8.RuneStart(row[cut]) {
					cut--
				}
				row = row[:cut] + "..."
			}
			if i == cursor {
				row = paint("1;30;106", row)
			}
			out.WriteString("  " + row + "\r\n")
		}
		fmt.Print(out.String(), hint)
		b, err := a.in.ReadByte()
		if err != nil {
			return nil, err
		}
		switch b {
		case 'q', 'Q', 3, 4:
			return nil, errCancelled
		case '\r', '\n':
			return selected()
		case 'a', 'A':
			setAll(true)
		case 'n', 'N':
			setAll(false)
		case 'd', 'D':
			if details != nil {
				fmt.Printf("\r\x1b[%dA\x1b[J  %s\r\n", count, rows[cursor])
				for _, line := range details[cursor] {
					fmt.Printf("    %s\r\n", line)
				}
				fmt.Print("  Press Enter to return to the list")
				for {
					b, err := a.in.ReadByte()
					if err != nil {
						return nil, err
					}
					if b == 3 || b == 4 {
						return nil, errCancelled
					}
					if b == '\r' || b == '\n' || b == 'q' || b == 'Q' {
						break
					}
				}
				fmt.Print("\r\n")
				continue
			}
		case ' ':
			chosen[cursor] = !chosen[cursor]
		case 'j':
			cursor = (cursor + 1) % len(rows)
		case 'k':
			cursor = (cursor + len(rows) - 1) % len(rows)
		case 27:
			if a.in.Buffered() < 2 {
				return nil, errCancelled
			}
			prefix, _ := a.in.ReadByte()
			dir, _ := a.in.ReadByte()
			if prefix == '[' || prefix == 'O' {
				if dir == 'A' {
					cursor = (cursor + len(rows) - 1) % len(rows)
				}
				if dir == 'B' {
					cursor = (cursor + 1) % len(rows)
				}
			}
		}
		if width() != w {
			return nil, errCancelled
		}
		fmt.Printf("\r\x1b[%dA\x1b[J", count)
	}
}
