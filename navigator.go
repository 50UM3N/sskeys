package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

type commandGroup struct {
	title string
	items []menuAction
}

// homeGroups retains the familiar shortcuts. The visual order and arrow
// navigation share a single model, including when the terminal is resized.
func (a *app) homeGroups(local bool) []commandGroup {
	groups := []commandGroup{{title: "SSH keys"}, {title: "Tools"}}
	for _, row := range actions {
		for col, action := range row {
			if action.key == "" {
				continue
			}
			if a.managedInstall && action.command == "install" {
				action.title = "Update settings"
			}
			groups[col].items = append(groups[col].items, action)
		}
	}
	if !local {
		server := commandGroup{title: "Box"}
		for _, row := range boxActions {
			server.items = append(server.items, a.available(row[:])...)
		}
		if a.client != nil && a.client.Scope == "metadata" {
			server.items = append(server.items, menuAction{"X", "box list", "Box inventory"})
		}
		groups = append(groups, server)
	}
	return groups
}

// available mirrors the enforced operation scopes while keeping the routes
// themselves authoritative. Restricted devices can still inspect the inventory.
func (a *app) available(items []menuAction) []menuAction {
	if a.client == nil || a.client.Scope == "full" {
		return items
	}
	allowed := make([]menuAction, 0, len(items))
	for _, item := range items {
		switch strings.TrimPrefix(item.command, "box ") {
		case "list":
			if a.client.Scope == "public" {
				continue
			}
		case "sync":
			continue
		case "migrate", "restore":
			if a.client.Scope != "restore" {
				continue
			}
		case "backup":
			if a.client.Scope != "backup" {
				continue
			}
		}
		allowed = append(allowed, item)
	}
	return allowed
}

type gridRow struct {
	group int
	item  int
}

// commandGrid packs groups into columns, stacking on smaller screens.
// The item index doubles as the focus target. Negative values are headings.
func commandGrid(groups []commandGroup, w int) [][]gridRow {
	columns := min(len(groups), max(1, (w-2)/26))
	buckets := make([][]gridRow, columns)
	for i, g := range groups {
		col := i % columns
		if len(buckets[col]) > 0 {
			buckets[col] = append(buckets[col], gridRow{i, -2})
		}
		buckets[col] = append(buckets[col], gridRow{i, -1})
		for j := range g.items {
			buckets[col] = append(buckets[col], gridRow{i, j})
		}
	}
	height := 0
	for _, bucket := range buckets {
		height = max(height, len(bucket))
	}
	grid := make([][]gridRow, height)
	for y := range grid {
		for _, c := range buckets {
			item := gridRow{0, -2}
			if y < len(c) {
				item = c[y]
			}
			grid[y] = append(grid[y], item)
		}
	}
	return grid
}

func gridText(groups []commandGroup, grid [][]gridRow, w, x, y int) string {
	var out bytes.Buffer
	size := min(29, (w-3)/len(grid[0]))
	for i, row := range grid {
		out.WriteString("  ")
		for j, cell := range row {
			g := groups[cell.group]
			label := ""
			visible := 0
			switch cell.item {
			case -2:
			case -1:
				label = paint(bold, strings.ToUpper(g.title))
				visible = len(g.title)
				if color && size > visible+6 {
					n := size - visible - 5
					label += "  " + paint(muted, strings.Repeat("─", n))
					visible += n + 2
				}
			default:
				item := g.items[cell.item]
				title := item.title
				if len(title) > size-5 && size >= 10 && len(row) > 1 {
					title = title[:size-8] + "..."
				}
				key := "[" + item.key + "]"
				label = paint(muted, "[") + paint(accent, item.key) + paint(muted, "]") + " " + title
				visible = len(title) + 4
				if i == y && j == x {
					label = paint("1;30;106", key+" "+title)
				}
			}
			out.WriteString(label)
			if j+1 < len(row) {
				out.WriteString(strings.Repeat(" ", max(1, size-visible)))
			}
		}
		out.WriteString("\r\n")
	}
	return out.String()
}

func renderGroups(groups []commandGroup) {
	w := width()
	fmt.Printf("\n%s\n", strings.ReplaceAll(gridText(groups, commandGrid(groups, w), w, -1, -1), "\r\n", "\n"))
}

// menuChoice enables keyboard navigation only when the complete grid fits
// and VT control is supported. Redirects, narrow consoles and NO_COLOR keep
// the normal line prompt. Enter with no selection refreshes the overview.
func (a *app) menuChoice(groups []commandGroup, home bool) (string, error) {
	prompt, hint, quit := "Choose a shortcut (Enter to return)", "Arrows to select   Enter to run   Q back", "back"
	if home {
		prompt, hint, quit = "Action (Enter to refresh)", "Arrows to select   Enter to run or refresh   Q quit", "q"
	}
	w, h, _ := term.GetSize(int(os.Stdout.Fd()))
	grid := commandGrid(groups, w)
	plain := func() (string, error) {
		renderGroups(groups)
		return a.ask(prompt, "")
	}
	if !a.tty || !color || w < 54 || h < len(grid)+4 {
		return plain()
	}
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return plain()
	}
	defer term.Restore(fd, state)
	defer fmt.Print("\r\n")
	x, y := 0, -1
	var typed string
	draw := func() {
		fmt.Printf("%s\r\n  %s\r\n  %s %s", gridText(groups, grid, w, x, y), paint(muted, hint), paint(accent, "›"), typed)
	}
	fmt.Print("\r\n")
	draw()
	for {
		b, e := a.in.ReadByte()
		if e != nil {
			return "", e
		}
		hadSelection := y >= 0
		switch b {
		case 3, 4:
			return quit, nil
		case '\r', '\n':
			if y >= 0 {
				cell := grid[y][x]
				return groups[cell.group].items[cell.item].key, nil
			}
			return strings.TrimSpace(typed), nil
		case 8, 127:
			if len(typed) > 0 {
				typed = typed[:len(typed)-1]
			}
			y = -1
		case 27:
			if a.in.Buffered() < 2 {
				typed = ""
				y = -1
				break
			}
			seq, _ := a.in.Peek(2)
			if seq[0] != '[' && seq[0] != 'O' {
				continue
			}
			dir := seq[1]
			_, _ = a.in.Discard(2)
			if dir < 'A' || dir > 'D' {
				continue
			}
			typed = ""
			if y < 0 {
				y = 1
				x = 0
				if dir == 'C' || dir == 'D' {
					if dir == 'C' {
						x = 1
					} else {
						x = len(grid[0]) - 1
					}
				}
				if dir == 'A' {
					for y+1 < len(grid) && grid[y+1][x].item >= 0 {
						y++
					}
				}
				break
			}
			if dir == 'C' || dir == 'D' {
				dx := 1
				if dir == 'D' {
					dx = -1
				}
				n := len(grid[0])
				x = (x + dx + n) % n
				for grid[y][x].item < 0 {
					y--
				}
			} else {
				dy := 1
				if dir == 'A' {
					dy = -1
				}
				for {
					y = (y + dy + len(grid)) % len(grid)
					if grid[y][x].item >= 0 {
						break
					}
				}
			}
		default:
			if b < 32 || b > 126 || len(typed) > 30 {
				continue
			}
			if (b == 'q' || b == 'Q') && typed == "" {
				return quit, nil
			}
			typed += string(b)
			y = -1
		}
		if width() != w {
			return "", nil
		}
		if !hadSelection && y < 0 {
			fmt.Printf("\r\x1b[2K  %s %s", paint(accent, "›"), typed)
			continue
		}
		fmt.Printf("\r\x1b[%dA\x1b[J", len(grid)+2)
		draw()
	}
}
