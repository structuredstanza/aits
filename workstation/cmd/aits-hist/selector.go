package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// ErrSelectionCanceled is returned when the operator cancels interactive selection.
var ErrSelectionCanceled = errors.New("selection canceled")

type selectorItem struct {
	ID      string
	Label   string
	Search  string
}

// selectFromTTY opens /dev/tty so stdout remains clean for `eval "$(aits-hist set ...)"`.
func selectFromTTY(title string, items []selectorItem) (int, error) {
	if len(items) == 0 {
		return -1, errors.New("no items available to select")
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return -1, fmt.Errorf("interactive selection requires a TTY (pass an ID explicitly): %w", err)
	}
	defer tty.Close()

	if restore, ok := enableRawMode(tty.Fd()); ok {
		defer restore()
		return runRawSelector(tty, tty, title, items)
	}
	return runLineSelector(tty, tty, title, items)
}

func filterItems(items []selectorItem, query string) []int {
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]int, 0, len(items))
	for i, it := range items {
		if q == "" || strings.Contains(strings.ToLower(it.Search), q) || strings.Contains(strings.ToLower(it.Label), q) {
			out = append(out, i)
		}
	}
	return out
}

func runRawSelector(in io.Reader, out io.Writer, title string, items []selectorItem) (int, error) {
	query := ""
	cursor := 0
	const maxVisible = 12

	render := func(prevLines int) int {
		if prevLines > 0 {
			fmt.Fprintf(out, "\r\x1b[%dA", prevLines)
		}
		fmt.Fprint(out, "\r\x1b[J")

		matches := filterItems(items, query)
		if cursor >= len(matches) {
			cursor = len(matches) - 1
		}
		if cursor < 0 {
			cursor = 0
		}

		lines := 0
		fmt.Fprintf(out, "%s (↑/↓ move, type to filter, Enter select, Esc/Ctrl-C cancel)\r\n", title)
		lines++
		fmt.Fprintf(out, "Filter> %s\r\n", query)
		lines++

		if len(matches) == 0 {
			fmt.Fprint(out, "  (no matches)\r\n")
			lines++
			return lines
		}

		start := 0
		if cursor >= maxVisible {
			start = cursor - maxVisible + 1
		}
		end := start + maxVisible
		if end > len(matches) {
			end = len(matches)
		}

		for i := start; i < end; i++ {
			it := items[matches[i]]
			if i == cursor {
				fmt.Fprintf(out, "\x1b[7m> %s\x1b[0m\r\n", it.Label)
			} else {
				fmt.Fprintf(out, "  %s\r\n", it.Label)
			}
			lines++
		}
		if len(matches) > maxVisible {
			fmt.Fprintf(out, "  [%d/%d]\r\n", cursor+1, len(matches))
			lines++
		}
		return lines
	}

	clearUI := func(prevLines int) {
		if prevLines > 0 {
			fmt.Fprintf(out, "\r\x1b[%dA\x1b[J", prevLines)
		}
	}

	prevLines := render(0)
	buf := make([]byte, 32)
	for {
		n, err := in.Read(buf)
		if err != nil {
			clearUI(prevLines)
			return -1, err
		}
		if n == 0 {
			continue
		}

		for i := 0; i < n; {
			matches := filterItems(items, query)
			b := buf[i]

			// Escape sequences (arrow keys or bare Esc).
			if b == 0x1b {
				if i+2 < n && buf[i+1] == '[' {
					switch buf[i+2] {
					case 'A': // Up
						if cursor > 0 {
							cursor--
						}
					case 'B': // Down
						if cursor+1 < len(matches) {
							cursor++
						}
					}
					i += 3
					prevLines = render(prevLines)
					continue
				}
				if n == 1 {
					clearUI(prevLines)
					return -1, ErrSelectionCanceled
				}
				i++
				continue
			}

			i++
			switch b {
			case 0x03: // Ctrl-C
				clearUI(prevLines)
				return -1, ErrSelectionCanceled
			case 0x10: // Ctrl-P
				if cursor > 0 {
					cursor--
				}
			case 0x0e: // Ctrl-N
				if cursor+1 < len(matches) {
					cursor++
				}
			case '\r', '\n':
				if len(matches) == 0 {
					continue
				}
				selected := matches[cursor]
				clearUI(prevLines)
				return selected, nil
			case 0x7f, 0x08: // Backspace
				if len(query) > 0 {
					query = query[:len(query)-1]
					cursor = 0
				}
			case 0x15: // Ctrl-U clear query
				query = ""
				cursor = 0
			default:
				if b >= 0x20 && b < 0x7f {
					query += string(b)
					cursor = 0
				}
			}
			prevLines = render(prevLines)
		}
	}
}

func runLineSelector(in io.Reader, out io.Writer, title string, items []selectorItem) (int, error) {
	fmt.Fprintf(out, "%s\n", title)
	for i, it := range items {
		fmt.Fprintf(out, "  [%d] %s\n", i+1, it.Label)
	}
	fmt.Fprintf(out, "Select [1-%d] (or q to cancel): ", len(items))

	scanner := bufio.NewScanner(in)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return -1, err
		}
		return -1, ErrSelectionCanceled
	}
	ans := strings.TrimSpace(scanner.Text())
	if ans == "" || strings.EqualFold(ans, "q") {
		return -1, ErrSelectionCanceled
	}
	idx, err := strconv.Atoi(ans)
	if err != nil || idx < 1 || idx > len(items) {
		return -1, fmt.Errorf("invalid selection %q", ans)
	}
	return idx - 1, nil
}
