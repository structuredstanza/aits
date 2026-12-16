//go:build !linux

package tui

import "errors"

// Size returns fallback terminal dimensions (COLUMNS/LINES or 80x24) on non-Linux platforms.
func Size(fd uintptr) (cols, rows int) {
	return sizeFallback()
}

// MakeRaw is unsupported on non-Linux platforms in this zero-dependency stdlib package.
func MakeRaw(fd uintptr) (restore func(), err error) {
	return func() {}, errors.New("tui: raw mode is only supported on linux")
}

// WatchResize returns a no-op channel and stop function on non-Linux platforms.
func WatchResize() (<-chan struct{}, func()) {
	ch := make(chan struct{})
	return ch, func() {}
}

func waitReadable(fd uintptr, timeoutMs int64) bool {
	return true
}
