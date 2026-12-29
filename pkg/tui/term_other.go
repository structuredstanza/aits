//go:build !linux && !darwin

package tui

import "errors"

// Size returns fallback terminal dimensions (COLUMNS/LINES or 80x24) on unsupported platforms.
func Size(fd uintptr) (cols, rows int) {
	return sizeFallback()
}

// MakeRaw is unsupported on this platform in this zero-dependency stdlib package.
func MakeRaw(fd uintptr) (restore func(), err error) {
	return func() {}, errors.New("tui: raw mode is only supported on linux and darwin")
}

// WatchResize returns a no-op channel and stop function on unsupported platforms.
func WatchResize() (<-chan struct{}, func()) {
	ch := make(chan struct{})
	return ch, func() {}
}

func waitReadable(fd uintptr, timeoutMs int64) bool {
	return true
}
