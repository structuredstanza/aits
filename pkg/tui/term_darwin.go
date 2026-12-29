//go:build darwin

package tui

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	tiocgeta   = 0x40487413
	tiocseta   = 0x80487414
	tiocgwinsz = 0x40087468
)

type winsize struct {
	row    uint16
	col    uint16
	xpixel uint16
	ypixel uint16
}

// Size returns the terminal dimensions (cols, rows) for fd via TIOCGWINSZ,
// falling back to COLUMNS/LINES or 80x24.
func Size(fd uintptr) (cols, rows int) {
	var ws winsize
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(tiocgwinsz),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno == 0 && ws.col > 0 && ws.row > 0 {
		return int(ws.col), int(ws.row)
	}
	return sizeFallback()
}

// MakeRaw puts the terminal referred to by fd into raw mode using TIOCGETA/TIOCSETA
// and returns an idempotent restore function.
func MakeRaw(fd uintptr) (restore func(), err error) {
	var old syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(tiocgeta),
		uintptr(unsafe.Pointer(&old)),
	); errno != 0 {
		return nil, errno
	}

	raw := old
	raw.Iflag &^= syscall.IMAXBEL | syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK |
		syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0

	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(tiocseta),
		uintptr(unsafe.Pointer(&raw)),
	); errno != 0 {
		return nil, errno
	}

	var once sync.Once
	restore = func() {
		once.Do(func() {
			_, _, _ = syscall.Syscall(
				syscall.SYS_IOCTL,
				fd,
				uintptr(tiocseta),
				uintptr(unsafe.Pointer(&old)),
			)
		})
	}
	return restore, nil
}

// WatchResize listens for SIGWINCH and emits notifications on the returned channel.
// Call the returned stop function to unregister the signal handler.
func WatchResize() (<-chan struct{}, func()) {
	sigCh := make(chan os.Signal, 1)
	outCh := make(chan struct{}, 1)
	done := make(chan struct{})

	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		defer close(outCh)
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				select {
				case outCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			signal.Stop(sigCh)
			close(done)
		})
	}
	return outCh, stop
}

func waitReadable(fd uintptr, timeoutMs int64) bool {
	var probe syscall.FdSet
	bitsPerWord := uintptr(unsafe.Sizeof(probe.Bits[0]) * 8)
	if fd >= uintptr(len(probe.Bits))*bitsPerWord {
		return true
	}
	idx := fd / bitsPerWord
	bit := uint(fd % bitsPerWord)

	if timeoutMs < 0 {
		timeoutMs = 0
	}
	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)

	for {
		var readFds syscall.FdSet
		readFds.Bits[idx] |= 1 << bit

		rem := time.Until(deadline)
		if rem < 0 {
			rem = 0
		}
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		err := syscall.Select(int(fd)+1, &readFds, nil, nil, &tv)
		if err == syscall.EINTR {
			if time.Until(deadline) <= 0 {
				return false
			}
			continue
		}
		// Darwin's syscall.Select omits the ready count, so inspect readFds on nil error.
		return err == nil && readFds.Bits[idx]&(1<<bit) != 0
	}
}
