//go:build !linux

package main

func enableRawMode(_ uintptr) (func(), bool) {
	return nil, false
}
