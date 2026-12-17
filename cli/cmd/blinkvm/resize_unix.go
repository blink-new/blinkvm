//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// watchResize reports the terminal's new size on SIGWINCH.
func watchResize(fn func(cols, rows int)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	go func() {
		for range ch {
			if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
				fn(w, h)
			}
		}
	}()
}
