//go:build windows

package main

// watchResize is a no-op on Windows, which has no SIGWINCH; the terminal keeps its starting size.
func watchResize(func(cols, rows int)) {}
