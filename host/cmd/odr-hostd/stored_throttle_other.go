//go:build !linux

package main

import "github.com/blink-new/blinkvm/host/internal/stored"

func setupStoredUploadThrottle(bool, string) *stored.UploadThrottle { return nil }
