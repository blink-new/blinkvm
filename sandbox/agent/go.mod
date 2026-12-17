module github.com/blink-new/blinkvm/sandbox/agent

go 1.26.0

toolchain go1.26.12

require (
	github.com/blink-new/blinkvm/host/dnsfilter v0.0.0
	github.com/coder/websocket v1.8.16
	github.com/creack/pty v1.1.24
	github.com/fsnotify/fsnotify v1.10.1
	github.com/klauspost/compress v1.20.5
	golang.org/x/sys v0.50.0
)

require (
	github.com/blink-new/blinkvm/engine/tunnel/go v0.0.0
	golang.org/x/net v0.56.0 // indirect
)

replace github.com/blink-new/blinkvm/host/dnsfilter => ../../host/dnsfilter

replace github.com/blink-new/blinkvm/engine/tunnel/go => ../../engine/tunnel/go
