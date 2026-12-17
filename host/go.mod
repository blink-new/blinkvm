module github.com/blink-new/blinkvm/host

go 1.26.0

toolchain go1.26.12

require (
	github.com/coder/websocket v1.8.16
	github.com/google/nftables v0.3.0
	github.com/vishvananda/netlink v1.3.1
	github.com/vishvananda/netns v0.0.5
	golang.org/x/sys v0.49.0
)

require (
	github.com/klauspost/compress v1.20.5
	github.com/zeebo/blake3 v0.2.4
)

require github.com/klauspost/cpuid/v2 v2.0.12 // indirect

require (
	github.com/blink-new/blinkvm/engine/mux/go v0.0.0
	github.com/blink-new/blinkvm/engine/tunnel/go v0.0.0
	github.com/blink-new/blinkvm/host/dnsfilter v0.0.0
	github.com/google/go-cmp v0.6.0 // indirect
	github.com/mdlayher/netlink v1.7.3-0.20250113171957-fbb4dce95f42
	github.com/mdlayher/socket v0.5.0 // indirect
	golang.org/x/net v0.56.0
	golang.org/x/sync v0.6.0 // indirect
)

replace github.com/blink-new/blinkvm/engine/mux/go => ../engine/mux/go

replace github.com/blink-new/blinkvm/engine/tunnel/go => ../engine/tunnel/go

replace github.com/blink-new/blinkvm/host/dnsfilter => ./dnsfilter
