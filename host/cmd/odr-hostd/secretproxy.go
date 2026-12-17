package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netns"

	"github.com/blink-new/blinkvm/host/dnsfilter"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

const (
	secretProxyDNSPort   = 7053
	secretProxyHTTPPort  = 7080
	secretProxyHTTPSPort = 7443
)

// startSecretProxy starts the host-side filtering DNS resolver and egress secret-injection proxy
// listeners on the sandbox domain's gateway address (172.16.0.1) inside nsPath (issue 59).
func startSecretProxy(ctx context.Context, nsPath string) (*secretproxy.Manager, sbx.SecretProxyConfig, error) {
	gw := netip.MustParseAddr(netslot.GatewayIP)
	cfg := sbx.SecretProxyConfig{
		DNSAddr:   netip.AddrPortFrom(gw, secretProxyDNSPort),
		HTTPAddr:  netip.AddrPortFrom(gw, secretProxyHTTPPort),
		HTTPSAddr: netip.AddrPortFrom(gw, secretProxyHTTPSPort),
	}

	dnsSrv := dnsfilter.New(upstreamResolvers())
	var httpLn, httpsLn net.Listener
	err := inNetNS(nsPath, func() error {
		if err := dnsSrv.Listen(ctx, cfg.DNSAddr); err != nil {
			return fmt.Errorf("secret proxy DNS listener on %s: %w", cfg.DNSAddr, err)
		}
		var err error
		httpLn, err = net.Listen("tcp", cfg.HTTPAddr.String())
		if err != nil {
			return fmt.Errorf("secret proxy HTTP listener on %s: %w", cfg.HTTPAddr, err)
		}
		httpsLn, err = net.Listen("tcp", cfg.HTTPSAddr.String())
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("secret proxy HTTPS listener on %s: %w", cfg.HTTPSAddr, err)
		}
		return nil
	})
	if err != nil {
		return nil, sbx.SecretProxyConfig{}, err
	}

	mgr := secretproxy.NewManager(secretproxy.Options{
		// A slot carries no IPv6, so neither does the proxy's way out.
		Dialer: secretproxy.SafeDialer{IPv4Only: true},
		DNS:    dnsSrv,
		DNSLog: func(d dnsfilter.Decision) {
			if !d.Allowed {
				log.Printf("secretproxy: dns refused %s %q from %s", d.Type, d.Name, d.Client)
			}
		},
	})

	go func() {
		<-ctx.Done()
		_ = httpLn.Close()
		_ = httpsLn.Close()
		_ = mgr.Close()
	}()
	go func() {
		if err := mgr.ServeHTTP(httpLn); err != nil {
			log.Printf("secretproxy HTTP listener ended: %v", err)
		}
	}()
	go func() {
		if err := mgr.ServeHTTPS(httpsLn); err != nil {
			log.Printf("secretproxy HTTPS listener ended: %v", err)
		}
	}()
	log.Printf("secret egress proxy listening in %q: http=%s https=%s dns=%s", nsPath, cfg.HTTPAddr, cfg.HTTPSAddr, cfg.DNSAddr)
	return mgr, cfg, nil
}

// startZonedSecretProxy starts the secret egress proxy of a host shared by teams. One manager holds every policy, and
// each team's network namespace gets listeners of its own (HTTP, HTTPS and the filtering resolver, on the gateway
// address its taps carry) the first time one of its sandboxes needs them. A binding names its slot's namespace, so a
// team's guests reach the proxy only through their own namespace and are only ever matched to their own slots.
func startZonedSecretProxy(ctx context.Context) (*secretproxy.Manager, sbx.SecretProxyConfig, error) {
	gw := netip.MustParseAddr(netslot.GatewayIP)
	cfg := sbx.SecretProxyConfig{
		DNSAddr:   netip.AddrPortFrom(gw, secretProxyDNSPort),
		HTTPAddr:  netip.AddrPortFrom(gw, secretProxyHTTPPort),
		HTTPSAddr: netip.AddrPortFrom(gw, secretProxyHTTPSPort),
	}
	mgr := secretproxy.NewManager(secretproxy.Options{
		// A slot carries no IPv6, so neither does the proxy's way out.
		Dialer: secretproxy.SafeDialer{IPv4Only: true},
		DNSLog: func(d dnsfilter.Decision) {
			if !d.Allowed {
				log.Printf("secretproxy: dns refused %s %q from %s", d.Type, d.Name, d.Client)
			}
		},
	})
	type zoneHandle struct {
		cancel  context.CancelFunc
		httpLn  net.Listener
		httpsLn net.Listener
		closing atomic.Bool
	}
	type reopenHandle struct {
		cancel context.CancelFunc
	}
	var mu sync.Mutex
	open := map[string]*zoneHandle{}
	reopening := map[string]*reopenHandle{}
	var openZone func(ns string) error
	// reopen opens a zone again after its listeners stopped, until it opens, its per-zone reopen context is canceled
	// (explicit ephemeral namespace removal), or the daemon ends. No historical namespace names are retained.
	reopen := func(rctx context.Context, ns string, rh *reopenHandle) {
		defer func() {
			rh.cancel()
			mu.Lock()
			if reopening[ns] == rh {
				delete(reopening, ns)
			}
			mu.Unlock()
		}()
		for rctx.Err() == nil {
			select {
			case <-rctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			if rctx.Err() != nil {
				return
			}
			err := openZone(ns)
			if err == nil || rctx.Err() != nil {
				return
			}
			log.Printf("error: secret proxy in %s: open again: %v", ns, err)
		}
	}
	closeZone := func(ns string) {
		mu.Lock()
		zh := open[ns]
		if zh != nil {
			zh.closing.Store(true)
		}
		delete(open, ns)
		rh := reopening[ns]
		delete(reopening, ns)
		mu.Unlock()
		if rh != nil {
			rh.cancel()
		}
		if zh != nil {
			zh.cancel()
			_ = zh.httpLn.Close()
			_ = zh.httpsLn.Close()
		}
		mgr.RemoveZone(ns)
	}
	netslot.OnEphemeralNSRemoved(closeZone)
	openZone = func(ns string) error {
		mu.Lock()
		defer mu.Unlock()
		if open[ns] != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dnsSrv := dnsfilter.New(upstreamResolvers())
		var httpLn, httpsLn net.Listener
		zctx, cancel := context.WithCancel(ctx)
		err := inNetNSThread(ns, func() error {
			if err := dnsSrv.Listen(zctx, cfg.DNSAddr); err != nil {
				return fmt.Errorf("DNS listener on %s: %w", cfg.DNSAddr, err)
			}
			var err error
			if httpLn, err = net.Listen("tcp", cfg.HTTPAddr.String()); err != nil {
				return fmt.Errorf("HTTP listener on %s: %w", cfg.HTTPAddr, err)
			}
			if httpsLn, err = net.Listen("tcp", cfg.HTTPSAddr.String()); err != nil {
				_ = httpLn.Close()
				return fmt.Errorf("HTTPS listener on %s: %w", cfg.HTTPSAddr, err)
			}
			return nil
		})
		if err != nil {
			cancel() // closes the resolver's sockets, if it bound them, so a later call can try the namespace again
			return err
		}
		zh := &zoneHandle{cancel: cancel, httpLn: httpLn, httpsLn: httpsLn}
		mgr.AddZone(ns, dnsSrv)
		// A listener that stops (not by the daemon's end or explicit ephemeral zone removal) takes the zone's other
		// listeners and resolver down with it, and the zone opens again: a zone counts as open only while all three serve.
		var downOnce sync.Once
		down := func(what string, err error) {
			downOnce.Do(func() {
				// Under the zone lock: the zone counts as closed before any of its sockets closes, and no open of it
				// runs meanwhile, so a create never takes a zone that is going down for an open one.
				mu.Lock()
				if open[ns] == zh {
					delete(open, ns)
				}
				shouldReopen := ctx.Err() == nil && !zh.closing.Load()
				var rctx context.Context
				var rh *reopenHandle
				if shouldReopen {
					var rcancel context.CancelFunc
					rctx, rcancel = context.WithCancel(ctx)
					if prev := reopening[ns]; prev != nil {
						prev.cancel()
					}
					rh = &reopenHandle{cancel: rcancel}
					reopening[ns] = rh
				}
				cancel()
				_ = httpLn.Close()
				_ = httpsLn.Close()
				mu.Unlock()
				if shouldReopen {
					log.Printf("error: secret proxy %s listener in %s stopped: %v; opening the zone again", what, ns, err)
					go reopen(rctx, ns, rh)
				}
			})
		}
		go func() {
			<-zctx.Done()
			_ = httpLn.Close()
			_ = httpsLn.Close()
		}()
		go func() {
			if err := mgr.ServeHTTPIn(ns, httpLn); err != nil || zctx.Err() == nil {
				down("HTTP", err)
			}
		}()
		go func() {
			if err := mgr.ServeHTTPSIn(ns, httpsLn); err != nil || zctx.Err() == nil {
				down("HTTPS", err)
			}
		}()
		open[ns] = zh
		log.Printf("secret egress proxy listening in %q: http=%s https=%s dns=%s", ns, cfg.HTTPAddr, cfg.HTTPSAddr, cfg.DNSAddr)
		return nil
	}
	cfg.Zone = openZone
	go func() {
		<-ctx.Done()
		_ = mgr.Close()
	}()
	return mgr, cfg, nil
}

// inNetNSThread runs f on an OS thread of its own inside the network namespace at path. The thread is never handed
// back to the runtime (it ends with its goroutine), so it never serves other work from that namespace, even when the
// switch fails partway.
func inNetNSThread(path string, f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		target, err := netns.GetFromPath(path)
		if err != nil {
			errc <- err
			return
		}
		defer target.Close()
		if err := netns.Set(target); err != nil {
			errc <- err
			return
		}
		errc <- f()
	}()
	return <-errc
}

const maxPendingSecretPolicies = 4096

type secretPolicyOp struct {
	sandboxID string
	policy    *secretproxy.Policy // nil removes the policy
	// proxyOp is the newest proxy-policy change the controller knew of when it read the policy: a sandbox that took a
	// newer one over the host link keeps it.
	proxyOp int64
}

// secretPolicyQueue coalesces pending controller WebSocket updates per sandbox in FIFO order so
// enqueue never blocks the control reader loop on slow guest CA installation calls.
type secretPolicyQueue struct {
	mu      sync.Mutex
	order   []string
	pending map[string]secretPolicyOp
	notify  chan struct{}
}

func newSecretPolicyQueue() *secretPolicyQueue {
	return &secretPolicyQueue{
		pending: make(map[string]secretPolicyOp),
		notify:  make(chan struct{}, 1),
	}
}

func (q *secretPolicyQueue) enqueue(op secretPolicyOp) bool {
	if op.sandboxID == "" {
		return false
	}
	q.mu.Lock()
	if _, exists := q.pending[op.sandboxID]; !exists {
		if len(q.order) >= maxPendingSecretPolicies {
			q.mu.Unlock()
			return false
		}
		q.order = append(q.order, op.sandboxID)
	}
	q.pending[op.sandboxID] = op
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *secretPolicyQueue) dequeue() (secretPolicyOp, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.order) == 0 {
		return secretPolicyOp{}, false
	}
	id := q.order[0]
	q.order[0] = ""
	q.order = q.order[1:]
	if len(q.order) == 0 {
		q.order = nil
	}
	op := q.pending[id]
	delete(q.pending, id)
	return op, true
}

// startSecretPolicyWorker applies controller WebSocket secret-policy updates without blocking
// heartbeats, leases, or token revocations on guest CA installation.
func startSecretPolicyWorker(ctx context.Context, sandboxes *sbx.Manager) *secretPolicyQueue {
	q := newSecretPolicyQueue()
	go func() {
		for {
			op, ok := q.dequeue()
			if !ok {
				select {
				case <-ctx.Done():
					return
				case <-q.notify:
					continue
				}
			}
			if ctx.Err() != nil {
				return
			}
			if op.policy == nil {
				if err := sandboxes.ReplayRemoveSecretPolicy(op.sandboxID, op.proxyOp); err != nil {
					log.Printf("secret policy removal for sandbox %s: %v", op.sandboxID, err)
				}
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, err := sandboxes.ReplaySecretPolicy(pctx, op.sandboxID, *op.policy, op.proxyOp)
			cancel()
			if err != nil {
				log.Printf("secret policy for sandbox %s refused: %v", op.sandboxID, err)
			}
		}
	}()
	return q
}
