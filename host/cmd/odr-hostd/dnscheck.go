package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"runtime"
	"strings"

	"github.com/vishvananda/netns"

	"github.com/blink-new/blinkvm/host/dnsfilter"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdDNSCheck proves the microVM half of issue 187 through the slot code: a VM in a slot whose DNS goes only to a
// filtering resolver resolves its allow-listed names, not others, by any path; and pip install from an allowed index
// works.
//
//	odr-hostd dnscheck --golden /srv/golden/ci
func cmdDNSCheck(args []string) error {
	fs := flag.NewFlagSet("dnscheck", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci", "golden snapshot directory (an image with python3 and pip)")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 2048, "the golden's memory in MiB")
	allow := fs.String("allow", "pypi.org,files.pythonhosted.org", "the sandbox's allow-list")
	_ = fs.Parse(args)
	if err := setupNet(); err != nil {
		return err
	}
	slot, err := netslot.Create(330)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The resolver listens on the gateway address in the slot's namespace, where every tap carries it.
	at := netip.AddrPortFrom(netip.MustParseAddr(netslot.GatewayIP), 7053)
	srv := dnsfilter.New(upstreamResolvers())
	if err := inNetNS(slot.NSPath(), func() error { return srv.Listen(ctx, at) }); err != nil {
		return fmt.Errorf("resolver: %w", err)
	}
	srv.Set(netip.PrefixFrom(slot.Addr, 32), dnsfilter.Policy{Allow: strings.Split(*allow, ","), Log: func(d dnsfilter.Decision) {
		log.Printf("dns %v %s %q from %s %v", d.Allowed, d.Type, d.Name, d.Client, d.Addrs)
	}})
	if err := slot.Net().SetDNS(at); err != nil {
		return fmt.Errorf("slot DNS: %w", err)
	}
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	in, err := vm.Restore(ctx, vm.RestoreOptions{ID: "dnscheck", Golden: g, WorkRoot: *work, Slot: slot})
	if err != nil {
		return err
	}
	defer func() { _ = in.Destroy() }()
	ok := true
	check := func(name, cmd, want string) {
		ev, err := in.Exec(cmd)
		pass := err == nil && strings.Contains(ev.Detail, want)
		if !pass {
			ok = false
		}
		log.Printf("%v: %s\n%s", map[bool]string{true: "ok", false: "FAIL"}[pass], name, strings.TrimSpace(ev.Detail))
	}
	check("a real name off the list does not resolve", `python3 -c "import socket,sys
try:
    print('LEAKED', socket.getaddrinfo('www.google.com', 443)[0][4][0]); sys.exit(1)
except socket.gaierror as e:
    print('refused', e)"`, "refused")
	check("a query sent straight to a public resolver is answered by the slot's resolver with REFUSED", `python3 -c "import socket,struct
q=struct.pack('>HHHHHH',7,256,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in 'www.google.com'.split('.'))+b'\0'+struct.pack('>HH',1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); s.sendto(q,('8.8.8.8',53)); a=s.recv(512)
print('rcode', a[3]&15)"`, "rcode 5")
	check("an allowed name resolves", `python3 -c "import socket; print('resolved', socket.getaddrinfo('pypi.org', 443)[0][4][0])"`, "resolved")
	check("pip install from an allowed index works", "python3 -m pip install --no-cache-dir --quiet --target /tmp/pipcheck six && PYTHONPATH=/tmp/pipcheck python3 -c 'import six; print(\"six\", six.__version__)'", "six ")
	// The slot is pooled: its VM ends, the slot is reset and a second VM takes it. That VM's DNS goes as an unset
	// slot's does (today's path), never through the first sandbox's resolver.
	_ = in.Destroy()
	if err := slot.Reset(); err != nil {
		return fmt.Errorf("reset the slot: %w", err)
	}
	in, err = vm.Restore(ctx, vm.RestoreOptions{ID: "dnscheck-2", Golden: g, WorkRoot: *work, Slot: slot})
	if err != nil {
		return err
	}
	check("a second VM in the reset slot resolves as an unset slot does (www.google.com, off the old list)", `python3 -c "import socket; print('resolved', socket.getaddrinfo('www.google.com', 443)[0][4][0])"`, "resolved")
	if !ok {
		return fmt.Errorf("a check failed")
	}
	return nil
}

// inNetNS runs f on a thread inside the namespace at path: sockets f opens stay in it.
func inNetNS(path string, f func() error) error {
	if path == "" {
		return f()
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		return err
	}
	target, err := netns.GetFromPath(path)
	if err != nil {
		return err
	}
	if err := netns.Set(target); err != nil {
		return err
	}
	ferr := f()
	if err := netns.Set(orig); err == nil {
		runtime.UnlockOSThread()
	}
	return ferr
}

// upstreamResolvers are the host's own resolvers (not its loopback stub).
func upstreamResolvers() []string {
	var out []string
	for _, f := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if fl := strings.Fields(l); len(fl) == 2 && fl[0] == "nameserver" && !strings.HasPrefix(fl[1], "127.") {
				out = append(out, fl[1])
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}
