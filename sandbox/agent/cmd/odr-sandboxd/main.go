// odr-sandboxd is the sandbox agent. One binary has two roles:
//
//	odr-sandboxd host  --config /etc/odr/sandbox.json   on the machine: controller link, container, firewall, direct API
//	odr-sandboxd guest --listen unix:///.odr/run/guest.sock   inside the sandbox: exec, PTY, files, processes, ports
//	odr-sandboxd init guest --listen ...                     the container's first process: runs the guest, restarts it
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
	"github.com/blink-new/blinkvm/sandbox/agent/internal/host"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: odr-sandboxd host|guest|init|version [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	switch os.Args[1] {
	case "version":
		fmt.Println(guest.Version)
	case "init":
		runInit(os.Args[2:])
	case "guest":
		fs := flag.NewFlagSet("guest", flag.ExitOnError)
		listen := fs.String("listen", "unix:///.odr/run/guest.sock", "unix:///path or host:port")
		_ = fs.Parse(os.Args[2:])
		if err := serveGuest(ctx, *listen); err != nil {
			log.Fatal(err)
		}
	case "host":
		fs := flag.NewFlagSet("host", flag.ExitOnError)
		path := fs.String("config", "/etc/odr/sandbox.json", "config file")
		_ = fs.Parse(os.Args[2:])
		b, err := os.ReadFile(*path)
		if err != nil {
			log.Fatal(err)
		}
		var cfg host.Config
		if err := json.Unmarshal(b, &cfg); err != nil {
			log.Fatal(err)
		}
		if err := host.New(cfg).Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func serveGuest(ctx context.Context, listen string) error {
	var l net.Listener
	var err error
	if p, ok := strings.CutPrefix(listen, "unix://"); ok {
		_ = os.Remove(p)
		l, err = net.Listen("unix", p)
		if err == nil {
			_ = os.Chmod(p, 0o600)
		}
	} else {
		l, err = net.Listen("tcp", listen)
	}
	if err != nil {
		return err
	}
	// The directory the container started the guest in is the sandbox's default (its image's WORKDIR); the guest then
	// leaves it, so a sweep of the processes in the user's directories never ends the guest (issue 1299).
	if d := os.Getenv("ODR_GUEST_DIR"); d != "" { // named by odr-sandboxd init, which starts the guest in "/"
		guest.SetDefaultDir(d)
		_ = os.Unsetenv("ODR_GUEST_DIR")
	} else if wd, err := os.Getwd(); err == nil {
		guest.SetDefaultDir(wd)
	}
	_ = os.Chdir("/")
	s := guest.NewServer()
	if fd := os.Getenv("ODR_INIT_FD"); fd != "" {
		_ = os.Unsetenv("ODR_INIT_FD")
		s.UseInit(os.NewFile(uintptr(initFD), "init"))
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		s.Close(context.Background())
		_ = srv.Close()
	}()
	err = srv.Serve(l)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
