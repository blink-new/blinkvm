//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// probeOpen opens a path for reading ("r") or writing ("w"), or connects to a unix socket ("c"); the suite runs it
// under another user.
func probeOpen(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: probe-open r|w|c PATH")
	}
	if args[0] == "c" {
		c, err := net.Dial("unix", args[1])
		if err != nil {
			return err
		}
		return c.Close()
	}
	flag := os.O_RDONLY
	if args[0] == "w" {
		flag = os.O_WRONLY
	}
	f, err := os.OpenFile(args[1], flag, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

// probeTap drops to uid:gid, then attaches to (or tries to create) the named tap with TUNSETIFF.
func probeTap(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: probe-tap NAME UID GID")
	}
	uid, _ := strconv.Atoi(args[1])
	gid, _ := strconv.Atoi(args[2])
	if err := unix.Setgroups(nil); err != nil {
		return err
	}
	if err := unix.Setgid(gid); err != nil {
		return err
	}
	if err := unix.Setuid(uid); err != nil {
		return err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open /dev/net/tun: %w", err)
	}
	defer unix.Close(fd)
	var req [unix.IFNAMSIZ + 64]byte
	copy(req[:], args[0])
	*(*uint16)(unsafe.Pointer(&req[unix.IFNAMSIZ])) = unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req[0]))); e != 0 {
		return fmt.Errorf("TUNSETIFF %s: %w", args[0], e)
	}
	return nil
}

// probeAbstract drops to uid:gid and connects to each abstract unix socket named (each "@name"), printing the ones it
// reached as JSON.
func probeAbstract(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: probe-abstract UID GID @NAME...")
	}
	uid, _ := strconv.Atoi(args[0])
	gid, _ := strconv.Atoi(args[1])
	if err := unix.Setgroups(nil); err != nil {
		return err
	}
	if err := unix.Setgid(gid); err != nil {
		return err
	}
	if err := unix.Setuid(uid); err != nil {
		return err
	}
	reached := []string{}
	for _, n := range args[2:] {
		if c, err := net.DialTimeout("unix", n, 500*time.Millisecond); err == nil {
			reached = append(reached, n)
			c.Close()
		}
	}
	b, _ := json.Marshal(reached)
	fmt.Println(string(b))
	return nil
}

// tapIn tries to attach to (or create) a tap as uid:gid inside a namespace ("" for the host's).
func tapIn(uid, gid int, ns, name string) error {
	self, _ := os.Executable()
	args := []string{self, "probe-tap", name, strconv.Itoa(uid), strconv.Itoa(gid)}
	if ns != "" {
		args = append([]string{"nsenter", "--net=" + ns, "--"}, args...)
	}
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}
