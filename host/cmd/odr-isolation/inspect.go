//go:build linux

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Holdings is what one VMM process can use: who it runs as, its capabilities, its seccomp state, its open files, its
// root and its namespaces. The isolation suite compares it with what a jailed VMM is allowed.
type Holdings struct {
	PID        int               `json:"pid"`
	UID        []int             `json:"uid"`
	GID        []int             `json:"gid"`
	Groups     []int             `json:"groups"`
	Caps       map[string]string `json:"caps"` // CapInh, CapPrm, CapEff, CapBnd, CapAmb
	NoNewPrivs bool              `json:"no_new_privs"`
	Seccomp    map[string]int    `json:"seccomp"` // per thread name: 0 off, 1 strict, 2 filter
	Root       string            `json:"root"`
	Cwd        string            `json:"cwd"`
	Files      []string          `json:"files"`
	SharedNS   []string          `json:"shared_ns"` // namespaces the process shares with the host's init
	Cgroup     string            `json:"cgroup"`
	Limits     map[string]string `json:"limits"`
}

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	pid := fs.Int("pid", 0, "process")
	_ = fs.Parse(args)
	h, err := Inspect(*pid)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(h, "", "  ")
	fmt.Println(string(b))
	return nil
}

// Inspect reads a process's holdings from /proc.
func Inspect(pid int) (*Holdings, error) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	status, err := os.ReadFile(filepath.Join(base, "status"))
	if err != nil {
		return nil, err
	}
	h := &Holdings{PID: pid, Caps: map[string]string{}, Seccomp: map[string]int{}, Limits: map[string]string{}}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Uid":
			h.UID = ints(v)
		case "Gid":
			h.GID = ints(v)
		case "Groups":
			h.Groups = ints(v)
		case "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb":
			h.Caps[k] = v
		case "NoNewPrivs":
			h.NoNewPrivs = v == "1"
		}
	}
	tasks, _ := os.ReadDir(filepath.Join(base, "task"))
	for _, t := range tasks {
		st, err := os.ReadFile(filepath.Join(base, "task", t.Name(), "status"))
		if err != nil {
			continue
		}
		name, mode := t.Name(), -1
		for _, line := range strings.Split(string(st), "\n") {
			if v, ok := strings.CutPrefix(line, "Name:"); ok {
				name = strings.TrimSpace(v) + "/" + t.Name()
			}
			if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
				mode, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
		h.Seccomp[name] = mode
	}
	h.Root, _ = os.Readlink(filepath.Join(base, "root"))
	h.Cwd, _ = os.Readlink(filepath.Join(base, "cwd"))
	fds, _ := os.ReadDir(filepath.Join(base, "fd"))
	for _, fd := range fds {
		if l, err := os.Readlink(filepath.Join(base, "fd", fd.Name())); err == nil {
			h.Files = append(h.Files, l)
		}
	}
	sort.Strings(h.Files)
	for _, ns := range []string{"mnt", "net", "pid", "ipc", "uts", "user", "cgroup"} {
		a, _ := os.Readlink(filepath.Join(base, "ns", ns))
		b, _ := os.Readlink(filepath.Join("/proc/1/ns", ns))
		if a != "" && a == b {
			h.SharedNS = append(h.SharedNS, ns)
		}
	}
	if b, err := os.ReadFile(filepath.Join(base, "cgroup")); err == nil {
		h.Cgroup = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(base, "limits")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			for _, k := range []string{"Max open files", "Max file size"} {
				if strings.HasPrefix(line, k) {
					h.Limits[k] = strings.Join(strings.Fields(strings.TrimPrefix(line, k)), " ")
				}
			}
		}
	}
	return h, nil
}

func ints(s string) []int {
	var out []int
	for _, f := range strings.Fields(s) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}
