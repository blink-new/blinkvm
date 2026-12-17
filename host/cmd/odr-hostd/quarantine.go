package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// quarantineRoots are the checkpoint roots a restart scans, each with its own quarantine: the sandbox service's local
// root, and on a jailed host the jails' kept checkpoints (jail.LocalRoot).
func quarantineRoots(c ServeConfig) []string {
	roots := []string{(&sbx.VMRuntime{WorkRoot: sandboxWorkRoot(c)}).LocalRoot()}
	if c.Shared || c.Trusted != nil {
		roots = append(roots, jailedLocalRoot(c))
	}
	return roots
}

// jailedLocalRoot is where a jailed host keeps its VMs' checkpoints that outlive them (sharedIsolation's jails).
func jailedLocalRoot(c ServeConfig) string {
	return jail.LocalRoot(jail.Config{Root: filepath.Join(c.Work, "jail")})
}

// sandboxWorkRoot is where the sandbox service keeps its clones and local checkpoints.
func sandboxWorkRoot(c ServeConfig) string { return c.Work + "/sbx" }

const quarantineUsage = `usage:
  odr-hostd quarantine list    [--json]
  odr-hostd quarantine restore <item> [--owner <team>/<session> --template <name> --id <sandbox id>]
  odr-hostd quarantine remove  <item> --yes
each with [--config /etc/odr/hostd.json]`

// cmdQuarantine lists, restores or removes checkpoint data a restart could not account for (issue 418). A restore
// runs only while the daemon is stopped, and the next start adopts what it put back; a remove needs --yes. Both are
// written to the root's quarantine log.
func cmdQuarantine(args []string) error {
	if len(args) == 0 {
		return errors.New(quarantineUsage)
	}
	sub, rest := args[0], args[1:]
	item := ""
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		item, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("quarantine "+sub, flag.ContinueOnError)
	path := fs.String("config", "/etc/odr/hostd.json", "configuration file")
	asJSON := fs.Bool("json", false, "list: print JSON")
	owner := fs.String("owner", "", "restore: the sandbox's <team>/<session>, when its record is what was missing")
	template := fs.String("template", "", "restore with --owner: the sandbox's template")
	sandboxID := fs.String("id", "", "restore with --owner: the sandbox's own ID, as its owner knows it")
	yes := fs.Bool("yes", false, "remove: the data goes for good")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if item == "" {
		item = fs.Arg(0)
	}
	c, err := readServeConfig(*path)
	if err != nil {
		return err
	}
	roots := quarantineRoots(c)
	by := operator()
	switch sub {
	case "list":
		items, err := quarantine.List(roots...)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(items)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "ITEM\tLAYER\tMIB\tSINCE\tREASON")
		for _, it := range items {
			fmt.Fprintf(w, "%s\t%s\t%.1f\t%s\t%s\n", it.ID, it.Layer, float64(it.Bytes)/(1<<20),
				it.At.Format(time.RFC3339), it.Reason)
		}
		return w.Flush()
	case "restore":
		it, err := quarantine.Find(item, roots...)
		if err != nil {
			return err
		}
		var prepare func(string) error
		target := ""
		switch {
		case it.Layer == "sbx":
			o := sbx.RestoreOptions{Owner: *owner, Template: *template, ID: *sandboxID, Root: it.Root}
			target = sbx.RestoreTarget(it.Name)
			prepare = func(dir string) error { return sbx.PrepareRestore(dir, o) }
			if *owner != "" {
				by += " owner=" + *owner + " template=" + *template + " id=" + *sandboxID
			}
		case *owner != "" || *template != "" || *sandboxID != "":
			return fmt.Errorf("--owner and --template restore a sandbox; %s is a %s item", it.ID, it.Layer)
		}
		if err := quarantine.Restore(it, by, target, prepare); err != nil {
			return err
		}
		fmt.Printf("restored %s; the next start serves it\n", it.ID)
		return nil
	case "remove":
		it, err := quarantine.Find(item, roots...)
		if err != nil {
			return err
		}
		if !*yes {
			return fmt.Errorf("remove deletes %s (%s, %.1f MiB, %s) for good: run it again with --yes", it.ID, it.Name,
				float64(it.Bytes)/(1<<20), it.Reason)
		}
		switch it.Layer {
		case "sbx":
			if c.Shared || c.Trusted != nil {
				jailRoot := jailedLocalRoot(c)
				unlockSbx, err := quarantine.Lock(it.Root)
				if err != nil {
					return err
				}
				defer unlockSbx()
				unlockJail, err := quarantine.Lock(jailRoot)
				if err != nil {
					return err
				}
				defer unlockJail()
				if err := removeJailedForSandboxItem(jailRoot, it); err != nil {
					return err
				}
			}
			return sbx.RemoveQuarantined(it, by) // and its owner's delete mark, once no copy remains
		case "vm":
			return jail.RemoveQuarantinedKept(it, by) // and the delete marks of the keeps it held, the same way
		}
		return quarantine.Remove(it, by)
	}
	return errors.New(quarantineUsage)
}

// removeJailedForSandboxItem deletes the unreferenced domain-owned kept checkpoint(s) referenced by a quarantined sbx
// item before the item's own metadata directory is removed, preventing orphans in <jail>/local/d<gid>.
func removeJailedForSandboxItem(jailRoot string, it quarantine.Item) error {
	meta, jailed, err := sbx.ReadJailedMeta(it.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !jailed || meta.Team == "" || meta.VM == "" {
		return nil
	}
	if meta.Entry == "" && meta.Name == "" {
		return fmt.Errorf("refusing to remove jailed checkpoints for %s/%s: metadata omits both entry and name", meta.Team, meta.VM)
	}
	if sbx.JailedCheckpointReferenced(it.Root, it.Path(), meta.Team, meta.VM, meta.Name, meta.Entry) {
		return nil
	}
	return deleteMatchingJailedKept(jailRoot, sandboxAccountPrefix+meta.Team, meta.VM, meta.Name, meta.Entry)
}

func deleteMatchingJailedKept(jailRoot, wantTeam, vmID, name, entry string) error {
	if entry == "" && name == "" {
		return fmt.Errorf("refusing wildcard delete of jailed checkpoints for %s/%s without entry or name", wantTeam, vmID)
	}
	top, err := os.ReadDir(jailRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	for _, d := range top {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "d") {
			continue
		}
		gid, gerr := strconv.Atoi(strings.TrimPrefix(d.Name(), "d"))
		if gerr != nil || d.Name() != "d"+strconv.Itoa(gid) {
			continue
		}
		domDir := filepath.Join(jailRoot, d.Name())
		ents, rerr := os.ReadDir(domDir)
		if rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), jail.RecordSuffix) {
				continue
			}
			fileEntry := strings.TrimSuffix(e.Name(), jail.RecordSuffix)
			b, rerr := os.ReadFile(filepath.Join(domDir, e.Name()))
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) {
					errs = append(errs, rerr)
				}
				continue
			}
			rec, perr := jail.ParseKeptRecord(b)
			if perr != nil || rec.Team != wantTeam || rec.VM != vmID {
				continue
			}
			recEntry := rec.Entry()
			if d.Name() != "d"+strconv.Itoa(rec.GID) {
				continue
			}
			if (!jail.IsKeptEntry(recEntry) && !jail.ServableName(recEntry)) || rec.Valid(rec.GID, fileEntry) != "" {
				continue
			}
			if entry != "" {
				if recEntry != entry {
					continue
				}
			} else if name == "" || rec.Name != name {
				continue
			}
			if derr := jail.DeleteKept(jailRoot, rec.GID, recEntry); derr != nil {
				errs = append(errs, derr)
				continue
			}
			jail.DropMarkIfUnused(jailRoot, rec.GID, recEntry)
		}
	}
	return errors.Join(errs...)
}

// operator names who ran a command, for the quarantine log.
func operator() string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return fmt.Sprintf("uid %d", os.Getuid())
}
