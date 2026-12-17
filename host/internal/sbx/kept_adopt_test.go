package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A87: a host snapshot of a sandbox, fetched from the store on another host, becomes that sandbox's own checkpoint
// there: adopted paused under the sandbox's id at the wake's epoch, with its files as the snapshot holds them, and
// given to the store under the sandbox's own id. A snapshot of another sandbox or template, or a directory that holds
// a record already, is refused before anything is adopted.
//
// Unjailed only: the jailed adoption is AdoptLocal's ImportStored, as every jailed stored wake's, which this package's
// fake runtimes do not implement.
func TestAHostSnapshotIsAdoptedAsItsOwnSandboxAndGivenToTheStore(t *testing.T) {
	for _, jailed := range []bool{false} {
		t.Run(map[bool]string{false: "unjailed", true: "jailed"}[jailed], func(t *testing.T) {
			meta, staged := storedSource(t, jailed)
			ctx := context.Background()
			rt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t), jailed: jailed}
			_, _, opts := newKeptTest(t, jailed)
			store := &fakeStore{}
			opts.Store = store
			dst := New(rt, opts, "h2")
			stage := func(name string) string {
				d := filepath.Join(dst.LocalRoot(), ".waking-"+name)
				copyTree(t, staged, d)
				return d
			}
			created, paused := time.Unix(1_800_000_000, 0).UTC(), time.Unix(1_800_000_600, 0).UTC()
			a := KeptAdoption{
				KeptID: testKeptID, Owner: me, ID: meta.SourceID, Template: meta.Template, Epoch: 3,
				Created: created, PausedAt: paused, TTLSeconds: 300, PauseOnTimeout: true,
				CreatedByToken: "tok-kid", AllowPublicTraffic: true, Arch: meta.Arch, MaxFormat: meta.StoredFormat,
			}
			if meta.CreatedAt.Before(paused) {
				a.PausedAt = meta.CreatedAt.Add(-time.Minute)
				paused = a.PausedAt
			}
			other := a
			other.ID = "h1-00000000000000aa"
			if err := PrepareKeptAdoption(stage("other"), other); !errors.Is(err, ErrKeptNotOfSandbox) {
				t.Fatalf("a snapshot adopted as another sandbox: %v", err)
			}
			tmpl := a
			tmpl.Template = "t3"
			if err := PrepareKeptAdoption(stage("tmpl"), tmpl); !errors.Is(err, ErrKeptNotOfSandbox) {
				t.Fatalf("a snapshot adopted at another template: %v", err)
			}
			team := a
			team.Owner = Owner{Team: "other", Session: me.Session}
			if err := PrepareKeptAdoption(stage("team"), team); !errors.Is(err, ErrKeptNotOfSandbox) {
				t.Fatalf("a snapshot adopted by another team: %v", err)
			}
			// Taken before the sandbox's last pause: it ran after the snapshot, which would roll it back.
			late := a
			late.PausedAt = meta.CreatedAt.Add(time.Minute)
			if err := PrepareKeptAdoption(stage("late"), late); !errors.Is(err, ErrKeptNotOfSandbox) {
				t.Fatalf("a snapshot older than the sandbox's pause: %v", err)
			}
			arch := a
			arch.Arch = "arm64"
			if err := PrepareKeptAdoption(stage("arch"), arch); !errors.Is(err, ErrKeptIncompatible) {
				t.Fatalf("a snapshot of another architecture: %v", err)
			}
			format := a
			format.MaxFormat = meta.StoredFormat - 1
			if meta.StoredFormat > 1 {
				if err := PrepareKeptAdoption(stage("format"), format); !errors.Is(err, ErrKeptIncompatible) {
					t.Fatalf("a snapshot of a newer stored format: %v", err)
				}
			}
			dir := stage("adopt")
			if err := PrepareKeptAdoption(dir, a); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, keptMetaName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the kept metadata stayed beside the sandbox's record: %v", err)
			}
			rec, err := readRecord(dir)
			if err != nil {
				t.Fatal(err)
			}
			if rec.ID != a.ID || rec.Team != me.Team || rec.Session != me.Session || rec.Template != meta.Template ||
				!rec.Paused || rec.Epoch != 3 || !rec.Created.Equal(created) || !rec.PausedAt.Equal(paused) ||
				rec.TTLSeconds != 300 || !rec.PauseOnTimeout || rec.Workdir != "/work" || rec.VCPUs != meta.VCPUs ||
				rec.MemMiB != meta.MemMiB || rec.CreatedByToken != "tok-kid" || !rec.AllowPublicTraffic {
				t.Fatalf("the sandbox's record: %+v", rec)
			}
			if err := PrepareKeptAdoption(dir, a); !errors.Is(err, ErrAdoptRefused) {
				t.Fatalf("a second preparation of the same directory: %v", err)
			}
			if err := dst.AdoptLocal(me, a.ID, dir, 3); err != nil {
				t.Fatalf("adopt: %v", err)
			}
			if info := mustFindInfo(t, dst, me, a.ID); info.State != StatePaused {
				t.Fatalf("the adopted sandbox is %s, want paused", info.State)
			}
			if _, _, n := store.last(); n != 0 {
				t.Fatalf("the store was given %d checkpoints before GiveToStore", n)
			}
			if !dst.GiveToStore(me.Team, a.ID) {
				t.Fatal("the adopted snapshot was not given to the store")
			}
			got, _, n := store.last()
			if n != 1 || got.ref.ID != a.ID || got.ref.Team != me.Team || got.ref.Template != meta.Template || got.epoch != 3 {
				t.Fatalf("the store was given %+v (%d calls), want the sandbox's own checkpoint at epoch 3", got, n)
			}
			if dst.GiveToStore("other", a.ID) {
				t.Fatal("another team's GiveToStore was taken")
			}
			// It wakes from the adopted checkpoint (this runtime's recovered clone), as any recovered sandbox does.
			if err := dst.Resume(ctx, me, a.ID); err != nil {
				t.Fatalf("resume: %v", err)
			}
			if res, err := dst.Exec(ctx, me, a.ID, "read recovered"); err != nil || res.Output != "yes" {
				t.Fatalf("read after the adoption: %+v %v", res, err)
			}
			// Not paused on local disk any more: nothing is given.
			if dst.GiveToStore(me.Team, a.ID) {
				t.Fatal("a running sandbox was given to the store")
			}
		})
	}
}
