package vm

import (
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

// A sandbox restored from a kept checkpoint gets its own reflinked copy of the image, charged to its own VM project,
// never a hard link to the kept checkpoint's files: a link would keep the team's kept quota charged after the kept
// checkpoint is deleted. A fork child of a parent's own kept checkpoint still links it, as before.
func TestAKeptRestoreCopiesItsImageNeverLinksIt(t *testing.T) {
	for _, c := range []struct {
		private, link, copy bool
		want                jail.How
	}{
		{private: true, link: true, copy: true, want: jail.Copy},
		{private: false, link: true, copy: true, want: jail.Copy},
		{private: true, link: true, copy: false, want: jail.Link},
		{private: true, link: false, copy: false, want: jail.Copy},
		{private: false, link: false, copy: false, want: jail.Link},
	} {
		if got := imagePlacement(c.private, c.link, c.copy); got != c.want {
			t.Errorf("private %v, link %v, copy %v: %v, want %v", c.private, c.link, c.copy, got, c.want)
		}
	}
}
