package host

import (
	"strings"
	"testing"
)

// The image unpacks with GNU tar, which keeps every entry's numeric owner, mode and file capabilities, symlinks
// included; busybox tar (the assemble container's) made every symlink root's and dropped every capability.
func TestTheImageUnpacksWithGNUTarKeepingOwnersAndCapabilities(t *testing.T) {
	i := strings.Index(templateRootfsScript, "cat > \"$work/assemble.sh\" <<'ASSEMBLE'\n")
	j := strings.Index(templateRootfsScript, "\nASSEMBLE\n")
	if i < 0 || j < i {
		t.Fatal("no assemble script in template-rootfs.sh")
	}
	if assemble := templateRootfsScript[i:j]; strings.Contains(assemble, "tar -x") {
		t.Error("the busybox assemble script unpacks the image itself")
	}
	for _, want := range []string{
		`docker export "$cid" | docker run -i --rm --name "$unpack" --network none --user 0 -v "$work":/w \`,
		`"${TEMPLATE_UNPACK_IMAGE:-debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e}"`,
		`tar --numeric-owner --same-owner --same-permissions --xattrs --xattrs-include='*' -x -C /w/root -f -`,
		`trap 'docker rm -f "$unpack" "$asm"`,
		`chown -h "$o" "$p"`,
	} {
		if !strings.Contains(templateRootfsScript, want) {
			t.Errorf("template-rootfs.sh has no %q", want)
		}
	}
}
