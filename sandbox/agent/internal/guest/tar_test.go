package guest

import (
	"archive/tar"
	"io"
)

func newTar(w io.Writer, name, content string) *tar.Writer {
	tw := tar.NewWriter(w)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(content))
	return tw
}
