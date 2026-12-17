package stored

import (
	"io"
	"os"
	"path/filepath"
)

// CopyDir copies a checkpoint directory's regular files into dst (created): each file is a reflink where the file
// system has them (cloneFile), a plain copy otherwise.
func CopyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		if err := copyFile(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer out.Close()
	if cloneFile(out, in) == nil {
		return nil
	}
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
