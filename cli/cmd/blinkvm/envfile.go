package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// apiKeyVar is the variable `init` writes and every command reads.
const apiKeyVar = "BLINK_SANDBOX_API_KEY"

// projectEnvFiles are the files in the working directory a key is read from after --token and the environment.
var projectEnvFiles = []string{".env.local", ".env"}

// envFileValue returns the value of name in a KEY=VALUE file: `export ` prefixes, optional single or double quotes,
// comments and blank lines are understood; the last assignment wins, as in dotenv loaders.
func envFileValue(path, name string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	val := ""
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := envAssignment(line); ok && k == name {
			val = v
		}
	}
	return val
}

// envAssignment parses one line of an env file.
func envAssignment(line string) (key, value string, ok bool) {
	s := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}
	s = strings.TrimPrefix(s, "export ")
	k, v, found := strings.Cut(s, "=")
	if !found {
		return "", "", false
	}
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return k, v[1 : end+1], k != ""
		}
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return k, v, k != ""
}

// projectKey is the key in ./.env.local, else ./.env, and the file it came from.
func projectKey() (key, file string) {
	for _, f := range projectEnvFiles {
		if v := envFileValue(f, apiKeyVar); v != "" {
			return v, f
		}
	}
	return "", ""
}

// writeEnvKey sets name=value in the env file at path: it replaces every uncommented assignment of name, or appends
// one, and keeps every other line byte for byte. The file is written to a temporary file and renamed, mode 0600.
func writeEnvKey(path, name, value string) error {
	if isSymlink(path) {
		return errors.New(path + " is a symbolic link")
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var out bytes.Buffer
	replaced := false
	eol := "\n"
	if bytes.Contains(old, []byte("\r\n")) {
		eol = "\r\n"
	}
	rest := old
	for len(rest) > 0 {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i+1], rest[i+1:]
		} else {
			rest = nil
		}
		if k, _, ok := envAssignment(string(bytes.TrimRight(line, "\r\n"))); ok && k == name {
			trimmed := strings.TrimLeft(string(line), " \t")
			prefix := string(line[:len(line)-len(trimmed)])
			if strings.HasPrefix(trimmed, "export ") {
				prefix += "export "
			}
			ending := ""
			if bytes.HasSuffix(line, []byte("\r\n")) {
				ending = "\r\n"
			} else if bytes.HasSuffix(line, []byte("\n")) {
				ending = "\n"
			}
			out.WriteString(prefix + name + "=" + value + ending)
			replaced = true
			continue
		}
		out.Write(line)
	}
	if !replaced {
		if out.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
			out.WriteString(eol)
		}
		out.WriteString(name + "=" + value + eol)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(out.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// isSymlink is true when path itself is a symbolic link (to anything, or to nothing).
func isSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

// gitBinary is the git program; tests point it at a name that does not exist to act as a machine without git.
var gitBinary = "git"

// gitOK runs `git args...` in dir: ok is true when git exits 0; found is false when there is no git binary.
func gitOK(dir string, args ...string) (ok, found bool) {
	path, err := exec.LookPath(gitBinary)
	if err != nil {
		return false, false
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Run() == nil, true
}

// ensureGitIgnored makes sure the env file at path is never committed: inside a git work tree a tracked file is
// refused and an unignored one is added to .gitignore; outside git (or with no git) .gitignore still lists it.
// added is true when it changed .gitignore.
func ensureGitIgnored(path string) (added bool, err error) {
	// git's checks below see the link, not the file it points to, which may be tracked anywhere.
	if isSymlink(path) {
		return false, withFix(usageErr(path+" is a symbolic link, so git's checks would not cover the file the key goes to"),
			"pass the file it points to with --env-file, or replace the link with a file of its own")
	}
	dir, name := filepath.Dir(path), filepath.Base(path)
	inside, found := gitOK(dir, "rev-parse", "--is-inside-work-tree")
	if found && inside {
		if tracked, _ := gitOK(dir, "ls-files", "--error-unmatch", "--", name); tracked {
			return false, withFix(usageErr(path+" is tracked by git, so a key written there would be committed"),
				"untrack it with `git rm --cached "+path+"`, commit that, then run the command again")
		}
		if ignored, _ := gitOK(dir, "check-ignore", "-q", "--", name); ignored {
			return false, nil
		}
		if err := appendGitignore(dir, name); err != nil {
			return false, err
		}
		if ignored, _ := gitOK(dir, "check-ignore", "-q", "--", name); !ignored {
			return true, withFix(usageErr("git still does not ignore "+path+" after adding it to .gitignore"),
				"remove the rule that un-ignores it (a line starting with !) from your .gitignore files")
		}
		return true, nil
	}
	if gitignoreLists(dir, name) {
		return false, nil
	}
	if err := appendGitignore(dir, name); err != nil {
		return false, err
	}
	return true, nil
}

func gitignoreLists(dir, name string) bool {
	b, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(strings.TrimSuffix(l, "\r"))
		if l == name || l == "/"+name {
			return true
		}
	}
	return false
}

// appendGitignore adds name on its own line to dir/.gitignore, keeping what is there.
func appendGitignore(dir, name string) error {
	p := filepath.Join(dir, ".gitignore")
	old, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	add := name + "\n"
	if len(old) > 0 && !bytes.HasSuffix(old, []byte("\n")) {
		add = "\n" + add
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(add); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
