package guest

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
)

// Internal endpoints the host agent calls over the guest socket. The direct listener and the controller's relay
// refuse client paths that start with "/_", so only the host reaches these.
func (s *Server) registerInternal() {
	s.mux.HandleFunc("PUT /_restore", s.restoreSnapshot)
	s.mux.HandleFunc("POST /_link", s.link)
}

// restoreSnapshot extracts a snapshot tar at the sandbox root. It runs inside the sandbox, so symlinks in the archive
// can only ever point at the sandbox's own files.
func (s *Server) restoreSnapshot(w http.ResponseWriter, r *http.Request) {
	removed := 0
	var skipped []string
	n, err := extractTar(r.Body, "/", func(string) { removed++ }, func(path string, err error) {
		// Mount points (read-only binds, busy files) are not the sandbox's own files; skip them.
		if len(skipped) < 20 {
			skipped = append(skipped, path+": "+err.Error())
		}
	})
	if err != nil {
		fail(w, 400, "restore_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"files": n, "removed": removed, "skipped": skipped})
}

// link points a path at a volume's mount. An empty directory in the way is replaced; anything else is an error.
func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target string `json:"target"`
		Link   string `json:"link"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	link, err := resolve(body.Link)
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	if cur, err := os.Readlink(link); err == nil && cur == body.Target {
		w.WriteHeader(204)
		return
	}
	if info, err := os.Lstat(link); err == nil {
		if !info.IsDir() {
			fail(w, 409, "already_exists", link+" exists and is not an empty directory")
			return
		}
		if err := os.Remove(link); err != nil {
			fail(w, 409, "already_exists", link+" is not empty")
			return
		}
	}
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink(body.Target, link); err != nil {
		failErr(w, err)
		return
	}
	w.WriteHeader(204)
}
