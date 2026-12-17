package sbx

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

func keptCarried(w http.ResponseWriter, r *http.Request) bool {
	if carried(r) {
		return true
	}
	reply(w, http.StatusForbidden, map[string]string{
		"code": "kept_controller_only", "error": "kept checkpoints are only available through the controller",
	})
	return false
}

func (s *Server) keep(w http.ResponseWriter, r *http.Request) {
	if !keptCarried(w, r) {
		return
	}
	var body struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		WithSecrets bool   `json:"withSecrets"`
		// NetOp is the operation number of the controller's network lock it read the sandbox's network under.
		NetOp int64 `json:"netOp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		badRequest(w, `body must be {"id": "...", "name": "..."}`)
		return
	}
	meta, bytes, err := s.M.Keep(r.Context(), owner(r), r.PathValue("id"), body.ID, body.Name,
		body.WithSecrets && claimsOf(r).HasScope("secrets"), body.NetOp)
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	// Accepted: the copy is on this host's disk, and the store, when there is one, gets it in the background
	// (kept-stored, or kept-unstorable when it never can).
	reply(w, http.StatusAccepted, map[string]any{
		"id": meta.ID, "name": meta.Name, "bytes": bytes, "vcpus": meta.VCPUs, "memMiB": meta.MemMiB,
		"template": meta.Template, "arch": meta.Arch, "base": meta.Base, "vmm": meta.VMM, "storedFormat": meta.StoredFormat,
		"network": meta.Network(),
	})
}

func (s *Server) listKept(w http.ResponseWriter, r *http.Request) {
	if !keptCarried(w, r) {
		return
	}
	reply(w, http.StatusOK, map[string]any{"kept": s.M.ListKept(owner(r).Team)})
}

func (s *Server) deleteKept(w http.ResponseWriter, r *http.Request) {
	if !keptCarried(w, r) {
		return
	}
	if err := s.M.DeleteKept(owner(r).Team, r.PathValue("keptId")); err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createKept(w http.ResponseWriter, r *http.Request, id string, fromStored *StoredKept, opts CheckpointCreateOptions, started time.Time) {
	var c Created
	var policy secretproxy.PolicySummary
	var err error
	if fromStored != nil {
		c, policy, err = s.M.createFromStored(r.Context(), owner(r), *fromStored, opts)
	} else {
		c, policy, err = s.M.createFromKept(r.Context(), owner(r), id, opts)
	}
	if errors.Is(err, ErrFull) {
		err = ErrHostFull
	}
	if errors.Is(err, ErrHostFull) {
		keptError(w, http.StatusServiceUnavailable, "host_full", err)
		return
	}
	if err != nil {
		replyCreateError(w, r, err)
		return
	}
	out := createResponse(c, opts.CreateOptions, started)
	out["keptFrom"] = c.KeptFrom
	if c.ExpiresAt != nil {
		out["expiresAt"] = c.ExpiresAt
	}
	if opts.SecretPolicy != nil {
		out["secretPolicy"] = policy
	}
	if opts.PauseOnTimeout {
		out["onTimeout"] = "pause"
	}
	out["serverMs"] = ms(started)
	reply(w, http.StatusCreated, out)
}

func keptError(w http.ResponseWriter, status int, code string, err error) {
	reply(w, status, map[string]string{"code": code, "error": err.Error()})
}
