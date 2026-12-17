package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/hostlink"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// serve-local is one host's sandbox API with no controller: an API key guards it, and the daemon signs its own host
// grants with a key that lives only in its memory. Every call is the local team's and the local session's, so every
// client with the key sees the same sandboxes.
const (
	localTeam    = "local"
	localSession = "local"
	localKid     = "local"
	// localSlotBase is the first network slot: this daemon owns the host, so no golden boot holds slot 0 meanwhile.
	localSlotBase = 1
	// minLocalKeyLen is the shortest API key accepted (the generated one is 64 hex characters).
	minLocalKeyLen = 16
	// maxLocalVMs keeps every slot's address (10.200.0.0 + 4 per slot, host/internal/net) inside 10.200.0.0/16.
	maxLocalVMs = 4096
)

// localScopes are every scope a host grant may carry (sbx validGrantScopes): the key's holder owns the host.
var localScopes = []string{"create", "read", "exec", "write", "lifecycle", "fork", "secrets"}

var templateNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// goldenFlags is the repeatable --golden: name=/path, or a plain path, which names the template "default".
type goldenFlags map[string]string

func (g goldenFlags) String() string {
	parts := make([]string, 0, len(g))
	for name, dir := range g {
		parts = append(parts, name+"="+dir)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (g goldenFlags) Set(v string) error {
	name, dir := "default", v
	// A path may hold "=" itself: only a name before it (no "/") makes it name=/path.
	if n, d, ok := strings.Cut(v, "="); ok && !strings.Contains(n, "/") {
		name, dir = n, d
	}
	if !templateNameRE.MatchString(name) {
		return fmt.Errorf("template name %q: use letters, digits, '.', '_' or '-' (at most 64)", name)
	}
	if dir == "" {
		return fmt.Errorf("template %q: no golden directory", name)
	}
	if _, dup := g[name]; dup {
		return fmt.Errorf("template %q is given twice", name)
	}
	g[name] = filepath.Clean(dir)
	return nil
}

type serveLocalOptions struct {
	goldens goldenFlags
	work    string
	listen  string
	apiKey  string
	ready   int
	maxVMs  int
}

// parseServeLocal reads serve-local's flags; envKey (BLINKVM_LOCAL_KEY) is the key when --api-key is not given, so the
// key need not sit in the process's arguments, where every user of the host can read it.
func parseServeLocal(args []string, envKey string) (serveLocalOptions, error) {
	o := serveLocalOptions{goldens: goldenFlags{}}
	fs := flag.NewFlagSet("serve-local", flag.ContinueOnError)
	fs.Var(o.goldens, "golden", "golden snapshot directory (odr-hostd golden): name=/path, or a plain path for the template \"default\"; repeatable")
	fs.StringVar(&o.work, "work", "/srv/vms", "clone work root (XFS with reflink)")
	fs.StringVar(&o.listen, "listen", "127.0.0.1:8080", "address the sandbox API listens on")
	fs.StringVar(&o.apiKey, "api-key", "", "API key every call must carry (Authorization: Bearer or X-API-Key); default $BLINKVM_LOCAL_KEY, else one is generated on a loopback --listen")
	fs.IntVar(&o.ready, "ready", 2, "ready clones kept per template")
	fs.IntVar(&o.maxVMs, "max-vms", 16, "sandboxes and ready clones together, at most")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if o.apiKey == "" {
		o.apiKey = envKey
	}
	switch {
	case len(o.goldens) == 0:
		return o, errors.New("--golden is required (make one with odr-hostd golden)")
	case o.maxVMs < 1 || o.maxVMs > maxLocalVMs:
		return o, fmt.Errorf("--max-vms must be 1 to %d", maxLocalVMs)
	case o.ready < 0:
		return o, errors.New("--ready must be 0 or more")
	case o.ready*len(o.goldens) > o.maxVMs:
		return o, fmt.Errorf("--ready %d for %d templates holds more clones than --max-vms %d", o.ready, len(o.goldens), o.maxVMs)
	}
	return o, nil
}

// isLoopbackListen says whether a listen address takes connections from this host only.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// localAPIKey returns the key calls must carry: the one given, or (only on a loopback address) a fresh random one.
func localAPIKey(listen, key string) (string, bool, error) {
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return "", false, fmt.Errorf("--listen %q: %w", listen, err)
	}
	if key == "" {
		if !isLoopbackListen(listen) {
			return "", false, fmt.Errorf("--listen %s takes connections from other machines: pass --api-key (or set BLINKVM_LOCAL_KEY)", listen)
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", false, err
		}
		return hex.EncodeToString(b), true, nil
	}
	if len(key) < minLocalKeyLen {
		return "", false, fmt.Errorf("--api-key must be at least %d characters", minLocalKeyLen)
	}
	return key, false, nil
}

// loadLocalGoldens checks each golden directory holds a snapshot and reads its memory size from the memory file.
func loadLocalGoldens(dirs goldenFlags) (map[string]*vm.Golden, error) {
	out := make(map[string]*vm.Golden, len(dirs))
	for name, dir := range dirs {
		g := loadGolden(dir, 0, 0)
		for _, p := range []string{g.RootfsPath(), filepath.Join(dir, "vmstate")} {
			if _, err := os.Stat(p); err != nil {
				return nil, fmt.Errorf("golden %s: %w (make one with odr-hostd golden --dir %s)", name, err, dir)
			}
		}
		st, err := os.Stat(filepath.Join(dir, "mem"))
		if err != nil {
			return nil, fmt.Errorf("golden %s: %w (make one with odr-hostd golden --dir %s)", name, err, dir)
		}
		g.MemMiB = int(st.Size() >> 20)
		g.InitWake()
		out[name] = g
	}
	return out, nil
}

// localGrants mints the daemon's own host grants: the local team's, carried (this daemon is the host's controller, so
// a call may set a network policy or name an ID), with every scope and every sandbox. One grant serves every call
// until half its life is gone, so the verifier checks a signature about twice per grant life, not once per call.
type localGrants struct {
	priv ed25519.PrivateKey
	life time.Duration
	now  func() time.Time
	mu   sync.Mutex
	tok  string
	exp  time.Time
}

func (g *localGrants) token() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.tok != "" && g.exp.Sub(now) > g.life/2 {
		return g.tok, nil
	}
	exp := time.Unix(now.Add(g.life).Unix(), 0)
	body, err := json.Marshal(sbx.Claims{Team: localTeam, Session: localSession, Scope: "sandbox:v2", Exp: exp.Unix(),
		Carried: true, Scopes: localScopes, Sandboxes: &sbx.SandboxScope{Kind: "*"}, TokenKid: localKid})
	if err != nil {
		return "", err
	}
	signed := "v1." + base64.RawURLEncoding.EncodeToString(body)
	g.tok = signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.priv, []byte(signed)))
	g.exp = exp
	return g.tok, nil
}

type localHealth struct {
	OK        bool     `json:"ok"`
	Ready     int      `json:"ready"`
	Running   int      `json:"running"`
	Templates []string `json:"templates"`
}

// localAPI puts the API key in front of sbx.Server: a call with the key is admitted with a fresh local grant, exactly
// as the host link admits a call the controller carries (sbx.LinkAuth), and renewed while it lasts.
type localAPI struct {
	next       http.Handler
	auth       hostlink.Auth
	grants     *localGrants
	key        [sha256.Size]byte
	renewEvery time.Duration
	health     func() localHealth
}

func newLocalAPI(m *sbx.Manager, templates []string, apiKey string) (*localAPI, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	v, err := sbx.NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		return nil, err
	}
	names := append([]string(nil), templates...)
	sort.Strings(names)
	return &localAPI{
		next:   newLocalCompat(m, (&sbx.Server{M: m, Tokens: v}).Handler(), names),
		auth:   sbx.LinkAuth(v),
		grants: &localGrants{priv: priv, life: sbx.MaxTokenLife, now: time.Now},
		key:    sha256.Sum256([]byte(apiKey)),
		// Every renewal brings a grant with at least half of its 5 minutes left: a call never reaches its expiry.
		renewEvery: sbx.MaxTokenLife / 5,
		health: func() localHealth {
			st := m.Stats()
			h := localHealth{OK: true, Running: st.Live, Templates: names}
			for _, n := range st.Ready {
				h.Ready += n
			}
			return h
		},
	}, nil
}

func localReply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// presentedKey is the key a call carries: Authorization: Bearer, X-API-Key, or (a WebSocket, which cannot set headers
// from a browser) ?access_token=, as at the controller.
func presentedKey(r *http.Request) string {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return tok
	}
	if k := r.Header.Get("X-API-Key"); k != "" {
		return k
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return r.URL.Query().Get("access_token")
	}
	return ""
}

func (a *localAPI) authorized(r *http.Request) bool {
	k := presentedKey(r)
	if k == "" {
		return false
	}
	sum := sha256.Sum256([]byte(k))
	return subtle.ConstantTimeCompare(sum[:], a.key[:]) == 1
}

func fromLoopback(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// scrubLocalRequest drops the API key and the controller's own headers before the call reaches sbx.Server, so a
// sandbox's app behind /ports never sees the key and no client speaks for the controller.
func scrubLocalRequest(r *http.Request) {
	r.Header.Del("Authorization")
	r.Header.Del("X-API-Key")
	for h := range r.Header {
		if strings.HasPrefix(strings.ToLower(h), "x-odr-") {
			r.Header.Del(h)
		}
	}
	if q := r.URL.Query(); q.Has("access_token") {
		q.Del("access_token")
		r.URL.RawQuery = q.Encode()
	}
}

func (a *localAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			localReply(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		// Open to this host itself; from elsewhere it needs the key too.
		if !fromLoopback(r) && !a.authorized(r) {
			localReply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		localReply(w, http.StatusOK, a.health())
		return
	}
	if !a.authorized(r) {
		localReply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	// There is no session to hand out: clients call this address directly, as with a deployment that has no hosts.
	if r.URL.Path == "/v1/sessions" || strings.HasPrefix(r.URL.Path, "/v1/sessions/") {
		localReply(w, http.StatusNotImplemented, map[string]string{"error": "local_direct_mode"})
		return
	}
	tok, err := a.grants.token()
	if err != nil {
		localReply(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	adm := a.auth("Bearer " + tok)
	if adm.Status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(adm.Status)
		_, _ = w.Write(adm.Body)
		return
	}
	ctx := adm.Bind(r.Context())
	r = r.Clone(ctx)
	scrubLocalRequest(r)
	stop := a.keepRenewed(ctx)
	defer stop()
	a.next.ServeHTTP(w, r)
}

// keepRenewed extends a call's grant while the call lasts, as the controller's "auth" frames do for a call it carries,
// so a terminal, a watch or a long command outlives the grant it started with. The returned func stops it.
func (a *localAPI) keepRenewed(bound context.Context) func() {
	var mu sync.Mutex
	stopped := false
	var t *time.Timer
	renew := func() {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return
		}
		if tok, err := a.grants.token(); err == nil {
			if adm := a.auth("Bearer " + tok); adm.Renew != nil {
				adm.Renew(bound)
			}
		}
		t.Reset(a.renewEvery)
	}
	mu.Lock()
	t = time.AfterFunc(a.renewEvery, renew)
	mu.Unlock()
	return func() {
		mu.Lock()
		stopped = true
		t.Stop()
		mu.Unlock()
	}
}

// localOwner owns every sandbox: every call is the local team's local session's.
var localOwner = sbx.Owner{Team: localTeam, Session: localSession}

const (
	// maxLocalLabels caps the labels, and the metadata, one sandbox keeps; maxLocalLabelKey and maxLocalLabelValue cap
	// each one's key and value, in bytes.
	maxLocalLabels     = 64
	maxLocalLabelKey   = 256
	maxLocalLabelValue = 2048
	// localIdemFor is how long a create's Idempotency-Key names its sandbox; maxLocalIdem caps the keys held.
	localIdemFor = 10 * time.Minute
	maxLocalIdem = 4096
	// localIdemWait is how long a create waits for an earlier one with its Idempotency-Key before it answers 409
	// idempotency_in_progress, which both SDKs retry: well inside its grant's life, which is renewed only while a call
	// runs on sbx.Server.
	localIdemWait = time.Minute
	// localDefaultTTL is a create's lifetime when it names none, as the controller's default (SANDBOX_DEFAULT_TTL_MINUTES).
	localDefaultTTL = 3600
	// maxLocalCreateBody is the largest create body taken (sbx.Server's own limit).
	maxLocalCreateBody = 256 << 10
	// isoMillis is a time as JavaScript's toISOString writes it, which the controller answers and both SDKs read.
	isoMillis = "2006-01-02T15:04:05.000Z07:00"
)

// localNotLocal are create fields only a controller serves: refused (501), never dropped, so a caller never gets a
// sandbox without what it asked for.
var localNotLocal = map[string]string{
	"secrets":     "secrets are a controller's (write-only team secrets); pass values in env",
	"secretRules": "secret rules need a controller's egress policy",
	"snapshot":    "snapshots live in a controller's store; create from a template",
	"image":       "images are built by a controller; make a golden with odr-hostd golden and pass it with --golden",
	"size":        "each template runs at the size its golden was made with (odr-hostd golden --vcpus --mem); leave out size, cpuCount and memoryMB",
	"volumes":     "volumes are a controller's",
	"models":      "model files live in a controller's store",
	"market":      "a market picks a controller's machines; this host runs every sandbox itself",
}

// localArch is this host's architecture as the API names it.
var localArch = map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]

// localMeta is what a sandbox's create or PATCH gave it that the host does not keep: its labels and metadata, and the
// network policy as asked, which a read shows as the controller does.
type localMeta struct {
	labels, metadata map[string]string
	network          json.RawMessage
}

// localCreate is one Idempotency-Key's create: a retry with the key waits for it and gets its sandbox, as at the
// controller, instead of a second one.
type localCreate struct {
	done chan struct{}
	at   time.Time
	id   string // the sandbox it made; empty while it runs, and kept only once it made one
}

// localCompat answers the controller's sandbox API (src/sandbox/api.ts), which both SDKs speak, over this host's own
// (sbx.Server): a create without a template takes the default one; a sandbox reads as the controller shows a host's
// sandbox (hostView), paused ones included, with the labels and metadata its create or a PATCH gave it; connect
// resumes a paused one; pause, resume and timeout answer the sandbox. Every other call goes to sbx.Server as it came.
type localCompat struct {
	m    *sbx.Manager
	next http.Handler
	mux  *http.ServeMux
	// defaultTemplate is a create's template when it names none ("" when "default" is not served and several are).
	defaultTemplate string
	now             func() time.Time
	// idemWait is how long a create waits for an earlier one with its Idempotency-Key (localIdemWait).
	idemWait time.Duration
	mu       sync.Mutex
	meta     map[string]localMeta
	idem     map[string]*localCreate
}

func newLocalCompat(m *sbx.Manager, next http.Handler, templates []string) *localCompat {
	c := &localCompat{m: m, next: next, mux: http.NewServeMux(), now: time.Now, idemWait: localIdemWait,
		meta: map[string]localMeta{}, idem: map[string]*localCreate{}}
	switch {
	case slices.Contains(templates, "default"):
		c.defaultTemplate = "default"
	case len(templates) == 1:
		c.defaultTemplate = templates[0]
	}
	m.OnGone(c.forget)
	c.mux.HandleFunc("POST /v1/sandboxes", c.create)
	c.mux.HandleFunc("GET /v1/sandboxes", c.list)
	c.mux.HandleFunc("GET /v1/sandboxes/{id}", c.get)
	c.mux.HandleFunc("PATCH /v1/sandboxes/{id}", c.patch)
	c.mux.HandleFunc("POST /v1/sandboxes/{id}/pause", c.lifecycle)
	c.mux.HandleFunc("POST /v1/sandboxes/{id}/resume", c.lifecycle)
	c.mux.HandleFunc("POST /v1/sandboxes/{id}/timeout", c.lifecycle)
	c.mux.HandleFunc("POST /v1/sandboxes/{id}/connect", c.connect)
	c.mux.HandleFunc("DELETE /v1/sandboxes/{id}", c.destroy)
	c.mux.HandleFunc("GET /v1/sizes", func(w http.ResponseWriter, _ *http.Request) {
		localError(w, http.StatusNotImplemented, "not_supported_local", localNotLocal["size"])
	})
	c.mux.Handle("/", next)
	return c
}

func (c *localCompat) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.mux.ServeHTTP(w, r) }

// localError answers a refusal in the controller's error shape.
func localError(w http.ResponseWriter, status int, code, msg string) {
	localReply(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg, "retryable": false}})
}

// forget drops what the shim holds for a sandbox once it is gone.
func (c *localCompat) forget(id string) {
	c.mu.Lock()
	delete(c.meta, id)
	c.mu.Unlock()
}

// call runs one call on sbx.Server with r's grant (its context) and returns the answer. path is escaped, so an ID
// reaches sbx.Server's routes as the caller sent it.
func (c *localCompat) call(r *http.Request, method, path string, body []byte) *httptest.ResponseRecorder {
	req := r.Clone(r.Context())
	req.Method = method
	u, err := url.Parse(path)
	if err != nil {
		u = &url.URL{Path: path}
	}
	req.URL = &url.URL{Path: u.Path, RawPath: u.RawPath}
	req.RequestURI = ""
	req.Header.Del("Idempotency-Key")
	req.Header.Set("Content-Type", "application/json")
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	c.next.ServeHTTP(rec, req)
	return rec
}

// relay copies sbx.Server's answer to w as it came.
func relay(w http.ResponseWriter, rec *httptest.ResponseRecorder) {
	for k, v := range rec.Header() {
		if k != "Content-Length" {
			w.Header()[k] = v
		}
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// answer replies with the sandbox's view over sbx.Server's own answer fields (its timings, readyMs, lifetimeKept...),
// with its headers (Server-Timing, X-Sandbox-Woke).
func (c *localCompat) answer(w http.ResponseWriter, rec *httptest.ResponseRecorder, info sbx.Info) {
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	timings, _ := out["timings"].(map[string]any)
	maps.Copy(out, c.view(info, timings))
	for _, h := range []string{"Server-Timing", "X-Sandbox-Woke"} {
		if v := rec.Header().Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	localReply(w, rec.Code, out)
}

// info is a sandbox's record, paused or not (sbx.Server's GET answers a paused one 409).
func (c *localCompat) info(id string) (sbx.Info, bool) {
	for _, i := range c.m.List(localOwner) {
		if i.ID == id {
			return i, true
		}
	}
	return sbx.Info{}, false
}

func localNotFound(w http.ResponseWriter, id string) {
	localError(w, http.StatusNotFound, "not_found", "sandbox "+id+" not found")
}

func isoTime(t time.Time) string { return t.UTC().Format(isoMillis) }

// view is a sandbox as the controller shows a host's (src/sandbox/host-view.ts hostView).
func (c *localCompat) view(i sbx.Info, timings map[string]any) map[string]any {
	status := "running"
	switch {
	case i.Paused:
		status = "paused"
	case i.State == sbx.StateInterrupted:
		status = "interrupted"
	}
	c.mu.Lock()
	meta := c.meta[i.ID]
	c.mu.Unlock()
	labels, metadata := meta.labels, meta.metadata
	if labels == nil {
		labels = map[string]string{}
	}
	if metadata == nil {
		metadata = map[string]string{}
	}
	var network any = map[string]string{"mode": "open"}
	if meta.network != nil {
		network = meta.network
	}
	if timings == nil {
		timings = map[string]any{}
	}
	envNames := i.EnvNames
	if envNames == nil {
		envNames = []string{}
	}
	onTimeout := "delete"
	if i.PauseOnTimeout {
		onTimeout = "pause"
	}
	created, expires := isoTime(i.Created), ""
	if i.Expires != nil {
		expires = isoTime(*i.Expires)
	}
	out := map[string]any{
		"id": i.ID, "status": status, "size": i.Template, "image": "template:" + i.Template,
		"labels": labels, "metadata": metadata, "network": network, "createdAt": created, "expiresAt": expires,
		"onTimeout": onTimeout, "envNames": envNames, "volumes": []any{}, "dataPlane": nil, "memorySnapshots": true,
		"usage": map[string]any{"seconds": 0, "costUsd": 0}, "timings": timings,
		"checkpointSeconds": i.CheckpointSeconds, "checkpointStored": false, "stored": false, "backend": "microvm",
		"state": i.State, "path": "host-via-controller",
	}
	if status == "running" {
		out["readyAt"] = created
	}
	if i.StateReason != "" {
		out["stateReason"] = i.StateReason
	}
	if i.ForkedFrom != "" {
		out["forkedFrom"] = i.ForkedFrom
	}
	if i.AutoRecover {
		out["autoRecover"] = true
	}
	if i.LastCheckpointAt != nil {
		out["lastCheckpointAt"] = isoTime(*i.LastCheckpointAt)
	}
	if i.CheckpointRev != 0 {
		out["checkpointRevision"] = i.CheckpointRev
	}
	if i.Shape.VCPUs > 0 {
		out["vcpus"] = i.Shape.VCPUs
	}
	if i.Shape.MemMiB > 0 {
		out["memoryMB"] = i.Shape.MemMiB
	}
	return out
}

// localLabels reads a create's or a PATCH's labels or metadata: an object of strings.
func localLabels(raw json.RawMessage, field string) (map[string]string, error) {
	if raw == nil || string(raw) == "null" {
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s must be an object of strings", field)
	}
	if len(m) > maxLocalLabels {
		return nil, fmt.Errorf("%s holds %d keys: at most %d", field, len(m), maxLocalLabels)
	}
	for k, v := range m {
		if k == "" || len(k) > maxLocalLabelKey || len(v) > maxLocalLabelValue {
			return nil, fmt.Errorf("%s keys must be 1 to %d bytes and values at most %d", field, maxLocalLabelKey, maxLocalLabelValue)
		}
	}
	return m, nil
}

// present says whether a JSON object holds key with a value: not null, false, "", [] or {}.
func present(body map[string]json.RawMessage, key string) bool {
	v, ok := body[key]
	if !ok {
		return false
	}
	switch s := string(bytes.Join(bytes.Fields(v), nil)); s {
	case "null", "false", `""`, "[]", "{}":
		return false
	}
	return true
}

// create is POST /v1/sandboxes in the controller's shape: the template defaults, labels and metadata are kept here,
// and what only a controller serves is refused.
func (c *localCompat) create(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLocalCreateBody))
	if err != nil {
		localError(w, http.StatusRequestEntityTooLarge, "bad_request", "the create body is larger than 256 KiB")
		return
	}
	// No body, or null, is a create with every default.
	var body map[string]json.RawMessage
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &body) != nil {
		localError(w, http.StatusBadRequest, "bad_request", "the body must be a JSON object")
		return
	}
	if body == nil {
		body = map[string]json.RawMessage{}
	}
	for _, k := range slices.Sorted(maps.Keys(localNotLocal)) {
		if present(body, k) {
			localError(w, http.StatusNotImplemented, "not_supported_local", k+": "+localNotLocal[k])
			return
		}
	}
	if present(body, "autoResume") {
		localError(w, http.StatusNotImplemented, "not_supported_local",
			"autoResume: a controller resumes on traffic; resume the sandbox with sandbox.resume() or connect")
		return
	}
	// aiEnabled false would cut AI providers off at a controller's egress gateway, which this host has not.
	if v, ok := body["aiEnabled"]; ok && string(bytes.TrimSpace(v)) == "false" {
		localError(w, http.StatusNotImplemented, "not_supported_local",
			"aiEnabled: AI-provider egress is gated by a controller; use network mode none to cut all egress")
		return
	}
	var arch string
	if v := body["arch"]; v != nil && json.Unmarshal(v, &arch) == nil && arch != "" && arch != localArch {
		localError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("arch %s: this host runs %s sandboxes", arch, localArch))
		return
	}
	if status, code, msg := localNetworkCheck(body["network"]); status != 0 {
		localError(w, status, code, msg)
		return
	}
	// A create that names no lifetime ends after the controller's default one, never "until deleted".
	if v, ok := body["ttlSeconds"]; !ok || string(bytes.TrimSpace(v)) == "null" {
		body["ttlSeconds"] = json.RawMessage(strconv.Itoa(localDefaultTTL))
	}
	labels, err := localLabels(body["labels"], "labels")
	var metadata map[string]string
	if err == nil {
		metadata, err = localLabels(body["metadata"], "metadata")
	}
	if err != nil {
		localError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	meta := localMeta{labels: labels, metadata: metadata, network: body["network"]}
	delete(body, "labels")
	delete(body, "metadata")
	var tpl string
	if t := body["template"]; t != nil && json.Unmarshal(t, &tpl) != nil {
		localError(w, http.StatusBadRequest, "bad_request", "template must be a string")
		return
	}
	if (tpl == "" || tpl == "default" || tpl == "base") && !present(body, "fromKept") && !present(body, "fromStored") &&
		c.defaultTemplate != "" {
		body["template"], _ = json.Marshal(c.defaultTemplate)
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) > maxLocalLabelKey {
		localError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Idempotency-Key must be at most %d bytes", maxLocalLabelKey))
		return
	}
	var e *localCreate
	var madeID string
	if key != "" {
		var replay string
		c.mu.Lock()
		wait := c.idemWait
		c.mu.Unlock()
		if e, replay = c.claim(r.Context(), key, wait); e == nil {
			if replay == "" {
				w.Header().Set("Retry-After", "1")
				localReply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "idempotency_in_progress",
					"message": "a create with this Idempotency-Key is still under way", "retryable": true}})
				return
			}
			if info, ok := c.info(replay); ok {
				localReply(w, http.StatusOK, c.view(info, nil))
			} else {
				localNotFound(w, replay)
			}
			return
		}
		// Settled however this call ends (a panic too), and only after the sandbox's labels are held, so a retry
		// waiting on it reads them.
		defer func() { c.settle(key, e, madeID) }()
	}
	out, _ := json.Marshal(body)
	rec := c.call(r, http.MethodPost, "/v1/sandboxes", out)
	var made struct {
		ID string `json:"id"`
	}
	if rec.Code/100 == 2 {
		_ = json.Unmarshal(rec.Body.Bytes(), &made)
	}
	if made.ID == "" {
		relay(w, rec)
		return
	}
	c.mu.Lock()
	c.meta[made.ID] = meta
	c.mu.Unlock()
	info, ok := c.info(made.ID)
	if !ok {
		// Gone already (its lifetime was shorter than the answer): forget it again.
		c.forget(made.ID)
		localNotFound(w, made.ID)
		return
	}
	madeID = made.ID
	c.answer(w, rec, info)
}

// localNetworkCheck refuses a network policy the controller refuses (an allow-list naming no host, IP rules with mode
// none) and one only a controller can enforce (host names to allow).
func localNetworkCheck(raw json.RawMessage) (int, string, string) {
	if raw == nil || string(bytes.TrimSpace(raw)) == "null" {
		return 0, "", ""
	}
	var n struct {
		Mode       string   `json:"mode"`
		Allow      []string `json:"allow"`
		AllowCidrs []string `json:"allowCidrs"`
		DenyCidrs  []string `json:"denyCidrs"`
	}
	if json.Unmarshal(raw, &n) != nil {
		return http.StatusBadRequest, "bad_request", `network must be {"mode": "open" | "none" | "allowlist", ...}`
	}
	switch {
	case len(n.Allow) > 0:
		return http.StatusNotImplemented, "not_supported_local",
			"network.allow: host-name allow-lists need a controller's egress policy; use allowCidrs, or mode none"
	case n.Mode == "allowlist":
		return http.StatusBadRequest, "bad_request", "network.allow must list host names in allowlist mode"
	case n.Mode == "none" && len(n.AllowCidrs)+len(n.DenyCidrs) > 0:
		return http.StatusBadRequest, "bad_request", "network mode none takes no IP rules"
	}
	return 0, "", ""
}

// claim takes an Idempotency-Key for a create. It returns the create to settle when this call runs it; otherwise the
// sandbox an earlier create with the key made, after waiting at most wait for one under way ("" when the wait or this
// call ended first).
func (c *localCompat) claim(ctx context.Context, key string, wait time.Duration) (*localCreate, string) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		c.mu.Lock()
		now := c.now()
		var oldest string
		for k, e := range c.idem {
			if e.id == "" {
				continue
			}
			if now.Sub(e.at) >= localIdemFor {
				delete(c.idem, k)
			} else if oldest == "" || e.at.Before(c.idem[oldest].at) {
				oldest = k
			}
		}
		e := c.idem[key]
		if e == nil {
			e = &localCreate{done: make(chan struct{}), at: now}
			// At the cap, the oldest settled key goes first; with none settled, the create runs without its key held.
			if len(c.idem) >= maxLocalIdem && oldest != "" {
				delete(c.idem, oldest)
			}
			if len(c.idem) < maxLocalIdem {
				c.idem[key] = e
			}
			c.mu.Unlock()
			return e, ""
		}
		c.mu.Unlock()
		select {
		case <-e.done:
		case <-timer.C:
			return nil, ""
		case <-ctx.Done():
			return nil, ""
		}
		if e.id != "" {
			return nil, e.id
		}
		// It made no sandbox, and its key was let go: this call runs the create.
	}
}

// settle records what a create with its Idempotency-Key made: a create that made none lets the key go, so a retry runs.
func (c *localCompat) settle(key string, e *localCreate, id string) {
	c.mu.Lock()
	if c.idem[key] == e {
		if id == "" {
			delete(c.idem, key)
		} else {
			e.id, e.at = id, c.now()
		}
	}
	c.mu.Unlock()
	close(e.done)
}

// list is GET /v1/sandboxes in the controller's shape: newest first, `label=key:value` and `status` filters, `limit`
// (default 100, at most 1000), and an `after` cursor (`<created ms>:<id>`) that `next` gives.
func (c *localCompat) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			localError(w, http.StatusBadRequest, "bad_request", "limit must be a whole number of 1 or more")
			return
		}
		limit = min(n, 1000)
	}
	var afterMs int64
	var afterID string
	if v := q.Get("after"); v != "" {
		ms, id, ok := strings.Cut(v, ":")
		n, err := strconv.ParseInt(ms, 10, 64)
		if !ok || err != nil || id == "" {
			localError(w, http.StatusBadRequest, "bad_request", "after must be the next cursor a list answered")
			return
		}
		afterMs, afterID = n, id
	}
	want := map[string]string{}
	for _, l := range q["label"] {
		if k, v, _ := strings.Cut(l, ":"); k != "" {
			want[k] = v
		}
	}
	// What the shim holds for a sandbox that is gone goes (a PATCH that raced its end wrote it back). Only keys held
	// before the list was read: a create that ends meanwhile holds its sandbox's labels, which the list may not show.
	c.mu.Lock()
	held := slices.Collect(maps.Keys(c.meta))
	c.mu.Unlock()
	all := c.m.List(localOwner)
	live := make(map[string]bool, len(all))
	for _, i := range all {
		live[i.ID] = true
	}
	c.mu.Lock()
	for _, id := range held {
		if !live[id] {
			delete(c.meta, id)
		}
	}
	c.mu.Unlock()
	// Newest first by the cursor's own key: created millisecond, then ID.
	slices.SortFunc(all, func(a, b sbx.Info) int {
		return cmp.Or(cmp.Compare(b.Created.UnixMilli(), a.Created.UnixMilli()), strings.Compare(b.ID, a.ID))
	})
	out := []map[string]any{}
	var next any
	var last sbx.Info
	for _, i := range all {
		ms := i.Created.UnixMilli()
		if afterID != "" && (ms > afterMs || ms == afterMs && i.ID >= afterID) {
			continue
		}
		v := c.view(i, nil)
		if s := q.Get("status"); s != "" && v["status"] != s {
			continue
		}
		if labels, _ := v["labels"].(map[string]string); !labelsMatch(labels, want) {
			continue
		}
		if len(out) == limit {
			next = fmt.Sprintf("%d:%s", last.Created.UnixMilli(), last.ID)
			break
		}
		out, last = append(out, v), i
	}
	localReply(w, http.StatusOK, map[string]any{"sandboxes": out, "next": next})
}

func labelsMatch(have, want map[string]string) bool {
	for k, v := range want {
		if got, ok := have[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// get is GET /v1/sandboxes/{id}: a paused sandbox reads as paused, never 409.
func (c *localCompat) get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	info, ok := c.info(id)
	if !ok {
		localNotFound(w, id)
		return
	}
	localReply(w, http.StatusOK, c.view(info, nil))
}

// patch is PATCH /v1/sandboxes/{id}: it replaces the labels or metadata it names.
func (c *localCompat) patch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocalCreateBody)).Decode(&body); err != nil || body == nil {
		localError(w, http.StatusBadRequest, "bad_request", "the body must be a JSON object")
		return
	}
	for k := range body {
		if k != "labels" && k != "metadata" {
			localError(w, http.StatusNotImplemented, "not_supported_local", k+": serve-local updates only labels and metadata")
			return
		}
	}
	labels, err := localLabels(body["labels"], "labels")
	var metadata map[string]string
	if err == nil {
		metadata, err = localLabels(body["metadata"], "metadata")
	}
	if err != nil {
		localError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	info, ok := c.info(id)
	if !ok {
		localNotFound(w, id)
		return
	}
	c.mu.Lock()
	m := c.meta[id]
	if _, ok := body["labels"]; ok {
		m.labels = labels
	}
	if _, ok := body["metadata"]; ok {
		m.metadata = metadata
	}
	c.meta[id] = m
	c.mu.Unlock()
	// A sandbox that ended meanwhile (its OnGone before the write above) is forgotten again.
	if info, ok = c.info(id); !ok {
		c.forget(id)
		localNotFound(w, id)
		return
	}
	localReply(w, http.StatusOK, c.view(info, nil))
}

// lifecycle is pause, resume and timeout: sbx.Server does it, and the answer is the sandbox after it.
func (c *localCompat) lifecycle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		localError(w, http.StatusRequestEntityTooLarge, "bad_request", "the body is larger than 16 KiB")
		return
	}
	var rec *httptest.ResponseRecorder
	// A resume of a sandbox paused when it came joins one that beat it; one of a sandbox already running is the host's
	// 409, as at the controller.
	if before, ok := c.info(id); ok && before.Paused && strings.HasSuffix(r.URL.Path, "/resume") {
		var b struct {
			TTLSeconds int64 `json:"ttlSeconds"`
		}
		_ = json.Unmarshal(body, &b)
		rec = c.resume(r, id, body, b.TTLSeconds)
	} else {
		rec = c.call(r, http.MethodPost, r.URL.EscapedPath(), body)
	}
	if rec.Code/100 != 2 {
		relay(w, rec)
		return
	}
	info, ok := c.info(id)
	if !ok {
		localNotFound(w, id)
		return
	}
	c.answer(w, rec, info)
}

// resume resumes a paused sandbox. A resume that another beat (the host's 409: it is not paused any more) joins it, as
// at the controller: the sandbox runs, and ttlSeconds extends its lifetime, never shortening it.
func (c *localCompat) resume(r *http.Request, id string, body []byte, ttlSeconds int64) *httptest.ResponseRecorder {
	base := "/v1/sandboxes/" + url.PathEscape(id)
	rec := c.call(r, http.MethodPost, base+"/resume", body)
	if rec.Code != http.StatusConflict {
		return rec
	}
	if info, ok := c.info(id); !ok || info.Paused || info.State == sbx.StateInterrupted {
		return rec
	}
	if ttlSeconds > 0 {
		ttl, _ := json.Marshal(map[string]any{"ttlSeconds": ttlSeconds, "extendOnly": true})
		if t := c.call(r, http.MethodPost, base+"/timeout", ttl); t.Code/100 != 2 {
			return t
		}
	}
	joined := httptest.NewRecorder()
	_, _ = joined.WriteString(`{"alreadyRunning":true}`)
	return joined
}

// connect is POST /v1/sandboxes/{id}/connect: a paused sandbox is resumed, and a running one's lifetime is extended to
// ttlSeconds when given (never shortened), as at the controller.
func (c *localCompat) connect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		TTLSeconds int64 `json:"ttlSeconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		localError(w, http.StatusBadRequest, "bad_request", "the body must be empty or {\"ttlSeconds\": n}")
		return
	}
	info, ok := c.info(id)
	if !ok {
		localNotFound(w, id)
		return
	}
	var rec *httptest.ResponseRecorder
	ttl, _ := json.Marshal(map[string]any{"ttlSeconds": body.TTLSeconds, "extendOnly": true})
	switch {
	case info.Paused:
		rec = c.resume(r, id, ttl, body.TTLSeconds)
	case body.TTLSeconds > 0:
		rec = c.call(r, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/timeout", ttl)
	}
	if rec != nil && rec.Code/100 != 2 {
		relay(w, rec)
		return
	}
	if info, ok = c.info(id); !ok {
		localNotFound(w, id)
		return
	}
	if rec == nil {
		localReply(w, http.StatusOK, c.view(info, nil))
		return
	}
	rec.Code = http.StatusOK
	c.answer(w, rec, info)
}

// destroy is DELETE /v1/sandboxes/{id}; what the shim holds for it goes with it.
func (c *localCompat) destroy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec := c.call(r, http.MethodDelete, r.URL.EscapedPath(), nil)
	if rec.Code/100 == 2 {
		c.forget(id)
	}
	relay(w, rec)
}

// hostNetLock is serve-local's lock on the host's network setup (netslot.SetupHost and TeardownHost).
const hostNetLock = "/run/odr-hostd-serve-local.lock"

// lockHostNet takes path's lock without waiting; the returned func releases it.
func lockHostNet(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another odr-hostd serve-local runs on this host (%s): stop it first", path)
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// parseProcStat reads a /proc/<pid>/stat line's state and parent pid (the command name may hold spaces and ")").
func parseProcStat(stat string) (state string, ppid int, ok bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return "", 0, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return "", 0, false
	}
	ppid, err := strconv.Atoi(f[1])
	return f[0], ppid, err == nil
}

// liveChildren lists this process's children that still run (zombies excluded): the VMMs it started.
func liveChildren() []int {
	self := os.Getpid()
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		if state, ppid, ok := parseProcStat(string(b)); ok && ppid == self && state != "Z" {
			out = append(out, pid)
		}
	}
	return out
}

// reapChildren waits up to wait for this process's children to end, then kills the rest; it returns how many it
// killed.
func reapChildren(wait time.Duration) int {
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if len(liveChildren()) == 0 {
			return 0
		}
	}
	kids := liveChildren()
	for _, pid := range kids {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return len(kids)
}

// endLocalSandboxes deletes every sandbox, as a client's delete would: their VMs, disks and slots go.
func endLocalSandboxes(m *sbx.Manager) int {
	owner := sbx.Owner{Team: localTeam, Session: localSession}
	n := 0
	for _, info := range m.List(owner) {
		if err := m.Destroy(owner, info.ID); err != nil {
			log.Printf("serve-local: sandbox %s: %v", info.ID, err)
			continue
		}
		n++
	}
	return n
}

// cmdServeLocal serves the sandbox API (/v1/sandboxes) on this host alone, with no controller:
//
//	odr-hostd serve-local --golden /srv/golden/default --work /srv/vms --listen 127.0.0.1:8080 --ready 4 --max-vms 32
//
// SIGINT or SIGTERM ends every sandbox and ready clone and removes the network slots, the domain table and the slots'
// FORWARD rules, so a stop leaves nothing behind.
func cmdServeLocal(args []string) error {
	o, err := parseServeLocal(args, os.Getenv("BLINKVM_LOCAL_KEY"))
	if err != nil {
		return err
	}
	key, generated, err := localAPIKey(o.listen, o.apiKey)
	if err != nil {
		return err
	}
	goldens, err := loadLocalGoldens(o.goldens)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte(strconv.Itoa(sbx.OOMDaemon)), 0)

	// The listener first: a port another process holds fails here, before any VM starts.
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	rt := &sbx.VMRuntime{Goldens: goldens, WorkRoot: o.work, Slots: make(chan *netslot.Slot, o.maxVMs),
		FreshPrepopulate: vm.HostIsNested()}
	// One daemon per work root: another one's clones would be taken for this one's.
	release, err := quarantine.Lock(rt.LocalRoot())
	if err != nil {
		return err
	}
	defer release()
	// And one per host: the domain table, namespace and slot numbers are the host's, not one work root's.
	unlockNet, err := lockHostNet(hostNetLock)
	if err != nil {
		return err
	}
	defer unlockNet()
	if err := setupNet(); err != nil {
		return err
	}
	defer netslot.TeardownHost()
	var made []*netslot.Slot
	defer func() {
		for _, s := range made {
			s.Destroy()
		}
	}()
	for i := range o.maxVMs {
		s, err := netslot.Create(localSlotBase + i)
		if err != nil {
			return err
		}
		made = append(made, s)
		rt.Slots <- s
	}

	ready, sizes := map[string]int{}, map[string]sbx.Size{}
	for name, g := range goldens {
		ready[name], sizes[name] = o.ready, sbx.Size{MemMiB: g.MemMiB}
	}
	// Sandboxes stay in memory (LocalAfter -1): none is written to disk, so a stop leaves no checkpoint behind.
	m := sbx.New(rt, sbx.Options{Ready: ready, Max: o.maxVMs, Sizes: sizes, LocalAfter: -1, LocalRootLocked: true,
		StopBudget: 10 * time.Second}, "local")
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	if proxy, cfg, err := startSecretProxy(runCtx, made[0].NSPath()); err != nil {
		log.Printf("serve-local: secret egress proxy off (secret rules answer 501): %v", err)
	} else {
		m.SetSecretProxy(proxy, cfg)
	}
	m.Recover()
	ran := make(chan struct{})
	go func() {
		m.Run(runCtx)
		close(ran)
	}()
	stopManager := func() {
		cancelRun()
		<-ran
		// A ready clone still being made when the stop began ends its own VM once it is made (it sees the stop): wait
		// for that, so no VMM outlives the daemon or its network.
		if n := reapChildren(10 * time.Second); n > 0 {
			log.Printf("serve-local: killed %d VMMs that did not end within 10s", n)
		}
	}

	api, err := newLocalAPI(m, rt.Templates(), key)
	if err != nil {
		stopManager()
		return err
	}
	srv := &http.Server{Handler: api, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Minute}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	if generated {
		fmt.Fprintf(os.Stderr, "odr-hostd serve-local: API key for this run (pass --api-key to choose one): %s\n", key)
	}
	if !isLoopbackListen(o.listen) {
		log.Printf("serve-local: warning: %s is plain HTTP on a non-loopback address; put a TLS proxy in front of it", o.listen)
	}
	log.Printf("serve-local: sandbox API on http://%s: templates %s, %d ready each, at most %d VMs",
		ln.Addr(), strings.Join(rt.Templates(), ","), o.ready, o.maxVMs)

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-served:
	}
	stop() // a second Ctrl-C now kills the process at once
	log.Printf("serve-local: stopping: ending every sandbox and releasing the host's network")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutdownCtx)
	cancel()
	_ = srv.Close()
	n := endLocalSandboxes(m)
	stopManager()
	log.Printf("serve-local: stopped; %d sandboxes ended", n)
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}
