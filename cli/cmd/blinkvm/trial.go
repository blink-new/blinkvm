package main

// Zero-touch setup: `init` gives a project a key in its git-ignored env file, either a free trial (proof of work, no
// account) or a key a signed-in human approves in the browser (`init --login`); `claim` prints the link that turns a
// trial into a full team; `login` saves an approved key to the CLI's own config.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// notLoggedIn is an error that exits 3 like errNoLogin but says what is wrong in its own words.
type notLoggedIn string

func (e notLoggedIn) Error() string        { return string(e) }
func (e notLoggedIn) Is(target error) bool { return target == errNoLogin }

// Test hooks: how long one poll interval of the API's lasts and how often a wait prints a line.
var (
	pollDelay        = func(seconds int) time.Duration { return time.Duration(seconds) * time.Second }
	waitNoticeEvery  = 60 * time.Second
	workingDirectory = os.Getwd
)

// apiBaseURL is the API the setup commands talk to: --url, the environment, the saved login, else the hosted API.
func apiBaseURL(g globals) string {
	return strings.TrimRight(firstNonEmpty(g.url, os.Getenv("BLINK_SANDBOX_URL"), os.Getenv("SANDBOX_API_URL"),
		loadConfig().URL, hostedAPIURL), "/")
}

func setupClient(g globals, base, key string) *Client {
	m := g.masker
	if m == nil {
		m = newSecretMasker()
	}
	hideKey(m, key)
	return &Client{URL: base, Token: key, HTTP: &http.Client{Timeout: 60 * time.Second}, Verbose: g.verbose, Masker: m}
}

// hideKey registers a key with the masker for every output: stdout, stderr, JSON, errors and verbose logs.
func hideKey(m *secretMasker, key string) {
	if m == nil || key == "" {
		return
	}
	m.add(key)
	m.addCredential(key)
}

func clientString() string {
	return fmt.Sprintf("%s-cli/%s (%s-%s)", cliName, version, runtime.GOOS, runtime.GOARCH)
}

// projectName is the working directory's name, at most 60 characters.
func projectName() string {
	dir, err := workingDirectory()
	if err != nil {
		return ""
	}
	name := filepath.Base(dir)
	if name == "/" || name == "." || name == string(filepath.Separator) {
		return ""
	}
	for utf8.RuneCountInString(name) > 60 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name
}

// ---- proof of work ----

// solveChallenge finds a decimal nonce such that SHA-256 of `challenge:nonce` starts with difficulty zero bits.
func solveChallenge(ctx context.Context, challenge string, difficulty int) (string, error) {
	if difficulty < 0 || difficulty > 40 {
		return "", fmt.Errorf("the API asked for a %d-bit sign-up check; this CLI solves up to 40 bits (update it)", difficulty)
	}
	workers := min(max(runtime.NumCPU(), 1), 8)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := make(chan string, workers)
	prefix := []byte(challenge + ":")
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(n uint64) {
			defer wg.Done()
			h := sha256.New()
			nonce := make([]byte, 0, 20)
			var sum [sha256.Size]byte
			for i := 0; ; i++ {
				if i&0x3fff == 0 && ctx.Err() != nil {
					return
				}
				nonce = strconv.AppendUint(nonce[:0], n, 10)
				h.Reset()
				h.Write(prefix)
				h.Write(nonce)
				if hasLeadingZeroBits(h.Sum(sum[:0]), difficulty) {
					found <- string(nonce)
					cancel()
					return
				}
				n += uint64(workers)
			}
		}(uint64(w))
	}
	wg.Wait()
	select {
	case n := <-found:
		return n, nil
	default:
		return "", ctx.Err()
	}
}

func hasLeadingZeroBits(sum []byte, bits int) bool {
	full := bits / 8
	for i := 0; i < full; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	if r := bits % 8; r > 0 {
		return sum[full]>>(8-r) == 0
	}
	return true
}

// ---- results ----

type setupResult struct {
	mode       string // trial or login
	key        string
	apiURL     string
	team       any
	trial      map[string]any
	claimURL   string
	approvedBy string
	expiresAt  any // when a signed-in key stops working (a member's lasts 90 days), or nil
	// The team's card step, from the sign-in's answer: whether it waits for its first card, the card link, and the one
	// line to print (its first run, or the card to add).
	cardRequired bool
	cardURL      string
	next         string
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// teamName is a team's name, slug or id, from an object or a plain string.
func teamName(v any) string {
	if m := obj(v); m != nil {
		return firstNonEmpty(str(m["name"]), str(m["slug"]), str(m["id"]))
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// apiTime reads an RFC 3339 string or a Unix time in seconds or milliseconds.
func apiTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		if p, err := time.Parse(time.RFC3339, t); err == nil {
			return p, true
		}
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return apiTime(f)
		}
	case float64:
		if t > 1e12 {
			return time.UnixMilli(int64(t)), true
		}
		if t > 0 {
			return time.Unix(int64(t), 0), true
		}
	}
	return time.Time{}, false
}

func localTime(v any) string {
	t, ok := apiTime(v)
	if !ok {
		return ""
	}
	return t.Local().Format("Mon Jan 2, 3:04 PM MST")
}

// localDate is a day with its year, for times months away such as a key's expiry.
func localDate(v any) string {
	t, ok := apiTime(v)
	if !ok {
		return ""
	}
	return t.Local().Format("Mon Jan 2, 2006")
}

// trialTeamName is a trial team's name without the " (trial)" the API adds, since the sentence already says trial.
func trialTeamName(v any) string {
	return strings.TrimSuffix(teamName(v), " (trial)")
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// trialLimits is "10 sandbox-minutes, 2 sandboxes at once, package registries only", from the trial's own numbers.
func trialLimits(t map[string]any) string {
	var parts []string
	if v, ok := t["sandboxMinutes"].(float64); ok {
		parts = append(parts, num(v)+" sandbox-minutes")
	}
	if v, ok := t["maxSandboxes"].(float64); ok {
		if v == 1 {
			parts = append(parts, "1 sandbox at once")
		} else {
			parts = append(parts, num(v)+" sandboxes at once")
		}
	}
	if n := describeNetwork(t["network"], t["allowHosts"]); n != "" {
		parts = append(parts, n)
	}
	return strings.Join(parts, ", ")
}

func describeNetwork(network, allow any) string {
	mode := str(network)
	if m := obj(network); m != nil {
		mode = str(m["mode"])
	}
	hosts, _ := allow.([]any)
	switch {
	case mode == "open":
		return "open internet"
	case mode == "none":
		return "no internet"
	case strings.Contains(mode, "registr"):
		return "package registries only"
	case len(hosts) == 1:
		return "internet limited to 1 host"
	case len(hosts) > 1:
		return fmt.Sprintf("internet limited to %d hosts", len(hosts))
	}
	return ""
}

// ---- checking a key ----

// keyState is what the API says about a key a project already has.
type keyState struct {
	works  bool           // the API accepts it
	usage  map[string]any // GET /v1/usage, when it works
	trial  map[string]any // GET /api/v1/trials/current, when it is a trial's key
	reason string         // why it stopped working, in plain words
}

// keyStopped is true for an answer that says the key itself no longer works (revoked, expired, unknown), and false for
// one that refuses only this call (a trial's limits, a token scoped to some sandboxes).
func keyStopped(api *APIError) bool {
	switch api.Code {
	case "token_revoked", "token_expired", "trial_expired", "trial_claimed", "unauthorized", "not_a_trial_key":
		return true
	case "trial_feature_unavailable", "trial_compute_exhausted", "trial_capacity", "scope_required", "forbidden":
		return false
	}
	return api.Status == 401 || api.Status == 403
}

// plainReason says in plain words why the API refused a key.
func plainReason(api *APIError) string {
	switch api.Code {
	case "token_revoked":
		return "it was revoked"
	case "token_expired":
		return "it expired"
	case "trial_expired":
		return "its free trial ended"
	case "trial_claimed":
		return "its free trial was claimed and this key revoked"
	case "unauthorized", "not_a_trial_key":
		return "BlinkVM does not recognize it"
	}
	if api.Message != "" {
		return api.Message
	}
	return fmt.Sprintf("BlinkVM refused it with HTTP %d", api.Status)
}

// unreachable reports a check that could not finish: a network error, a 5xx or a 429. It never counts as an answer.
func unreachable(where string, err error) error {
	why := err.Error()
	var api *APIError
	if errors.As(err, &api) {
		why = fmt.Sprintf("HTTP %d", api.Status)
		if api.Message != "" {
			why = api.Message + " (" + why + ")"
		}
	}
	return withFix(fmt.Errorf("BlinkVM could not be reached to check the key in %s: %s", where, why),
		"check your network connection, then run the same command again")
}

// checkFailed is unreachable for a network error, a 5xx or a 429, and the API's own error otherwise.
func checkFailed(where string, err error) error {
	var api *APIError
	if !errors.As(err, &api) || api.Status == 429 || api.Status >= 500 {
		return unreachable(where, err)
	}
	return err
}

// trialStatusOf is GET /api/v1/trials/current: the trial's status and true for a trial's key; false for a key the API
// says is not a trial's, or an API with no trials; an error for anything else (it never means "not a trial").
func trialStatusOf(ctx context.Context, c *Client) (map[string]any, bool, error) {
	var cur map[string]any
	err := c.jsonCtx(ctx, "GET", "/api/v1/trials/current", nil, nil, &cur)
	if err == nil {
		return cur, true, nil
	}
	var api *APIError
	if errors.As(err, &api) && (api.Code == "not_a_trial_key" || (api.Status == 404 && api.Code == "not_found")) {
		return nil, false, nil
	}
	return nil, false, err
}

// checkKey asks the API whether a key works and whether it is a trial's. A check that could not finish is an error.
func checkKey(ctx context.Context, c *Client, where string) (keyState, error) {
	var st keyState
	if err := c.jsonCtx(ctx, "GET", "/v1/usage", nil, nil, &st.usage); err != nil {
		if ctx.Err() != nil {
			return st, exitCode(130)
		}
		var api *APIError
		if errors.As(err, &api) && api.Status < 500 && api.Status != 429 && keyStopped(api) {
			st.reason = plainReason(api)
			return st, nil
		}
		return st, checkFailed(where, err)
	}
	st.works = true
	cur, isTrial, err := trialStatusOf(ctx, c)
	if err != nil {
		if ctx.Err() != nil {
			return st, exitCode(130)
		}
		return st, checkFailed(where, err)
	}
	if isTrial {
		st.trial = cur
		if str(cur["status"]) == "expired" {
			st.works = false
			st.reason = "its free trial ended"
			if at := localTime(obj(cur["trial"])["expiresAt"]); at != "" {
				st.reason += " " + at
			}
		}
	}
	return st, nil
}

// ---- init ----

func initCmd(g globals, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	envFile := fs.String("env-file", ".env.local", "")
	useLogin := fs.Bool("login", false, "")
	force := fs.Bool("force", false, "")
	noWait := fs.Bool("no-wait", false, "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("usage: " + cliName + " init [--env-file .env.local] [--login [--no-wait]] [--force]")
	}
	if *noWait && !*useLogin {
		return withFix(usageErr("--no-wait works only with --login"), "run `"+cliName+" init --login --no-wait`")
	}
	if g.masker == nil {
		g.masker = newSecretMasker()
	}
	if *envFile == "" {
		return usageErr("--env-file needs a file name")
	}
	again := cliName + " init"
	if *useLogin {
		again += " --login"
	}
	if *envFile != ".env.local" {
		again += " --env-file " + *envFile
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	base := apiBaseURL(g)

	// A key already here is kept while it works. A trial's key gives way to --login, and one that stopped working is
	// replaced; a working full-team key needs --force.
	replacing, stoppedReason, replacedSrc := "", "", ""
	// A key exported in the shell comes before any file, so even --force would write a key nothing reads.
	if *force && os.Getenv(apiKeyVar) != "" {
		return exportedKeyErr(apiKeyVar+" is exported in your shell", again+" --force")
	}
	if !*force {
		if key, src := existingKey(*envFile); key != "" {
			where := src
			if src == "environment" {
				where = "the environment"
			}
			c := setupClient(g, base, key)
			st, err := checkKey(ctx, c, where)
			if err != nil {
				return err
			}
			switch {
			case !st.works:
				if src == "environment" {
					return exportedKeyErr(fmt.Sprintf("the %s exported in your shell no longer works (%s)", apiKeyVar, st.reason), again)
				}
				replacing, stoppedReason, replacedSrc = "the key that had stopped working", st.reason, src
			case st.trial != nil && *useLogin:
				if src == "environment" {
					return exportedKeyErr(fmt.Sprintf("the %s exported in your shell is a free trial's key", apiKeyVar), again)
				}
				replacing, replacedSrc = "the trial key", src
			default:
				return reportExisting(g, c, src, where, st, *useLogin)
			}
		}
	}
	added, err := ensureGitIgnored(*envFile)
	if err != nil {
		return err
	}
	var res setupResult
	if *useLogin {
		abs, _ := filepath.Abs(*envFile)
		var pending bool
		res, pending, err = deviceSignIn(ctx, g, base, signIn{stateKey: "init:" + abs, project: true, noWait: *noWait, again: again})
		if err != nil || pending {
			return err
		}
	} else {
		res, err = createTrial(ctx, g, base)
		if err != nil {
			return err
		}
	}
	if err := writeEnvKey(*envFile, apiKeyVar, res.key); err != nil {
		return fmt.Errorf("could not write %s: %w", *envFile, err)
	}
	// A key from another API than the default one needs its URL next to it.
	if u := strings.TrimRight(res.apiURL, "/"); u != "" && u != hostedAPIURL {
		if err := writeEnvKey(*envFile, "BLINK_SANDBOX_URL", u); err != nil {
			return fmt.Errorf("could not write %s: %w", *envFile, err)
		}
	}
	m := g.masker
	if g.json {
		out := map[string]any{"ok": true, "mode": res.mode, "envFile": *envFile, "team": res.team, "addedToGitignore": added}
		if res.mode == "trial" {
			out["trial"] = res.trial
			out["claimUrl"] = res.claimURL
		} else {
			out["approvedBy"] = res.approvedBy
			out["expiresAt"] = res.expiresAt
			addCardStep(out, res)
		}
		if replacing != "" {
			out["replaced"] = map[string]any{"what": replacing, "envFile": replacedSrc}
			if stoppedReason != "" {
				out["replaced"].(map[string]any)["reason"] = stoppedReason
			}
		}
		printJSONMasked(os.Stdout, out, m)
		return nil
	}
	w := m.newWriter(os.Stdout)
	defer w.Flush()
	saved := fmt.Sprintf("Saved %s to %s (git-ignored, readable only by you).", apiKeyVar, *envFile)
	if res.mode == "trial" {
		head := "Created a free BlinkVM trial"
		if name := trialTeamName(res.team); name != "" {
			head += " for team " + name
		}
		if limits := trialLimits(res.trial); limits != "" {
			head += " (" + limits + ")"
		}
		fmt.Fprintln(w, head+".")
		switch {
		case replacing != "" && replacedSrc == *envFile:
			fmt.Fprintf(w, "The key in %s had stopped working (%s); saved a new trial key.\n", replacedSrc, stoppedReason)
		case replacing != "":
			fmt.Fprintf(w, "The key in %s had stopped working (%s); saved a new trial key to %s (git-ignored, readable only by you).\n",
				replacedSrc, stoppedReason, *envFile)
		default:
			fmt.Fprintln(w, saved)
		}
		if added {
			fmt.Fprintf(w, "Added %s to .gitignore.\n", filepath.Base(*envFile))
		}
		ends := localTime(res.trial["expiresAt"])
		switch {
		case ends != "" && res.claimURL != "":
			fmt.Fprintf(w, "It ends %s unless you claim it. To keep this team, open this link, sign in, click Claim and add a card:\n  %s\n", ends, res.claimURL)
		case res.claimURL != "":
			fmt.Fprintf(w, "To keep this team, open this link, sign in, click Claim and add a card:\n  %s\n", res.claimURL)
		case ends != "":
			fmt.Fprintf(w, "It ends %s unless you claim it: run `%s claim` for the link.\n", ends, cliName)
		}
		if res.claimURL != "" {
			fmt.Fprintln(w, "Keep this link private: anyone with it can claim this team.")
		}
	} else {
		team := teamName(res.team)
		if res.approvedBy != "" {
			fmt.Fprintf(w, "Approved by %s.\n", res.approvedBy)
		}
		switch {
		case replacing != "" && replacedSrc == *envFile:
			fmt.Fprintf(w, "Replaced %s in %s with a key for team %s.\n", replacing, replacedSrc, team)
		case replacing != "":
			fmt.Fprintf(w, "Saved a key for team %s to %s (git-ignored, readable only by you); it takes the place of %s in %s.\n",
				team, *envFile, replacing, replacedSrc)
		default:
			fmt.Fprintf(w, "Saved %s for team %s to %s (git-ignored, readable only by you).\n", apiKeyVar, team, *envFile)
		}
		if added {
			fmt.Fprintf(w, "Added %s to .gitignore.\n", filepath.Base(*envFile))
		}
		if exp := localDate(res.expiresAt); exp != "" {
			fmt.Fprintf(w, "This key expires %s.\n", exp)
		}
		if res.next != "" {
			fmt.Fprintln(w, res.next)
		}
	}
	fmt.Fprintf(w, "Next: load %[1]s in your code (Python: load_dotenv(%[2]q); Node: node --env-file=%[1]s app.mjs).\n",
		*envFile, *envFile)
	return nil
}

// exportedKeyErr refuses to save a key while an exported BLINK_SANDBOX_API_KEY would hide it: nothing is written.
func exportedKeyErr(what, again string) error {
	return withFix(notLoggedIn(what+", and it comes before any key saved to a file, so nothing was written"),
		"unset "+apiKeyVar+" (or remove it from your shell profile), then run `"+again+"` again")
}

// existingKey is a key already set for this project: the environment, the env file, then .env beside it.
func existingKey(envFile string) (key, src string) {
	if v := os.Getenv(apiKeyVar); v != "" {
		return v, "environment"
	}
	if v := envFileValue(envFile, apiKeyVar); v != "" {
		return v, envFile
	}
	dotEnv := filepath.Join(filepath.Dir(envFile), ".env")
	if filepath.Clean(dotEnv) != filepath.Clean(envFile) {
		if v := envFileValue(dotEnv, apiKeyVar); v != "" {
			return v, dotEnv
		}
	}
	return "", ""
}

// reportExisting prints the working key a project already has: its team and, for a trial, its state.
func reportExisting(g globals, c *Client, src, where string, st keyState, useLogin bool) error {
	team := st.usage["team"]
	if st.trial != nil && st.trial["team"] != nil {
		team = st.trial["team"]
	}
	if g.json {
		out := map[string]any{"ok": true, "mode": "existing", "team": team}
		if src != "environment" {
			out["envFile"] = src
		} else {
			out["keySource"] = "environment"
		}
		if st.trial != nil {
			out["trial"] = st.trial
		}
		printJSONMasked(os.Stdout, out, c.masker())
		return nil
	}
	w := c.masker().newWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "BlinkVM is already set up here: team %s, key from %s.\n", teamName(team), where)
	for _, l := range trialLines(st.trial) {
		fmt.Fprintln(w, l)
	}
	if useLogin && st.trial == nil {
		fmt.Fprintf(w, "This key works and belongs to a full team. To replace it with a key you approve, run `%s init --login --force`.\n", cliName)
	}
	return nil
}

// trialLines describe a trial for `init` and `whoami`: its state, minutes and end, and what to run to keep it.
func trialLines(cur map[string]any) []string {
	if cur == nil {
		return nil
	}
	t, u := obj(cur["trial"]), obj(cur["usage"])
	switch str(cur["status"]) {
	case "active":
		used := fmt.Sprintf("%.1f", toF(u["sandboxSecondsUsed"])/60)
		if total, ok := t["sandboxMinutes"].(float64); ok {
			used += " of " + num(total)
		}
		line := "Free trial: " + used + " sandbox-minutes used"
		if held, running := toF(u["sandboxSecondsHeld"]), int(toF(u["running"])); held > 0 || running > 0 {
			sandboxes := fmt.Sprintf("%d running sandboxes", running)
			if running == 1 {
				sandboxes = "1 running sandbox"
			}
			line += fmt.Sprintf(", %.1f held by %s", held/60, sandboxes)
		}
		line += fmt.Sprintf(", %.1f left", toF(u["sandboxSecondsLeft"])/60)
		if ends := localTime(t["expiresAt"]); ends != "" {
			line += "; it ends " + ends
		}
		return []string{line + ".", "To keep this team, run `" + cliName + " claim` for its link (a new link replaces earlier ones)."}
	case "claimed":
		line := "This trial was claimed"
		if at := localTime(cur["claimedAt"]); at != "" {
			line += " on " + at
		}
		line += " and is a full team now."
		return []string{line}
	case "expired":
		return []string{"This trial ended " + localTime(t["expiresAt"]) + ". Run `" + cliName + " init` for a new one."}
	}
	return nil
}

// createTrial asks for a challenge, solves it and creates the trial; a used or refused challenge is tried once more.
func createTrial(ctx context.Context, g globals, base string) (setupResult, error) {
	c := setupClient(g, base, "")
	fmt.Fprintln(os.Stderr, "Starting a free trial...")
	for attempt := 0; ; attempt++ {
		var ch struct {
			Challenge  string `json:"challenge"`
			Difficulty int    `json:"difficulty"`
			Algorithm  string `json:"algorithm"`
		}
		if err := c.jsonCtx(ctx, "POST", "/api/v1/trials/challenge", nil, map[string]any{}, &ch); err != nil {
			return setupResult{}, interrupted(ctx, err)
		}
		if ch.Challenge == "" || (ch.Algorithm != "" && ch.Algorithm != "sha256") {
			return setupResult{}, fmt.Errorf("the API sent a sign-up check this CLI cannot solve (algorithm %q); update %s", ch.Algorithm, cliName)
		}
		if g.verbose {
			fmt.Fprintf(os.Stderr, "Solving the %d-bit sign-up check...\n", ch.Difficulty)
		}
		nonce, err := solveChallenge(ctx, ch.Challenge, ch.Difficulty)
		if err != nil {
			return setupResult{}, interrupted(ctx, err)
		}
		body := map[string]any{"challenge": ch.Challenge, "nonce": nonce, "client": clientString()}
		if p := projectName(); p != "" {
			body["project"] = p
		}
		var r map[string]any
		err = c.jsonCtx(ctx, "POST", "/api/v1/trials", nil, body, &r)
		var api *APIError
		if err != nil && attempt == 0 && errors.As(err, &api) &&
			(api.Code == "challenge_used" || api.Code == "challenge_invalid" || api.Code == "pow_invalid") {
			continue
		}
		if err != nil {
			return setupResult{}, interrupted(ctx, err)
		}
		key := str(r["apiKey"])
		if key == "" {
			return setupResult{}, errors.New("the API created the trial but sent no key")
		}
		hideKey(c.masker(), key)
		return setupResult{mode: "trial", key: key, apiURL: str(r["apiUrl"]), team: r["team"], trial: obj(r["trial"]),
			claimURL: str(r["claimUrl"])}, nil
	}
}

// interrupted turns a cancelled context (Ctrl-C) into exit code 130.
func interrupted(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return exitCode(130)
	}
	return err
}

// ---- one-click sign-in (device flow) ----

type pendingSignIn struct {
	URL             string `json:"url"`
	DeviceCode      string `json:"deviceCode"`
	UserCode        string `json:"userCode"`
	VerificationURI string `json:"verificationUri"`
	ExpiresAt       int64  `json:"expiresAt"` // Unix ms
	Interval        int    `json:"interval"`
}

// pendingPath holds sign-ins still waiting for approval, keyed by what asked (an env file, or the CLI's login), so a
// rerun keeps waiting on the same link.
func pendingPath() string { return filepath.Join(filepath.Dir(configPath()), "pending-sign-in.json") }

func loadPendingAll() map[string]pendingSignIn {
	all := map[string]pendingSignIn{}
	if b, err := os.ReadFile(pendingPath()); err == nil {
		_ = json.Unmarshal(b, &all)
	}
	now := time.Now().UnixMilli()
	for k, p := range all {
		if p.ExpiresAt <= now {
			delete(all, k)
		}
	}
	return all
}

func savePendingAll(all map[string]pendingSignIn) error {
	p := pendingPath()
	if len(all) == 0 {
		err := os.Remove(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(all, "", "  ")
	tmp := p + ".tmp" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func clearPending(key string) {
	all := loadPendingAll()
	delete(all, key)
	_ = savePendingAll(all)
}

// signIn is what asked for a one-click sign-in and how.
type signIn struct {
	stateKey string // where the pending sign-in is kept between runs
	project  bool   // `init --login`: the key is for this project, and the API is told the project's name
	noWait   bool   // print the link and return without waiting for approval
	again    string // the command that resumes it
}

// signInStep is what one poll of a sign-in found.
type signInStep int

const (
	stepPending signInStep = iota // not approved yet
	stepRetry                     // a network error, a 429 or a 5xx: ask again later
	stepDone                      // approved: the result holds the key
)

// deviceSignIn starts (or resumes) a one-click sign-in and prints its link and code. It waits until the human
// approves, denies or the link expires; with noWait it returns pending=true right after printing.
func deviceSignIn(ctx context.Context, g globals, base string, s signIn) (res setupResult, pending bool, err error) {
	c := setupClient(g, base, "")
	all := loadPendingAll()
	p, resumed := all[s.stateKey]
	if resumed && (p.URL != base || p.DeviceCode == "") {
		resumed = false
	}
	if !resumed {
		var r struct {
			DeviceCode      string `json:"deviceCode"`
			UserCode        string `json:"userCode"`
			VerificationURI string `json:"verificationUri"`
			ExpiresIn       int    `json:"expiresIn"`
			Interval        int    `json:"interval"`
		}
		body := map[string]any{"client": clientString()}
		if s.project {
			if name := projectName(); name != "" {
				body["project"] = name
			}
		}
		if err := c.jsonCtx(ctx, "POST", "/api/v1/auth/cli", nil, body, &r); err != nil {
			var api *APIError
			if errors.As(err, &api) && api.Status == 404 {
				return setupResult{}, false, withFix(errors.New(base+" has no one-click sign-in"),
					"paste a team API key instead: `"+cliName+" login --url "+base+" --with-token`")
			}
			return setupResult{}, false, interrupted(ctx, err)
		}
		if r.DeviceCode == "" || r.VerificationURI == "" {
			return setupResult{}, false, errors.New("the API started a sign-in without a link")
		}
		if r.ExpiresIn <= 0 {
			r.ExpiresIn = 600
		}
		p = pendingSignIn{URL: base, DeviceCode: r.DeviceCode, UserCode: r.UserCode, VerificationURI: r.VerificationURI,
			ExpiresAt: time.Now().Add(time.Duration(r.ExpiresIn) * time.Second).UnixMilli(), Interval: r.Interval}
		all[s.stateKey] = p
		if err := savePendingAll(all); err != nil {
			fmt.Fprintf(os.Stderr, "%s: could not save the pending sign-in (%v); a rerun will start a new one\n", cliName, err)
		}
	}
	c.masker().addCredential(p.DeviceCode)
	expires := time.UnixMilli(p.ExpiresAt)
	until := expires.Local().Format("3:04 PM MST")
	interval := max(p.Interval, 1)

	// poll asks once whether the sign-in was approved.
	poll := func() (setupResult, signInStep, error) {
		res, err := c.doCtx(ctx, "POST", "/api/v1/auth/cli/token", nil, map[string]any{"deviceCode": p.DeviceCode}, "")
		if err != nil {
			var api *APIError
			if ctx.Err() != nil || !errors.As(err, &api) {
				return setupResult{}, stepRetry, nil // an interrupt is reported by the caller; a network error waits
			}
			again := "run `" + s.again + "` again for a new link"
			switch {
			case api.Code == "access_denied":
				clearPending(s.stateKey)
				msg := "the sign-in was denied in the browser"
				if api.Message != "" && api.Message != "the sign-in was denied" {
					msg = api.Message
				}
				return setupResult{}, 0, withFix(errors.New(msg), again+" if that was a mistake")
			case api.Code == "expired_token":
				clearPending(s.stateKey)
				return setupResult{}, 0, withFix(errors.New("the sign-in link expired before anyone approved it"), again)
			case api.Code == "already_delivered" || api.Code == "invalid_grant":
				clearPending(s.stateKey)
				return setupResult{}, 0, withFix(errors.New("this sign-in can no longer give a key: "+
					firstNonEmpty(api.Message, api.Code)), again)
			case api.Status == 429 || api.Status >= 500:
				interval++
				return setupResult{}, stepRetry, nil
			}
			return setupResult{}, 0, err
		}
		var m map[string]any
		decErr := json.NewDecoder(res.Body).Decode(&m)
		res.Body.Close()
		if decErr != nil {
			return setupResult{}, stepRetry, nil
		}
		if res.StatusCode == http.StatusAccepted || str(m["status"]) == "pending" {
			if iv := int(toF(m["interval"])); iv > 0 {
				interval = iv
			}
			return setupResult{}, stepPending, nil
		}
		key := str(m["apiKey"])
		clearPending(s.stateKey)
		if key == "" {
			return setupResult{}, 0, errors.New("the sign-in was approved but the API sent no key")
		}
		hideKey(c.masker(), key)
		approvedBy := str(m["approvedBy"])
		if u := obj(m["user"]); approvedBy == "" && u != nil {
			approvedBy = firstNonEmpty(str(u["login"]), str(u["name"]), str(u["email"]))
		}
		cardRequired, _ := m["cardRequired"].(bool)
		return setupResult{mode: "login", key: key, apiURL: str(m["apiUrl"]), team: m["team"], approvedBy: approvedBy,
			expiresAt: m["expiresAt"], cardRequired: cardRequired, cardURL: str(m["cardUrl"]), next: str(m["next"])}, stepDone, nil
	}

	if s.noWait && resumed {
		// One look at a sign-in started earlier: approved since, it saves the key now instead of printing the link again.
		r, step, err := poll()
		if err != nil || step == stepDone {
			return r, false, err
		}
	}

	// The link goes to stdout when it is the result (--no-wait), else to stderr with the waiting lines.
	out := io.Writer(os.Stderr)
	if s.noWait {
		out = os.Stdout
	}
	switch {
	case g.json && s.noWait:
		printJSONMasked(os.Stdout, map[string]any{"ok": true, "status": "pending", "verificationUri": p.VerificationURI,
			"userCode": p.UserCode, "expiresAt": expires.UTC().Format(time.RFC3339), "resume": s.again}, c.masker())
	case g.json:
		b, _ := json.Marshal(map[string]any{"status": "pending", "verificationUri": p.VerificationURI,
			"userCode": p.UserCode, "expiresAt": expires.UTC().Format(time.RFC3339)})
		fmt.Fprintln(out, string(b))
	default:
		switch {
		case resumed:
			fmt.Fprintf(out, "Still waiting for the sign-in started earlier. Open this link and click Approve (it works until %s):\n", until)
		case s.project:
			fmt.Fprintf(out, "Open this link and click Approve to give this project a BlinkVM key (it works until %s):\n", until)
		default:
			fmt.Fprintf(out, "Open this link and click Approve to sign in the %s CLI (it works until %s):\n", "BlinkVM", until)
		}
		fmt.Fprintf(out, "  %s\n", p.VerificationURI)
		if p.UserCode != "" {
			fmt.Fprintf(out, "Your code is %s: check that the page shows it, or type it there if the page asks.\n", p.UserCode)
		}
		if s.noWait {
			fmt.Fprintf(out, "After you approve, run `%s` to save the key; it picks up this same sign-in.\n", s.again)
		}
	}
	if s.noWait {
		return setupResult{}, true, nil
	}

	lastNotice := time.Now()
	for {
		if time.Now().After(expires) {
			clearPending(s.stateKey)
			return setupResult{}, false, withFix(errors.New("the sign-in link expired before anyone approved it"),
				"run `"+s.again+"` again for a new link")
		}
		select {
		case <-ctx.Done():
			fmt.Fprintf(os.Stderr, "Stopped waiting. Run `%s` again before %s to keep waiting on the same link.\n", s.again, until)
			return setupResult{}, false, exitCode(130)
		case <-time.After(pollDelay(interval)):
		}
		r, step, err := poll()
		if err != nil {
			return setupResult{}, false, err
		}
		if step == stepDone {
			return r, false, nil
		}
		if time.Since(lastNotice) >= waitNoticeEvery {
			lastNotice = time.Now()
			left := int(math.Ceil(time.Until(expires).Minutes()))
			fmt.Fprintf(os.Stderr, "Still waiting for approval (%d min left)...\n", max(left, 0))
		}
	}
}

// ---- claim ----

func claimCmd(g globals, args []string) error {
	fs := flag.NewFlagSet("claim", flag.ContinueOnError)
	envFile := fs.String("env-file", ".env.local", "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("usage: " + cliName + " claim [--env-file .env.local]")
	}
	if g.masker == nil {
		g.masker = newSecretMasker()
	}
	key, src := g.token, "--token"
	if key == "" {
		key, src = existingKey(*envFile)
		if src == "environment" {
			src = "the environment"
		}
	}
	if key == "" {
		key, src = loadConfig().Token, "the saved login"
	}
	if key == "" {
		return withFix(notLoggedIn("no BlinkVM key here: none in "+apiKeyVar+", "+*envFile+", .env or the saved login"),
			"run `"+cliName+" init` to create a free trial")
	}
	ctx := context.Background()
	c := setupClient(g, apiBaseURL(g), key)
	m := c.masker()
	var r map[string]any
	err = c.jsonCtx(ctx, "POST", "/api/v1/trials/current/claim-link", nil, map[string]any{}, &r)
	var api *APIError
	if err != nil && errors.As(err, &api) {
		switch api.Code {
		case "not_a_trial_key":
			// Not a trial's key: a full team's, or one that no longer works. Only a working key is a full team's.
			var u map[string]any
			if uerr := c.jsonCtx(ctx, "GET", "/v1/usage", nil, nil, &u); uerr != nil {
				var ua *APIError
				if errors.As(uerr, &ua) && ua.Status < 500 && ua.Status != 429 && keyStopped(ua) {
					return withFix(notLoggedIn(fmt.Sprintf("the key from %s no longer works (%s)", src, plainReason(ua))),
						"run `"+cliName+" init` for a new free trial, or `"+cliName+" init --login` to use your account")
				}
				return checkFailed(src, uerr)
			}
			if g.json {
				printJSONMasked(os.Stdout, map[string]any{"ok": true, "trial": false, "keySource": src, "team": u["team"]}, m)
				return nil
			}
			fmt.Fprintf(os.Stdout, "The key from %s belongs to a full team already, so there is nothing to claim.\n", src)
			return nil
		case "trial_claimed":
			cur, _, _ := trialStatusOf(ctx, c)
			if g.json {
				out := map[string]any{"ok": true, "status": "claimed"}
				if cur != nil {
					out["trial"] = cur
				}
				printJSONMasked(os.Stdout, out, m)
				return nil
			}
			w := m.newWriter(os.Stdout)
			defer w.Flush()
			for _, l := range claimedLines(cur) {
				fmt.Fprintln(w, l)
			}
			return nil
		}
	}
	if err != nil {
		return err
	}
	if g.json {
		r["ok"] = true
		printJSONMasked(os.Stdout, r, m)
		return nil
	}
	w := m.newWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintln(w, "Open this link, sign in, click Claim, then add a card to keep this trial's team:")
	fmt.Fprintf(w, "  %s\n", str(r["claimUrl"]))
	fmt.Fprintln(w, "Keep this link private: anyone with it can claim this team.")
	if until := localTime(r["expiresAt"]); until != "" {
		fmt.Fprintf(w, "It works until %s; earlier claim links stop working.\n", until)
	} else {
		fmt.Fprintln(w, "Earlier claim links stop working.")
	}
	return nil
}

// claimedLines say who claimed a trial and whether this key still works.
func claimedLines(cur map[string]any) []string {
	line := "This trial was claimed"
	if at := localTime(obj(cur)["claimedAt"]); at != "" {
		line += " on " + at
	}
	if name := teamName(obj(cur)["team"]); name != "" {
		line += " and is now the full team " + name
	}
	lines := []string{line + "."}
	if kept, ok := obj(cur)["keyKept"].(bool); ok {
		if kept {
			lines = append(lines, "This key still works for that team.")
		} else {
			lines = append(lines, "This key was revoked when the trial was claimed. Run `"+cliName+" init --login` in the project (or `"+
				cliName+" login` for the CLI) for a key to that team.")
		}
	}
	return lines
}

// addCardStep adds a signed-in key's card step to a --json answer: only when the team waits for its first card.
func addCardStep(out map[string]any, res setupResult) {
	if !res.cardRequired {
		return
	}
	out["cardRequired"] = true
	if res.cardURL != "" {
		out["cardUrl"] = res.cardURL
	}
	if res.next != "" {
		out["next"] = res.next
	}
}
