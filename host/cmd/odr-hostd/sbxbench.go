package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// cmdSbxBench measures sandbox start through a host's sandbox API, the way sandbox vendors define it: from the API
// call until a command can run (the call returns), and until the first command's output is back. It runs from a client
// in the same zone over connections that are already open. bench/sandbox-host.mjs does the same from Node.
//
//	odr-hostd sbxbench -url http://10.0.1.23:7070 -token-file token -template linux-x64-2cpu -n 200
//
// Phases: ready (create hands out a ready clone), new (fresh restore), resume (pause then resume one sandbox), burst
// (-burst creates at once, each waiting for a ready clone first), burst-fresh (-burst fresh restores at once, no ready
// clone). Prints one JSON line per phase and metric with p50/p95/p99 in milliseconds.
func cmdSbxBench(args []string) error {
	fs := flag.NewFlagSet("sbxbench", flag.ExitOnError)
	url := fs.String("url", "", "the host's sandbox API, http://ip:7070")
	tokenFile := fs.String("token-file", "", "file holding a sandbox token")
	template := fs.String("template", "linux-x64-2cpu", "template (size label)")
	cmd := fs.String("cmd", "node -v", "first command")
	n := fs.Int("n", 200, "measured runs per phase")
	warmup := fs.Int("warmup", 5, "unmeasured runs first")
	phases := fs.String("phases", "ready,new,resume,burst", "phases")
	burst := fs.Int("burst", 8, "creates at once in the burst phase")
	label := fs.String("label", "", "label for the output")
	deleteAfter := fs.Bool("delete-after-burst", false, "in bursts, delete the sandboxes only after the whole burst has run its first command")
	_ = fs.Parse(args)
	tok, err := os.ReadFile(*tokenFile)
	if err != nil || *url == "" {
		return fmt.Errorf("need -url and -token-file")
	}
	b := &sbxBench{
		url: strings.TrimRight(*url, "/"), token: strings.TrimSpace(string(tok)), template: *template, cmd: *cmd,
		client:  &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: *burst + 1, MaxConnsPerHost: *burst + 1, DisableCompression: true}, Timeout: 60 * time.Second},
		samples: map[string]map[string][]float64{}, deleteAfter: *deleteAfter,
	}
	// Sandboxes left by an earlier, interrupted run would take the host's room.
	var left struct {
		Sandboxes []struct {
			ID string `json:"id"`
		} `json:"sandboxes"`
	}
	if err := b.call("GET", "/v1/sandboxes", nil, &left); err == nil {
		for _, s := range left.Sandboxes {
			_ = b.call("DELETE", "/v1/sandboxes/"+s.ID, nil, nil)
		}
	}
	host, _ := os.Hostname()
	started := time.Now().UTC().Format(time.RFC3339)
	for _, p := range strings.Split(*phases, ",") {
		switch p {
		case "ready", "new":
			err = b.creates(p, p == "new", *n, *warmup)
		case "resume":
			err = b.resumes(*n, *warmup)
		case "burst":
			err = b.bursts(*burst, *n, false)
		case "burst-fresh":
			err = b.bursts(*burst, *n, true)
		default:
			err = fmt.Errorf("unknown phase %s", p)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	phasesSorted := make([]string, 0, len(b.samples))
	for p := range b.samples {
		phasesSorted = append(phasesSorted, p)
	}
	sort.Strings(phasesSorted)
	for _, p := range phasesSorted {
		metrics := make([]string, 0, len(b.samples[p]))
		for m := range b.samples[p] {
			metrics = append(metrics, m)
		}
		sort.Strings(metrics)
		for _, m := range metrics {
			xs := b.samples[p][m]
			row := map[string]any{"label": *label, "client": host, "template": *template, "cmd": *cmd, "started": started, "phase": p, "metric": m, "n": len(xs)}
			if !strings.HasPrefix(m, "from_") {
				row["p50"], row["p95"], row["p99"] = pctl(xs, 50), pctl(xs, 95), pctl(xs, 99)
			}
			out, _ := json.Marshal(row)
			fmt.Println(string(out))
		}
	}
	return nil
}

type sbxBench struct {
	url, token, template, cmd string
	client                    *http.Client
	mu                        sync.Mutex
	samples                   map[string]map[string][]float64
	deleteAfter               bool
	// held are sandboxes whose delete waits for the end of the burst (deleteAfter).
	held []string
}

func pctl(xs []float64, p float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	i = max(0, min(len(s)-1, i))
	return math.Round(s[i]*100) / 100
}

func (b *sbxBench) record(phase, metric string, v float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.samples[phase] == nil {
		b.samples[phase] = map[string][]float64{}
	}
	b.samples[phase][metric] = append(b.samples[phase][metric], v)
}

func (b *sbxBench) call(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, b.url+path, rd)
	req.Header.Set("Authorization", "Bearer "+b.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

type createdReply struct {
	ID      string             `json:"id"`
	From    string             `json:"from"`
	ReadyMs float64            `json:"readyMs"`
	Timings map[string]float64 `json:"timings"`
}

type execResult struct {
	Code   int    `json:"code"`
	Output string `json:"output"`
}

func since(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func (b *sbxBench) waitReady() error {
	for i := 0; i < 500; i++ {
		var st struct {
			Ready map[string]int `json:"ready"`
		}
		if err := b.call("GET", "/v1/stats", nil, &st); err != nil {
			return err
		}
		if st.Ready[b.template] > 0 {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("no ready clone after 5 s")
}

// one creates a sandbox, runs the first command and destroys it, returning the two timings.
func (b *sbxBench) one(fresh bool) (createMs, firstMs float64, from string, err error) {
	c, createMs, firstMs, err := b.oneTimed(fresh)
	return createMs, firstMs, c.From, err
}

// oneTimed is one with the server's own account of the create: its time from the request to ready and its steps.
func (b *sbxBench) oneTimed(fresh bool) (c createdReply, createMs, firstMs float64, err error) {
	t0 := time.Now()
	if err = b.call("POST", "/v1/sandboxes", map[string]any{"template": b.template, "fresh": fresh}, &c); err != nil {
		return
	}
	createMs = since(t0)
	var r execResult
	if err = b.call("POST", "/v1/sandboxes/"+c.ID+"/exec", map[string]string{"cmd": b.cmd}, &r); err != nil {
		return
	}
	firstMs = since(t0)
	if r.Code != 0 {
		err = fmt.Errorf("first command exited %d: %s", r.Code, r.Output)
		return
	}
	if b.deleteAfter {
		b.mu.Lock()
		b.held = append(b.held, c.ID)
		b.mu.Unlock()
		return c, createMs, firstMs, nil
	}
	err = b.call("DELETE", "/v1/sandboxes/"+c.ID, nil, nil)
	return c, createMs, firstMs, err
}

// release deletes the sandboxes held back by deleteAfter.
func (b *sbxBench) release() {
	b.mu.Lock()
	ids := b.held
	b.held = nil
	b.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() { defer wg.Done(); _ = b.call("DELETE", "/v1/sandboxes/"+id, nil, nil) }()
	}
	wg.Wait()
}

func (b *sbxBench) creates(phase string, fresh bool, n, warmup int) error {
	for i := 0; i < warmup+n; i++ {
		if !fresh {
			if err := b.waitReady(); err != nil {
				return err
			}
		}
		c, f, from, err := b.one(fresh)
		if err != nil {
			return err
		}
		if i < warmup {
			continue
		}
		b.record(phase, "create_ms", c)
		b.record(phase, "create_to_first_command_ms", f)
		b.record(phase, "from_"+from, 1)
	}
	return nil
}

func (b *sbxBench) resumes(n, warmup int) error {
	var c createdReply
	if err := b.call("POST", "/v1/sandboxes", map[string]any{"template": b.template}, &c); err != nil {
		return err
	}
	if err := b.call("POST", "/v1/sandboxes/"+c.ID+"/exec", map[string]string{"cmd": b.cmd}, nil); err != nil {
		return err
	}
	for i := 0; i < warmup+n; i++ {
		if err := b.call("POST", "/v1/sandboxes/"+c.ID+"/pause", nil, nil); err != nil {
			return err
		}
		time.Sleep(20 * time.Millisecond)
		t0 := time.Now()
		if err := b.call("POST", "/v1/sandboxes/"+c.ID+"/resume", nil, nil); err != nil {
			return err
		}
		r1 := since(t0)
		var r execResult
		if err := b.call("POST", "/v1/sandboxes/"+c.ID+"/exec", map[string]string{"cmd": b.cmd}, &r); err != nil {
			return err
		}
		r2 := since(t0)
		if i < warmup {
			continue
		}
		b.record("resume", "resume_ms", r1)
		b.record("resume", "resume_to_first_command_ms", r2)
	}
	return b.call("DELETE", "/v1/sandboxes/"+c.ID, nil, nil)
}

func (b *sbxBench) bursts(k, n int, fresh bool) error {
	phase := "burst"
	if fresh {
		phase = "burst_fresh"
	}
	// Open k connections first, so every create rides an open one.
	var wg sync.WaitGroup
	for i := 0; i < k; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = b.call("GET", "/v1/stats", nil, nil) }()
	}
	wg.Wait()
	rounds := max(1, n/k)
	for round := 0; round <= rounds; round++ {
		if !fresh {
			if err := b.waitReady(); err != nil {
				return err
			}
		}
		errs := make(chan error, k)
		for i := 0; i < k; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cr, c, f, err := b.oneTimed(fresh)
				if err != nil {
					errs <- err
					return
				}
				if round > 0 {
					b.record(phase, "create_ms", c)
					b.record(phase, "create_to_first_command_ms", f)
					b.record(phase, "from_"+cr.From, 1)
					b.record(phase, "server_ready_ms_"+cr.From, cr.ReadyMs)
					for k, v := range cr.Timings {
						b.record(phase, "step_"+cr.From+"_"+k+"_ms", v)
					}
				}
			}()
		}
		wg.Wait()
		b.release()
		close(errs)
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}
