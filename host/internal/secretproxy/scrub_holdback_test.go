package secretproxy

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// chunkReader hands out one chunk per Read, as an upstream's separate writes arrive.
type chunkReader struct{ chunks [][]byte }

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	if n == len(c.chunks[0]) {
		c.chunks = c.chunks[1:]
	} else {
		c.chunks[0] = c.chunks[0][n:]
	}
	return n, nil
}

func (c *chunkReader) Close() error { return nil }

// holdbackSecret has no byte of redactedMarker, so a redaction never forms part of it with the bytes around it.
const holdbackSecret = "sk-live-0123456789abcdefghijklmnop" // gitleaks:allow (test fixture, not a credential)

func scrubChunks(t *testing.T, needles []string, chunks ...string) string {
	t.Helper()
	cr := &chunkReader{}
	for _, c := range chunks {
		cr.chunks = append(cr.chunks, []byte(c))
	}
	out, err := io.ReadAll(newScrubReaderNeedles(cr, needles))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A secret split at any byte, over 2 or 3 reads, is redacted whole: no byte of it reaches the guest.
func TestScrubReaderSplitSecretAtEveryPositionNeverLeaks(t *testing.T) {
	for _, payload := range []string{
		"data: {\"key\":\"" + holdbackSecret + "\"}\n\n",
		holdbackSecret,
		"x" + holdbackSecret + holdbackSecret + "y",
		"sk-li" + holdbackSecret + "sk-live-012",
	} {
		want := strings.ReplaceAll(payload, holdbackSecret, redactedMarker)
		needles := []string{holdbackSecret}
		for i := 0; i <= len(payload); i++ {
			if got := scrubChunks(t, needles, payload[:i], payload[i:]); got != want {
				t.Fatalf("split at %d: got %q, want %q", i, got, want)
			}
			for j := i; j <= len(payload); j++ {
				if got := scrubChunks(t, needles, payload[:i], payload[i:j], payload[j:]); got != want {
					t.Fatalf("split at %d and %d: got %q, want %q", i, j, got, want)
				}
			}
		}
	}
	// Every encoded form the proxy scrubs, split at every position.
	needles := expandSecrets([]string{holdbackSecret})
	for _, n := range needles {
		payload := "a:" + n + ":b"
		for i := 0; i <= len(payload); i++ {
			got := scrubChunks(t, needles, payload[:i], payload[i:])
			for _, m := range needles {
				if strings.Contains(got, m) {
					t.Fatalf("form %q split at %d leaked %q: %q", n, i, m, got)
				}
			}
		}
	}
}

// A streamed event leaves as soon as it arrives, though it is shorter than a secret; bytes that may begin a secret
// wait for the next read, and only those.
func TestScrubReaderPassesStreamedEventsAtOnce(t *testing.T) {
	pr, pw := io.Pipe()
	sr := newScrubReaderNeedles(pr, []string{holdbackSecret})
	read := func() string {
		t.Helper()
		got := make(chan string, 1)
		go func() {
			buf := make([]byte, 4096)
			n, _ := sr.Read(buf)
			got <- string(buf[:n])
		}()
		select {
		case s := <-got:
			return s
		case <-time.After(2 * time.Second):
			t.Fatal("the scrubber held a whole event back")
			return ""
		}
	}
	write := func(s string) {
		go func() { _, _ = pw.Write([]byte(s)) }()
	}
	write("data: {\"delta\":\"hi\"}\n\n")
	if got := read(); got != "data: {\"delta\":\"hi\"}\n\n" {
		t.Fatalf("first event: %q", got)
	}
	// The next event ends in the start of the secret: everything before it leaves, the start waits.
	write("data: sk-live-01")
	if got := read(); got != "data: " {
		t.Fatalf("event ending in a partial secret: %q", got)
	}
	write(holdbackSecret[len("sk-live-01"):] + "\n\n")
	if got := read(); got != redactedMarker+"\n\n" {
		t.Fatalf("completed secret: %q", got)
	}
	_ = pw.Close()
	if rest, _ := io.ReadAll(sr); len(rest) != 0 {
		t.Fatalf("left over: %q", rest)
	}
}

// Streaming in any chunks gives what one scrub of the whole body gives, with no secret left.
func FuzzScrubReaderMatchesWholeScrub(f *testing.F) {
	f.Add([]byte("data: "+holdbackSecret+"\n\n"), uint16(3), uint16(17))
	f.Add([]byte("sk-live-0sk-live-01"+holdbackSecret), uint16(1), uint16(30))
	f.Add([]byte(strings.Repeat("sk-l", 20)), uint16(5), uint16(9))
	f.Fuzz(func(t *testing.T, data []byte, a, b uint16) {
		in := append([]byte(nil), data...)
		if len(in) > 2 {
			// Put the secret inside so every run has one to redact.
			at := int(a) % len(in)
			in = append(in[:at], append([]byte(holdbackSecret), in[at:]...)...)
		}
		i, j := 0, 0
		if len(in) > 0 {
			i, j = int(a)%(len(in)+1), int(b)%(len(in)+1)
		}
		if i > j {
			i, j = j, i
		}
		cr := &chunkReader{chunks: [][]byte{in[:i], in[i:j], in[j:]}}
		out, err := io.ReadAll(newScrubReaderNeedles(cr, []string{holdbackSecret}))
		if err != nil {
			t.Fatal(err)
		}
		if want := bytes.ReplaceAll(in, []byte(holdbackSecret), []byte(redactedMarker)); !bytes.Equal(out, want) {
			t.Fatalf("streamed %q, whole %q", out, want)
		}
		if bytes.Contains(out, []byte(holdbackSecret)) {
			t.Fatalf("secret left in %q", out)
		}
	})
}
