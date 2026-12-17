package secretproxy

import (
	"bytes"
	"io"
	"sort"
	"strings"
	"testing"
	"time"
)

// referenceRedact is the scrub spelled out: mark every byte of every occurrence of every needle in the whole input
// (overlapping occurrences included), join overlapping occurrences into one run, and write one marker per run.
func referenceRedact(in []byte, needles []string) []byte {
	type iv struct{ s, e int }
	var ivs []iv
	for _, n := range needles {
		if n == "" {
			continue
		}
		for at := 0; at+len(n) <= len(in); at++ {
			if bytes.Equal(in[at:at+len(n)], []byte(n)) {
				ivs = append(ivs, iv{at, at + len(n)})
			}
		}
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].s < ivs[j].s || (ivs[i].s == ivs[j].s && ivs[i].e > ivs[j].e) })
	var out []byte
	pos := 0
	for k := 0; k < len(ivs); {
		s, e := ivs[k].s, ivs[k].e
		for k++; k < len(ivs) && ivs[k].s < e; k++ {
			e = max(e, ivs[k].e)
		}
		out = append(append(out, in[pos:s]...), redactedMarker...)
		pos = e
	}
	return append(out, in[pos:]...)
}

// readCapped reads r with reads of size p, stopping once it has more than limit bytes: a scrub that grows its output
// fails fast instead of running out of memory.
func readCapped(t *testing.T, r io.Reader, p, limit int) []byte {
	t.Helper()
	var out []byte
	buf := make([]byte, p)
	for len(out) <= limit {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatalf("the scrub wrote more than %d bytes", limit)
	return nil
}

// A value found inside the marker ("E", "ED"...) is redacted once per occurrence in the upstream's bytes; the markers
// written are never matched again, so the output stays within 10 bytes per input byte (issue 2167).
func TestScrubNeverGrowsOnNeedlesInsideTheMarker(t *testing.T) {
	body := []byte(strings.Repeat("HELLO DEAR READER ", 700)) // 12.6 KB
	for _, needles := range [][]string{{"E"}, {"E", "D", "ED", "RE", "[", "]", "ACT"}, expandSecrets([]string{"ED"})} {
		want := referenceRedact(body, needles)
		for _, p := range []int{1, 7, 32 << 10} {
			for _, chunk := range []int{1, 5, 4096} {
				cr := &chunkReader{}
				for i := 0; i < len(body); i += chunk {
					cr.chunks = append(cr.chunks, body[i:min(i+chunk, len(body))])
				}
				got := readCapped(t, newScrubReaderNeedles(cr, needles), p, len(redactedMarker)*len(body))
				if !bytes.Equal(got, want) {
					t.Fatalf("needles %q, p %d, chunk %d: %d bytes, want %d", needles, p, chunk, len(got), len(want))
				}
			}
		}
		if got := scrubStringNeedles(string(body), needles); got != string(want) {
			t.Fatalf("needles %q: the string scrub differs from the stream's", needles)
		}
	}
}

// Placeholders found inside the marker, in any letter case, cannot make an audited host name grow.
func TestSanitizeAuditHostPlaceholdersInsideTheMarker(t *testing.T) {
	cp := &compiledPolicy{}
	for _, ph := range []string{"REDA", "reda", "EDAC", "edac", "DACT", "ACTE", "CTED", "TED]", "[RED", "Acted]"} {
		cp.placeholders = append(cp.placeholders, ph, strings.ToUpper(ph), strings.ToLower(ph))
	}
	host := strings.Repeat("reda", 63)
	done := make(chan string, 1)
	go func() { done <- sanitizeAuditHost(host, cp) }()
	select {
	case got := <-done:
		if len(got) > 253 || !strings.HasPrefix(got, redactedMarker) {
			t.Fatalf("audit host = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sanitizeAuditHost kept growing the host name")
	}
}

// zerosReader serves left '0' bytes, at most chunk per read, counts what it served and calls onRead before each read.
type zerosReader struct {
	left, chunk, served int
	onRead              func()
}

func (z *zerosReader) Read(p []byte) (int, error) {
	if z.onRead != nil {
		z.onRead()
	}
	if z.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), z.chunk, z.left)
	for i := range p[:n] {
		p[i] = '0'
	}
	z.left -= n
	z.served += n
	return n, nil
}

func (z *zerosReader) Close() error { return nil }

// A value that repeats itself ("00") and a response that repeats it make one run of overlapping occurrences as long as
// the response. The run's marker goes out as soon as its start is decided and the scrub holds no more than a partial
// value meanwhile, as main did: holding the run whole cost time quadratic in its length (34 s for 8 MiB) and kept every
// byte from the guest until the run ended, a host core and memory any tenant could take (review of #2170).
func TestScrubReaderHoldsNoRunOfARepeatingValue(t *testing.T) {
	const total = 6 << 20
	z := &zerosReader{left: total, chunk: 16 << 10}
	sr := newScrubReaderNeedles(z, []string{"00"}).(*scrubReader)
	held := 0
	z.onRead = func() { held = max(held, len(sr.in)) } // what waits each time the scrub reads upstream again
	buf := make([]byte, 32<<10)
	var out []byte
	firstAt := -1
	for {
		n, err := sr.Read(buf)
		if n > 0 && firstAt < 0 {
			firstAt = z.served
		}
		out = append(out, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if string(out) != redactedMarker {
		t.Fatalf("scrubbed %d zeros to %d bytes %.40q, want one marker", total, len(out), out)
	}
	if held > 1 {
		t.Fatalf("held %d bytes of the run; only a partial value (1 byte) may wait", held)
	}
	if firstAt != 16<<10 {
		t.Fatalf("the marker went out after %d of %d upstream bytes, want with the first chunk", firstAt, total)
	}
}

// Streaming in any chunks and read sizes gives the reference scrub of the whole body, for needle sets that overlap,
// contain each other, repeat themselves or sit inside the marker.
func FuzzScrubReaderMatchesReference(f *testing.F) {
	f.Add([]byte("aEDb[REDACTED]abab"), []byte("ab|E|bab|D]"), uint8(3), uint8(5))
	f.Add([]byte("abababab"), []byte("aba|bab"), uint8(1), uint8(2))
	f.Add([]byte("xx[R[RE[RED"), []byte("[RED|RED|x"), uint8(2), uint8(7))
	f.Add([]byte(strings.Repeat("0", 300)+"1"+strings.Repeat("abab", 70)+"aba"), []byte("00|0000|abab|ba"), uint8(4), uint8(6))
	f.Fuzz(func(t *testing.T, body, spec []byte, chunk, p uint8) {
		var needles []string
		for _, n := range strings.Split(string(spec), "|") {
			if n != "" && len(n) <= 16 {
				needles = append(needles, n)
			}
		}
		if len(needles) == 0 || len(needles) > 8 || len(body) > 4096 {
			return
		}
		c := int(chunk%9) + 1
		cr := &chunkReader{}
		for i := 0; i < len(body); i += c {
			cr.chunks = append(cr.chunks, body[i:min(i+c, len(body))])
		}
		got := readCapped(t, newScrubReaderNeedles(cr, needles), int(p%13)+1, len(redactedMarker)*len(body)+1)
		if want := referenceRedact(body, needles); !bytes.Equal(got, want) {
			t.Fatalf("needles %q chunk %d p %d:\n got %q\nwant %q", needles, c, int(p%13)+1, got, want)
		}
	})
}
