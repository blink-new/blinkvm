package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
)

// vectors are the relay's own outputs (test/redact-host-parity.test.ts writes and checks them): the port must give
// the same bytes, whole and chunk by chunk.
type vector struct {
	Name    string   `json:"name"`
	Secrets []string `json:"secrets"`
	Input   string   `json:"input"`
	Chunks  []int    `json:"chunks"`
	Whole   string   `json:"whole"`
	Stream  []string `json:"stream"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Cases
}

func split(in []byte, sizes []int) [][]byte {
	var parts [][]byte
	at := 0
	for _, n := range sizes {
		if at >= len(in) {
			break
		}
		parts = append(parts, in[at:min(len(in), at+n)])
		at += n
	}
	if at < len(in) {
		parts = append(parts, in[at:])
	}
	return parts
}

func TestMatchesTheRelay(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			r := New(v.Secrets)
			if got := string(r.Bytes([]byte(v.Input))); got != v.Whole {
				t.Fatalf("whole: got %q, want %q", got, v.Whole)
			}
			s := r.NewStream()
			var got []string
			for _, p := range split([]byte(v.Input), v.Chunks) {
				got = append(got, base64.StdEncoding.EncodeToString(s.Push(p)))
			}
			got = append(got, base64.StdEncoding.EncodeToString(s.Flush()))
			if strings.Join(got, ",") != strings.Join(v.Stream, ",") {
				t.Fatalf("stream: got %v, want %v", decodeAll(got), decodeAll(v.Stream))
			}
		})
	}
}

func decodeAll(parts []string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		b, _ := base64.StdEncoding.DecodeString(p)
		out[i] = string(b)
	}
	return out
}

// TestStreamEqualsWhole streams random output in random chunks: the stream writes what one pass over the whole output
// does, never a value in clear, and holds no more than the longest form of a value.
func TestStreamEqualsWhole(t *testing.T) {
	secrets := []string{"hunter2-token", "abcdef12", "abcdef1234", "s3cr3t-v@lue?>", "line one of a key\nline two of a key"}
	r := New(secrets)
	alphabet := []byte("abcdefhunter2-tok123 \n@?>")
	rng := rand.New(rand.NewSource(1214))
	for i := 0; i < 2000; i++ {
		var in []byte
		for j := rng.Intn(200); j > 0; j-- {
			if rng.Intn(10) == 0 {
				in = append(in, secrets[rng.Intn(len(secrets))]...)
			} else {
				in = append(in, alphabet[rng.Intn(len(alphabet))])
			}
		}
		var sizes []int
		for j := rng.Intn(12); j > 0; j-- {
			sizes = append(sizes, 1+rng.Intn(20))
		}
		s := r.NewStream()
		var out []byte
		for _, p := range split(in, sizes) {
			out = append(out, s.Push(p)...)
			if s.Held() > 64 {
				t.Fatalf("holds %d bytes", s.Held())
			}
		}
		out = append(out, s.Flush()...)
		if want := r.Bytes(in); !bytes.Equal(out, want) {
			t.Fatalf("input %q in %v: stream %q, whole %q", in, sizes, out, want)
		}
		for _, sec := range []string{"hunter2-token", "abcdef12", "s3cr3t-v@lue?>"} {
			if bytes.Contains(out, []byte(sec)) {
				t.Fatalf("input %q in %v: %q in clear in %q", in, sizes, sec, out)
			}
		}
	}
}

// TestRepeatedValueHoldsLittle is a value printed over and over with no gap: the stream writes one marker and holds
// at most a value's length, however long the run.
func TestRepeatedValueHoldsLittle(t *testing.T) {
	r := New([]string{"hunter2-token"})
	s := r.NewStream()
	var out []byte
	for i := 0; i < 10000; i++ {
		out = append(out, s.Push([]byte("hunter2-token"))...)
		if s.Held() > len("hunter2-token") {
			t.Fatalf("holds %d bytes after %d values", s.Held(), i+1)
		}
	}
	out = append(out, s.Flush()...)
	if string(out) != Marker {
		t.Fatalf("got %q", out)
	}
}

func TestLiveStreamTakesNewValues(t *testing.T) {
	r := New(nil)
	s := NewLiveStream(func() *Redactor { return r })
	if got := string(s.Push([]byte("before hunter2-token "))); got != "before hunter2-token " {
		t.Fatalf("got %q", got)
	}
	r = New([]string{"hunter2-token"})
	got := string(s.Push([]byte("after hunter2-token"))) + string(s.Flush())
	if got != "after "+Marker {
		t.Fatalf("got %q", got)
	}
}

func TestValueMasksJSONStrings(t *testing.T) {
	r := New([]string{"hunter2-token"})
	in := map[string]any{"type": "change", "path": "/tmp/hunter2-token.txt", "list": []any{"x hunter2-token", 3.0}}
	out := r.Value(in).(map[string]any)
	if out["path"] != "/tmp/"+Marker+".txt" || out["list"].([]any)[0] != "x "+Marker || out["list"].([]any)[1] != 3.0 {
		t.Fatalf("got %v", out)
	}
	if in["path"] != "/tmp/hunter2-token.txt" {
		t.Fatal("the input changed")
	}
}

func TestEmpty(t *testing.T) {
	var r *Redactor
	if !r.Empty() || string(r.Bytes([]byte("x"))) != "x" || r.Match([]byte("x")) {
		t.Fatal("a nil redactor masks something")
	}
	if !New([]string{"short", ""}).Empty() {
		t.Fatal("values under six characters were kept")
	}
	if New([]string{"hunter2-token"}).Match([]byte("no value")) {
		t.Fatal("matched nothing")
	}
}

func pieces(ps []Piece) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString([]string{"out:", "err:"}[p.Tag])
		b.Write(p.Data)
		b.WriteString("@")
		b.WriteString(strconv.FormatInt(p.End, 10))
		b.WriteString(" ")
	}
	return b.String()
}

func src(r *Redactor) func() *Redactor { return func() *Redactor { return r } }

// Each output is masked on its own, as on the relay: a value within stdout is masked however stderr interleaves with
// it, and output is given in the order of the input it stands for, each piece's End counting everything before it. A
// value split between stdout and stderr is not masked, as on the relay.
func TestMaskerMasksEachOutputOnItsOwn(t *testing.T) {
	r := New([]string{"hunter2-secret-value"})
	m := NewMasker(src(r), 100)
	got := pieces(m.Push(0, []byte("hunter2-"))) + pieces(m.Push(1, []byte("err\n"))) + pieces(m.Push(0, []byte("secret-value!")))
	// stdout's output is cut where stderr's input came between, so each event's End is exact: a resume from any of them
	// repeats nothing.
	if got != "out:"+Marker+"@108 err:err\n@112 out:!@125 " || m.Done() != 125 {
		t.Fatalf("interleaved: %q, done %d", got, m.Done())
	}
	m = NewMasker(src(r), 0)
	got = pieces(m.Push(0, []byte("hunter2-"))) + pieces(m.Push(1, []byte("secret-value\n"))) + pieces(m.Flush())
	if !strings.Contains(got, "err:secret-value\n") || !strings.Contains(got, "out:hunter2-") {
		t.Fatalf("split between outputs: %q", got)
	}
}

// A read that resumes where a Marker's input ends, or inside a value, masks what follows instead of showing its tail:
// the bytes before the resume point are read again as context.
func TestMaskerResumesWithContext(t *testing.T) {
	r := New([]string{"abcdefghi", "defghijklmnop"})
	m := NewMasker(src(r), 0)
	first := pieces(m.Push(0, []byte("abcdefghi")))
	done := m.Done()
	if first != "out:"+Marker+"@3 " || done != 3 {
		t.Fatalf("first read: %q, done %d", first, done)
	}
	again := NewMasker(src(r), 0)
	again.Context(done)
	got := pieces(again.Push(0, []byte("abcdefghi"))) + pieces(again.Push(0, []byte("jklmnop rest"))) + pieces(again.Flush())
	if strings.Contains(got, "jklmnop") || got != "out:"+Marker+"@9 out: rest@21 " {
		t.Fatalf("resumed: %q", got)
	}
	// From inside a value.
	in := NewMasker(src(r), 0)
	in.Context(5)
	if got := pieces(in.Push(0, []byte("abcdefghi done"))) + pieces(in.Flush()); got != "out:"+Marker+" done@14 " {
		t.Fatalf("from inside: %q", got)
	}
}

func TestMaskerGapDropsWhatItHeld(t *testing.T) {
	r := New([]string{"hunter2-secret-value"})
	m := NewMasker(src(r), 0)
	if got := pieces(m.Push(0, []byte("ok hunter2-"))); got != "out:ok @3 " || m.Done() != 3 {
		t.Fatalf("before the gap: %q", got)
	}
	m.Gap(50)
	// After the gap, "value" may end the value whose start was dropped: it is masked.
	if got := pieces(m.Push(0, []byte("value tail"))) + pieces(m.Flush()); got != "out:"+Marker+" tail@60 " || m.Done() != 60 {
		t.Fatalf("after the gap: %q, done %d", got, m.Done())
	}
}

// Behind held stdout bytes, stderr waits; past maxBehind it goes out ahead, with End at the held bytes' start (a resume
// repeats it rather than skip the held bytes), and leaves memory.
func TestMaskerGivesTheOtherOutputOutAheadPastItsLimit(t *testing.T) {
	r := New([]string{"hunter2-secret-value"})
	m := NewMasker(src(r), 0)
	if got := pieces(m.Push(0, []byte("ok h"))); got != "out:ok @3 " {
		t.Fatalf("held: %q", got)
	}
	if got := m.Push(1, []byte("log line\n")); len(got) != 0 {
		t.Fatalf("stderr went out ahead early: %q", pieces(got))
	}
	big := bytes.Repeat([]byte("x"), maxBehind)
	got := m.Push(1, big)
	total := 0
	for _, p := range got {
		if p.Tag != 1 || p.End != 3 {
			t.Fatalf("past the limit: %+v", p.End)
		}
		total += len(p.Data)
	}
	if total != len("log line\n")+maxBehind || m.Pending() > 64 {
		t.Fatalf("past the limit: %d bytes out, %d pending", total, m.Pending())
	}
	rest := pieces(m.Push(0, []byte("unter2-secret-value!"))) + pieces(m.Flush())
	if rest != "out:"+Marker+"@4 out:!@"+strconv.Itoa(3+1+9+maxBehind+20)+" " {
		t.Fatalf("after: %q", rest)
	}
}

// A value spread over three stdout chunks with stderr between them: stdout's output is cut at each chunk, a chunk that
// is all inside the Marker gives nothing, and every End is exact.
func TestMaskerCutsOutputWhereTheOtherOutputCameBetween(t *testing.T) {
	r := New([]string{"hunter2-secret-value"})
	m := NewMasker(src(r), 0)
	var got string
	for _, c := range []struct {
		tag  int
		data string
	}{{0, "hunter2-"}, {1, "a\n"}, {0, "secret-valu"}, {1, "b\n"}, {0, "e!"}} {
		got += pieces(m.Push(c.tag, []byte(c.data)))
	}
	got += pieces(m.Flush())
	if got != "out:"+Marker+"@8 err:a\n@10 err:b\n@23 out:!@25 " {
		t.Fatalf("got %q", got)
	}
}
