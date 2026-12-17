package sbx

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"sort"
	"sync"
	"unicode/utf8"

	"github.com/blink-new/blinkvm/host/internal/redact"
)

// The host masks a sandbox's values from `secrets` in what it sends back from the guest, as the relay does for its own
// sandboxes (issue 1214): command and process output, terminals and file-watch events. Output keeps its offsets in the
// guest's bytes, so a read that resumes from an offset the host gave neither skips output nor shows part of a value.

// emitPieces writes a session's masked output as NDJSON events, each with the seq a resume may start from (the input
// offset just past what the event stands for); false when the client is gone.
func emitPieces(out ndjsonOut, ps []redact.Piece) bool {
	for _, p := range ps {
		ev := map[string]any{"type": "stdout", "seq": p.End}
		if p.Tag == 1 {
			ev["type"] = "stderr"
		}
		if utf8.Valid(p.Data) {
			ev["data"] = string(p.Data)
		} else {
			ev["base64"] = base64.StdEncoding.EncodeToString(p.Data)
		}
		if !out.emit(ev) {
			return false
		}
	}
	return true
}

func channelOf(stderr bool) int {
	if stderr {
		return 1
	}
	return 0
}

// resumeFrom is where to read a session's output again from for a client that resumes at from: far enough before it
// that a value crossing from is matched (red's ContextLen; none for a sandbox without values to mask).
func resumeFrom(red func() *redact.Redactor, from int64) int64 {
	return max(0, from-red().ContextLen())
}

// termOffsets maps a terminal client's offsets (bytes it received, masked) to the guest's (raw) ones, for a re-attach:
// the console and SDKs re-attach with from = the bytes they received. It keeps the points where the two drift apart.
type termOffsets struct {
	mu sync.Mutex
	// marks ascend by masked offset; between two, masked and raw offsets move together.
	marks []termMark
	// last is the newest point: the masked offset sent so far and the raw one it stands for.
	last termMark
}

type termMark struct{ masked, raw int64 }

// maxTermMarks bounds the points kept; a re-attach from before the oldest gets all the output the guest still has.
const maxTermMarks = 4096

// start says the client's output goes on from masked offset at raw offset raw (a new terminal, or a re-attach).
func (t *termOffsets) start(masked, raw int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	i := sort.Search(len(t.marks), func(i int) bool { return t.marks[i].masked > masked })
	t.marks = append(t.marks[:i], termMark{masked, raw})
	t.last = termMark{masked, raw}
}

// sent says the client has been sent output up to masked offset masked, which stands for the guest's up to raw.
func (t *termOffsets) sent(masked, raw int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last = termMark{masked, raw}
	if n := len(t.marks); n > 0 && raw-masked == t.marks[n-1].raw-t.marks[n-1].masked {
		return
	}
	if len(t.marks) >= maxTermMarks {
		t.marks = append(t.marks[:0], t.marks[1:]...)
	}
	t.marks = append(t.marks, termMark{masked, raw})
}

// sentEnd is the client's offset at the end of what it was sent.
func (t *termOffsets) sentEnd() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last.masked
}

// raw is the guest offset to re-attach from for a client that received masked bytes, and whether it is known. From
// the end of what was sent on, the two move together, as they do with nothing masked (the guest answers a re-attach
// past its output with where its output is). Before the oldest point kept, it is not known.
func (t *termOffsets) raw(masked int64) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if masked >= t.last.masked {
		return t.last.raw + masked - t.last.masked, true
	}
	i := sort.Search(len(t.marks), func(i int) bool { return t.marks[i].masked > masked })
	if i == 0 {
		return 0, len(t.marks) == 0
	}
	m := t.marks[i-1]
	return m.raw + (masked - m.masked), true
}

// lineMask masks NDJSON event lines (file-watch events): every line is decoded and the strings in it masked, all but
// its protocol fields (type), so a value in any form, escaped or not, is masked and the line stays valid JSON with its
// meaning. A line that is not JSON has its bytes masked. Lines with nothing to mask pass as they are.
type lineMask struct {
	src     func() *redact.Redactor
	partial []byte
}

// maxMaskedLine is the longest line held whole; a longer one is masked in pieces.
const maxMaskedLine = 1 << 20

// push masks the complete lines in chunk and holds a partial last line.
func (l *lineMask) push(chunk []byte) []byte {
	r := l.src()
	if r.Empty() && len(l.partial) == 0 {
		return chunk
	}
	data := append(l.partial, chunk...)
	end := bytes.LastIndexByte(data, '\n') + 1
	var out []byte
	for _, line := range bytes.SplitAfter(data[:end], []byte("\n")) {
		out = append(out, maskLine(r, line)...)
	}
	l.partial = append([]byte(nil), data[end:]...)
	if len(l.partial) > maxMaskedLine {
		out = append(out, r.Bytes(l.partial)...)
		l.partial = nil
	}
	return out
}

// protocolFields are a watch event's fields that are never masked: they carry no data from the sandbox.
var protocolFields = map[string]bool{"type": true}

func maskLine(r *redact.Redactor, line []byte) []byte {
	if r.Empty() {
		return line
	}
	body := bytes.TrimRight(line, "\r\n")
	if len(body) == 0 {
		return line
	}
	var v map[string]any
	if json.Unmarshal(body, &v) != nil {
		return r.Bytes(line)
	}
	changed := false
	for k, x := range v {
		if protocolFields[k] {
			continue
		}
		m := r.Value(x)
		if b1, _ := json.Marshal(m); !bytes.Equal(b1, mustJSON(x)) {
			v[k], changed = m, true
		}
	}
	if !changed {
		return line
	}
	b, err := json.Marshal(v)
	if err != nil {
		return r.Bytes(line)
	}
	return append(b, line[len(body):]...)
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
