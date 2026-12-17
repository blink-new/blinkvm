package redact

import (
	"math"
	"sort"
)

// MaxTags is how many interleaved outputs one Masker takes (stdout and stderr).
const MaxTags = 2

// maxBehind is how much output may wait behind another output's held bytes before it is given out ahead.
const maxBehind = 64 << 10

// Piece is output a Masker lets out: masked bytes of one output.
type Piece struct {
	Tag  int
	Data []byte
	// End is the input offset a read may resume from after this piece: all input before it is in the output given so
	// far, except, past maxBehind, bytes still held (a resume from End then repeats output rather than skip any).
	End int64
	// start is the input offset of the first input byte the piece stands for, to order pieces of two outputs.
	start int64
}

// Masker masks two interleaved outputs (stdout and stderr) as the relay does: each output on its own, a value split
// across its chunks included, however the other output interleaves with it. It gives the pieces out in the order of
// the input they stand for, so a read that resumes from a piece's End repeats nothing: while one output holds the
// possible start of a value, the other's later output waits behind it, for at most maxBehind bytes, past which it is
// given out ahead and dropped from memory. Input before Context's offset is context only: matched, never output, so a
// read that resumes inside or right after a value masks it instead of showing its tail.
type Masker struct {
	pipes [MaxTags]pipe
	// queue is output the pipes gave, by start, waiting behind held bytes of the other pipe.
	queue  []Piece
	queued int
	// next is the input offset of the next byte pushed; from, where output starts.
	next, from int64
	src        func() *Redactor
}

// pipe is one output: its own stream, and where its recent bytes sit in the input.
type pipe struct {
	s *stream
	// spans are the pipe's chunks since its first held or ungiven byte: input offset, pipe offset and length.
	spans []span
	// local is the pipe's own bytes so far; given, the pipe offset its output given so far stands for up to.
	local, given int64
	// contextSet says the pipe's context end (in its own offsets) is known.
	contextSet bool
}

type span struct{ input, local, n int64 }

// NewMasker masks input that starts at offset base, with the redactor src gives at each chunk (so a value added later
// is masked from then on).
func NewMasker(src func() *Redactor, base int64) *Masker {
	m := &Masker{next: base, from: base, src: src}
	for t := range m.pipes {
		m.pipes[t].s = newStream(src)
		m.pipes[t].contextSet = true
	}
	return m
}

// Context says input before offset from is context: it is matched, so a value that crosses from is masked after it,
// but never output. Each output's context ends at its first byte at or after from.
func (m *Masker) Context(from int64) {
	if from <= m.from {
		return
	}
	m.from = from
	for t := range m.pipes {
		p := &m.pipes[t]
		if from > m.next {
			p.s.from, p.contextSet = math.MaxInt64, false
		}
	}
}

// Done is the input offset the next output given starts at: all input before it is in the output given so far.
func (m *Masker) Done() int64 {
	d := min(m.next, m.heldFrom())
	if len(m.queue) > 0 {
		d = min(d, m.queue[0].start)
	}
	return max(d, m.from)
}

// Pending is how many input bytes the masker holds back, in the pipes and behind them.
func (m *Masker) Pending() int {
	n := m.queued
	for t := range m.pipes {
		n += len(m.pipes[t].s.data)
	}
	return n
}

// Gap says the input goes on at offset base after a stretch it never got: what it held is dropped unseen, since what
// followed it is gone, and what follows is masked as output that starts after dropped output (CutAtStart).
func (m *Masker) Gap(base int64) {
	from := max(m.from, base)
	*m = *NewMasker(m.src, base)
	m.Context(from)
	m.CutAtStart()
}

// CutAtStart says the input starts after output that was dropped: the first bytes of each output that could be the end
// of a value whose start is gone are masked.
func (m *Masker) CutAtStart() {
	for t := range m.pipes {
		if m.pipes[t].local == 0 {
			m.pipes[t].s.cut = true
		}
	}
}

// Push masks the next chunk of output tag and returns what may be given out now.
func (m *Masker) Push(tag int, chunk []byte) []Piece {
	if len(chunk) == 0 {
		return nil
	}
	p := &m.pipes[tag]
	at, n := m.next, int64(len(chunk))
	m.next += n
	if !p.contextSet && at+n > m.from {
		// The pipe's output starts at its first byte at or after from.
		p.s.from = p.local + max(0, m.from-at)
		p.contextSet = true
	}
	p.spans = append(p.spans, span{at, p.local, n})
	p.local += n
	m.take(tag, p.s.push(chunk, false, p.splits()...))
	return m.release(false)
}

// Flush masks and returns everything held: the input ended.
func (m *Masker) Flush() []Piece {
	for t := range m.pipes {
		m.take(t, m.pipes[t].s.push(nil, true, m.pipes[t].splits()...))
	}
	return m.release(true)
}

// take queues what pipe t gave (in its own offsets), placed in the input. A piece with no output of its own (context,
// or inside a Marker already given) is not queued, but the input it stands for counts as given.
func (m *Masker) take(t int, out []localPiece) {
	p := &m.pipes[t]
	for _, lp := range out {
		if len(lp.data) > 0 {
			m.queue = append(m.queue, Piece{Tag: t, Data: lp.data, start: p.inputAt(p.given), End: p.inputAt(lp.end-1) + 1})
			m.queued += len(lp.data)
		}
		p.given = max(p.given, lp.end)
	}
	// Spans before the pipe's first held or ungiven byte are no longer needed.
	keep := min(p.s.base, p.given)
	for len(p.spans) > 1 && p.spans[0].local+p.spans[0].n <= keep {
		p.spans = p.spans[1:]
	}
	sort.SliceStable(m.queue, func(i, j int) bool { return m.queue[i].start < m.queue[j].start })
}

// splits are the pipe offsets where the pipe's chunks start: another output's input may have come between them.
func (p *pipe) splits() []int64 {
	out := make([]int64, 0, len(p.spans))
	for _, sp := range p.spans {
		out = append(out, sp.local)
	}
	return out
}

// inputAt is the input offset of the pipe's byte at pipe offset local.
func (p *pipe) inputAt(local int64) int64 {
	for i := len(p.spans) - 1; i >= 0; i-- {
		if s := p.spans[i]; local >= s.local {
			return s.input + min(local-s.local, s.n)
		}
	}
	if len(p.spans) > 0 {
		return p.spans[0].input
	}
	return 0
}

// heldFrom is the input offset of the first byte either pipe holds back (MaxInt64: none).
func (m *Masker) heldFrom() int64 {
	h := int64(math.MaxInt64)
	for t := range m.pipes {
		p := &m.pipes[t]
		if len(p.s.data) > 0 {
			h = min(h, p.inputAt(p.s.base))
		}
	}
	return h
}

// release gives out the queued pieces no held byte comes before; past maxBehind (or at the end), all of them.
func (m *Masker) release(all bool) []Piece {
	held := m.heldFrom()
	all = all || m.queued > maxBehind
	n := 0
	for n < len(m.queue) && (all || m.queue[n].start < held) {
		n++
	}
	if n == 0 {
		return nil
	}
	out := make([]Piece, n)
	copy(out, m.queue[:n])
	m.queue = append(m.queue[:0], m.queue[n:]...)
	// A piece's End never passes the next piece's start or a held byte: a resume from it repeats, never skips.
	for i := range out {
		next := held
		if i+1 < len(out) {
			next = min(next, out[i+1].start)
		} else if len(m.queue) > 0 {
			next = min(next, m.queue[0].start)
		}
		out[i].End = min(out[i].End, next)
		if i > 0 {
			out[i].End = max(out[i].End, out[i-1].End)
		}
		m.queued -= len(out[i].Data)
	}
	return out
}

// localPiece is a stream's output: its bytes and the pipe offset just past the input they stand for.
type localPiece struct {
	data []byte
	end  int64
}

// stream masks one output as the relay does: it holds back only the bytes that could still begin a value.
type stream struct {
	src func() *Redactor
	// base is the pipe offset of the first held byte.
	base int64
	data []byte
	// masked marks held bytes already known to be inside a value (a match that began before them).
	masked []bool
	// inRun says the output ends inside a Marker that the next masked byte continues.
	inRun bool
	// from is the pipe offset where output starts; bytes before it are context.
	from int64
	// cut says the output starts after output that was dropped: its first bytes may be the end of a value whose start
	// is gone, so the longest start that could be one is masked.
	cut bool
}

func newStream(src func() *Redactor) *stream { return &stream{src: src} }

// push masks the next chunk and returns what may be given out now (everything held when final).
// splits are pipe offsets where the output is cut into separate pieces (where another output's input came between), so
// each piece stands for one stretch of the input; a stretch with no output of its own gives an empty piece.
func (s *stream) push(chunk []byte, final bool, splits ...int64) []localPiece {
	s.data = append(s.data, chunk...)
	for range chunk {
		s.masked = append(s.masked, false)
	}
	n := len(s.data)
	if n == 0 {
		return nil
	}
	cut := n
	if r := s.src(); !r.Empty() {
		if s.cut {
			// Wait for a value's length of output (or its end) to know how much of its start could end a value.
			if n < r.MaxLen()-1 && !final {
				return nil
			}
			for j := range r.tailLen(s.data[:min(n, r.MaxLen()-1)]) {
				s.masked[j] = true
			}
			s.cut = false
		}
		cut = s.scan(r)
	}
	if final {
		cut = n
	}
	var pieces []localPiece
	var out []byte
	k := 0
	for i := 0; i < cut; i++ {
		at := s.base + int64(i)
		for k < len(splits) && splits[k] <= at {
			if splits[k] > s.base && splits[k] == at {
				pieces = append(pieces, localPiece{out, at})
				out = nil
			}
			k++
		}
		if at < s.from {
			continue
		}
		if s.masked[i] {
			if !s.inRun {
				out = append(out, marker...)
				s.inRun = true
			}
		} else {
			out = append(out, s.data[i])
			s.inRun = false
		}
	}
	end := s.base + int64(cut)
	if cut > 0 {
		pieces = append(pieces, localPiece{out, end})
	}
	s.data = append(s.data[:0], s.data[cut:]...)
	s.masked = append(s.masked[:0], s.masked[cut:]...)
	s.base = end
	if final {
		s.inRun = false
	}
	return pieces
}

// scan marks the masked held bytes and returns the index of the first byte that may still begin a value.
func (s *stream) scan(r *Redactor) int {
	st := int32(0)
	for i, c := range s.data {
		st = r.ac.step(st, c)
		if n := int(r.ac.out[st]); n > 0 {
			for j := i + 1 - n; j <= i; j++ {
				s.masked[j] = true
			}
		}
	}
	return len(s.data) - int(r.ac.pp[st])
}

// Stream masks one byte stream chunk by chunk, as the relay does.
type Stream struct{ s *stream }

// NewStream masks a stream with r.
func (r *Redactor) NewStream() *Stream { return NewLiveStream(func() *Redactor { return r }) }

// NewLiveStream masks a stream with the redactor src returns at each chunk, so values added while it runs are masked
// from then on.
func NewLiveStream(src func() *Redactor) *Stream { return &Stream{newStream(src)} }

// Held is how many input bytes the stream holds back.
func (s *Stream) Held() int { return len(s.s.data) }

// Push masks the next chunk and returns what may be written now.
func (s *Stream) Push(chunk []byte) []byte { return join(s.s.push(chunk, false)) }

// Flush masks and returns everything held: the stream's input ended.
func (s *Stream) Flush() []byte { return join(s.s.push(nil, true)) }

func join(ps []localPiece) []byte {
	var out []byte
	for _, p := range ps {
		out = append(out, p.data...)
	}
	return out
}
