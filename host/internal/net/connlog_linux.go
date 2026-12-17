//go:build linux

package vmnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Conn is one new outbound connection a slot opened. Teams share the host's public address, so this record is how
// traffic seen outside is traced back to a VM and its team; the daemon adds both from the slot number.
type Conn struct {
	// Time is when the kernel received the connection's first packet (the packet's own timestamp), not when the
	// record was read; Exact is false when the kernel gave no timestamp and Time is the read time.
	Time  time.Time  `json:"time"`
	Exact bool       `json:"exact"`
	Slot  int        `json:"slot"`
	Src   netip.Addr `json:"src"` // the slot's own address
	Dst   netip.Addr `json:"dst"`
	Proto uint8      `json:"proto"`
	DPort uint16     `json:"dport"`
	// Seq is the kernel's sequence number for this log; a gap means records were lost before the daemon read them.
	Seq uint32 `json:"seq"`
}

// ConnStats counts what the connection log delivered and every way it lost records, so a gap in a team's record is
// visible rather than silent. The daemon reports them with the host's state.
type ConnStats struct {
	Delivered uint64 `json:"delivered"`
	// DroppedFull: records the daemon read but could not hand on, because its consumer fell behind.
	DroppedFull uint64 `json:"dropped_full"`
	// KernelLost: records the kernel's queue dropped before the daemon read them (gaps in Seq, and overflows).
	KernelLost uint64 `json:"kernel_lost"`
	// Reconnects: times the log's socket failed and was opened again.
	Reconnects uint64 `json:"reconnects"`
}

// NFLOG message types and attributes (linux/netfilter/nfnetlink_log.h).
const (
	nfnlSubsysULOG   = 4
	nfulnlMsgPacket  = 0
	nfulnlMsgConfig  = 1
	nfulaCfgCmd      = 1
	nfulaCfgMode     = 2
	nfulaCfgNLBufSiz = 3
	nfulaCfgFlags    = 6
	nfulnlCfgPFBind  = 3
	nfulnlCfgBind    = 1
	nfulnlCopyPacket = 2
	nfulnlCfgFSeq    = 0x0001
	nfulaTimestamp   = 3
	nfulaIfindexIn   = 4
	nfulaPayload     = 9
	nfulaSeq         = 12
)

func nfgen(family uint8, resID uint16) []byte {
	b := []byte{family, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], resID)
	return b
}

// connLog is the reader state behind Connections.
type connLog struct {
	h       *Host
	out     chan Conn
	stats   ConnStats
	lastSeq uint32
	haveSeq bool
}

// Connections streams the slots' new outbound connections until ctx ends. Only connections the policy let through
// are recorded (the table logs them after every refusal rule). The reader opens its socket again after any error,
// and counts every record it could not deliver (ConnStats).
func (h *Host) Connections(ctx context.Context) (<-chan Conn, error) {
	l := &connLog{h: h, out: make(chan Conn, 16384)}
	c, err := l.open()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.connLog = l
	h.mu.Unlock()
	stamp, _ := l.enableTimestamps()
	go func() {
		<-ctx.Done()
		if stamp >= 0 {
			_ = unix.Close(stamp)
		}
	}()
	go l.run(ctx, c)
	return l.out, nil
}

// ConnStats returns the connection log's counters (zero before Connections is called).
func (h *Host) ConnStats() ConnStats {
	h.mu.Lock()
	l := h.connLog
	h.mu.Unlock()
	if l == nil {
		return ConnStats{}
	}
	return ConnStats{
		Delivered:   atomic.LoadUint64(&l.stats.Delivered),
		DroppedFull: atomic.LoadUint64(&l.stats.DroppedFull),
		KernelLost:  atomic.LoadUint64(&l.stats.KernelLost),
		Reconnects:  atomic.LoadUint64(&l.stats.Reconnects),
	}
}

// enableTimestamps turns on the kernel's receive timestamps, so each logged packet carries the time it arrived: the
// kernel stamps packets only while some socket asks for timestamps. It returns the socket to close later.
func (l *connLog) enableTimestamps() (int, error) {
	fd := -1
	err := l.h.inNS(func() error {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if err := unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err != nil {
			unix.Close(s)
			return err
		}
		fd = s
		return nil
	})
	return fd, err
}

func (l *connLog) open() (*netlink.Conn, error) {
	var cfg *netlink.Config
	if l.h.nsfd >= 0 {
		cfg = &netlink.Config{NetNS: l.h.nsfd} // the log of a domain's own namespace
	}
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, cfg)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(8 << 20)
	config := func(family uint8, res uint16, attrs []netlink.Attribute) error {
		ab, err := netlink.MarshalAttributes(attrs)
		if err != nil {
			return err
		}
		_, err = c.Execute(netlink.Message{
			Header: netlink.Header{Type: netlink.HeaderType(nfnlSubsysULOG<<8 | nfulnlMsgConfig),
				Flags: netlink.Request | netlink.Acknowledge},
			Data: append(nfgen(family, res), ab...),
		})
		return err
	}
	u16 := func(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
	u32 := func(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode[0:], 64) // the IP and transport headers are enough
	mode[4] = nfulnlCopyPacket
	steps := []struct {
		family uint8
		res    uint16
		attrs  []netlink.Attribute
	}{
		{unix.AF_INET, 0, []netlink.Attribute{{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgPFBind}}}},
		{unix.AF_UNSPEC, LogGroup, []netlink.Attribute{{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgBind}}}},
		{unix.AF_UNSPEC, LogGroup, []netlink.Attribute{{Type: nfulaCfgMode, Data: mode}}},
		{unix.AF_UNSPEC, LogGroup, []netlink.Attribute{{Type: nfulaCfgFlags, Data: u16(nfulnlCfgFSeq)}}},
		{unix.AF_UNSPEC, LogGroup, []netlink.Attribute{{Type: nfulaCfgNLBufSiz, Data: u32(1 << 20)}}},
	}
	for i, st := range steps {
		if err := config(st.family, st.res, st.attrs); err != nil {
			c.Close()
			return nil, fmt.Errorf("nflog group %d, step %d: %w", LogGroup, i, err)
		}
	}
	return c, nil
}

// run reads until ctx ends, opening the socket again whenever it fails.
func (l *connLog) run(ctx context.Context, c *netlink.Conn) {
	defer close(l.out)
	stop := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(stop)
	}()
	for {
		closed := make(chan struct{})
		go func(c *netlink.Conn) {
			select {
			case <-stop:
				c.Close()
			case <-closed:
			}
		}(c)
		l.read(c)
		close(closed)
		c.Close()
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			var err error
			if c, err = l.open(); err == nil {
				atomic.AddUint64(&l.stats.Reconnects, 1)
				l.haveSeq = false // a new socket starts a new sequence
				break
			}
		}
	}
}

// read handles messages until the socket fails for a reason other than a full receive queue.
func (l *connLog) read(c *netlink.Conn) {
	for {
		msgs, err := c.Receive()
		if errors.Is(err, unix.ENOBUFS) {
			// The kernel dropped messages because this socket's queue was full; the sequence gap counts how many.
			continue
		}
		if err != nil {
			return
		}
		for _, m := range msgs {
			if m.Header.Type != netlink.HeaderType(nfnlSubsysULOG<<8|nfulnlMsgPacket) || len(m.Data) < 4 {
				continue
			}
			ev, ok := l.h.parseConn(m.Data[4:])
			if !ok {
				continue
			}
			if l.haveSeq && ev.Seq != l.lastSeq+1 {
				atomic.AddUint64(&l.stats.KernelLost, uint64(ev.Seq-l.lastSeq-1))
			}
			l.lastSeq, l.haveSeq = ev.Seq, true
			select {
			case l.out <- ev:
				atomic.AddUint64(&l.stats.Delivered, 1)
			default:
				atomic.AddUint64(&l.stats.DroppedFull, 1)
			}
		}
	}
}

func (h *Host) parseConn(b []byte) (Conn, bool) {
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return Conn{}, false
	}
	ad.ByteOrder = binary.BigEndian
	ev := Conn{Slot: -1}
	var payload []byte
	for ad.Next() {
		switch ad.Type() {
		case nfulaIfindexIn:
			idx := int(ad.Uint32())
			h.mu.Lock()
			if s, ok := h.bySlotIf[idx]; ok {
				ev.Slot = s
			}
			h.mu.Unlock()
		case nfulaTimestamp:
			if t := ad.Bytes(); len(t) == 16 {
				sec, usec := binary.BigEndian.Uint64(t[0:]), binary.BigEndian.Uint64(t[8:])
				if sec > 0 {
					ev.Time, ev.Exact = time.Unix(int64(sec), int64(usec)*1000), true
				}
			}
		case nfulaSeq:
			ev.Seq = ad.Uint32()
		case nfulaPayload:
			payload = ad.Bytes()
		}
	}
	if !ev.Exact {
		ev.Time = time.Now()
	}
	if len(payload) < 20 || payload[0]>>4 != 4 {
		return Conn{}, false
	}
	ihl := int(payload[0]&0x0f) * 4
	ev.Proto = payload[9]
	ev.Src = netip.AddrFrom4([4]byte(payload[12:16]))
	ev.Dst = netip.AddrFrom4([4]byte(payload[16:20]))
	if (ev.Proto == unix.IPPROTO_TCP || ev.Proto == unix.IPPROTO_UDP) && len(payload) >= ihl+4 {
		ev.DPort = binary.BigEndian.Uint16(payload[ihl+2:])
	}
	return ev, true
}
