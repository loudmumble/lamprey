// Package reassembly reconstructs ordered, deduplicated byte streams from
// individual TCP segments so that detectors and dissectors can operate on whole
// application-layer messages instead of lone packets. It is a best-effort,
// offline reassembler: segments are grouped per direction (a "half stream"),
// ordered by sequence number, overlaps are trimmed, and gaps are skipped (and
// flagged). Sequence-number wraparound within a single stream larger than 2 GiB
// is a documented non-goal.
package reassembly

import (
	"fmt"
	"sort"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// DefaultMaxStreamBytes bounds how many payload bytes are buffered per half
// stream, protecting against unbounded memory growth on long-lived flows.
const DefaultMaxStreamBytes = 8 << 20 // 8 MiB

// DefaultMaxStreams bounds how many concurrent half-streams are tracked before
// evicting the oldest entry.
const DefaultMaxStreams = 10_000

// segment is a captured TCP payload chunk tagged with its sequence number.
type segment struct {
	seq  uint32
	data []byte
}

// halfStream accumulates one direction of a TCP conversation.
type halfStream struct {
	srcIP, dstIP     string
	srcPort, dstPort int
	segments         []segment
	isn              uint32
	haveISN          bool
	bytes            int
	packetCount      int
	firstSeen        float64
	lastSeen         float64
	fin, rst         bool
}

// ReassembledStream is the ordered byte stream for one direction of a flow.
type ReassembledStream struct {
	SrcIP       string  `json:"src_ip"`
	DstIP       string  `json:"dst_ip"`
	SrcPort     int     `json:"src_port"`
	DstPort     int     `json:"dst_port"`
	Data        []byte  `json:"-"`
	Length      int     `json:"length"`
	PacketCount int     `json:"packet_count"`
	HasGaps     bool    `json:"has_gaps"`
	FIN         bool    `json:"fin"`
	RST         bool    `json:"rst"`
	FirstSeen   float64 `json:"first_seen,omitempty"`
	LastSeen    float64 `json:"last_seen,omitempty"`
}

// FlowKey returns a directional identifier for the stream.
func (s *ReassembledStream) FlowKey() string {
	return fmt.Sprintf("%s:%d->%s:%d", s.SrcIP, s.SrcPort, s.DstIP, s.DstPort)
}

// StreamReassembler groups TCP segments into directional streams.
type StreamReassembler struct {
	mu             sync.Mutex
	MaxStreamBytes int
	MaxStreams     int
	halves         map[string]*halfStream
	order          []string // preserve first-seen order for deterministic output
	// KeepEvicted, when set, assembles a half-stream evicted to make room
	// for a new one and hands it to the next flush instead of discarding it.
	// Only set it if the caller flushes regularly (FlushIdle/FlushReady):
	// Streams()-only callers would otherwise hold up to MaxStreams extra
	// streams in memory. Evicted streams that are not kept are counted in
	// Dropped either way.
	KeepEvicted bool
	// pending holds evicted streams (KeepEvicted only), bounded by MaxStreams;
	// beyond that the evicted stream is dropped and counted in dropped.
	pending []*ReassembledStream
	dropped int
}

// New creates a StreamReassembler with default limits.
func New() *StreamReassembler {
	return &StreamReassembler{
		MaxStreamBytes: DefaultMaxStreamBytes,
		MaxStreams:     DefaultMaxStreams,
		halves:         make(map[string]*halfStream),
	}
}

// AddPacket feeds a parsed packet into the reassembler. Non-TCP packets are
// ignored.
func (r *StreamReassembler) AddPacket(p *capture.ParsedPacket) {
	if p == nil || p.IP == nil || p.TCP == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	key := fmt.Sprintf("%s:%d>%s:%d", p.IP.SrcIP, p.TCP.SrcPort, p.IP.DstIP, p.TCP.DstPort)
	h := r.halves[key]
	if h == nil {
		maxStreams := r.MaxStreams
		if maxStreams <= 0 {
			maxStreams = DefaultMaxStreams
		}
		if len(r.halves) >= maxStreams && len(r.order) > 0 {
			oldest := r.order[0]
			r.order = r.order[1:]
			if old := r.halves[oldest]; old != nil {
				if r.KeepEvicted && len(r.pending) < maxStreams {
					if rs := old.assemble(); rs != nil {
						r.pending = append(r.pending, rs)
					}
				} else if old.bytes > 0 {
					r.dropped++
				}
			}
			delete(r.halves, oldest)
		}
		h = &halfStream{
			srcIP: p.IP.SrcIP, dstIP: p.IP.DstIP,
			srcPort: p.TCP.SrcPort, dstPort: p.TCP.DstPort,
		}
		r.halves[key] = h
		r.order = append(r.order, key)
	}

	if p.TCP.Flags&capture.TCPSyn != 0 {
		// If this 4-tuple is being reused after FIN/RST, start fresh so old
		// segments do not corrupt the new connection.
		if (h.fin || h.rst) && len(h.segments) > 0 {
			h.segments = nil
			h.bytes = 0
			h.fin = false
			h.rst = false
			h.haveISN = false
		}
		if !h.haveISN {
			h.isn = p.TCP.SeqNum
			h.haveISN = true
		}
	}
	if p.TCP.Flags&capture.TCPFin != 0 {
		h.fin = true
	}
	if p.TCP.Flags&capture.TCPRst != 0 {
		h.rst = true
	}
	if h.firstSeen == 0 || p.Timestamp < h.firstSeen {
		h.firstSeen = p.Timestamp
	}
	if p.Timestamp > h.lastSeen {
		h.lastSeen = p.Timestamp
	}
	h.packetCount++

	max := r.MaxStreamBytes
	if max <= 0 {
		max = DefaultMaxStreamBytes
	}
	if len(p.Payload) > 0 && h.bytes < max {
		d := make([]byte, len(p.Payload))
		copy(d, p.Payload)
		h.segments = append(h.segments, segment{seq: p.TCP.SeqNum, data: d})
		h.bytes += len(d)
	}
}

// AddMany feeds a batch of packets.
func (r *StreamReassembler) AddMany(packets []*capture.ParsedPacket) {
	for _, p := range packets {
		r.AddPacket(p)
	}
}

// Streams assembles and returns every directional stream that carried payload,
// in first-seen order.
func (r *StreamReassembler) Streams() []*ReassembledStream {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := append([]*ReassembledStream(nil), r.pending...)
	for _, key := range r.order {
		h := r.halves[key]
		if h == nil {
			continue
		}
		if rs := h.assemble(); rs != nil {
			out = append(out, rs)
		}
	}
	return out
}

func (h *halfStream) assemble() *ReassembledStream {
	if len(h.segments) == 0 {
		return nil
	}
	segs := make([]segment, len(h.segments))
	copy(segs, h.segments)

	var base uint32
	if h.haveISN {
		base = h.isn + 1 // data begins one octet past the SYN
	} else {
		// Pick the earliest sequence number in modular uint32 order.
		base = segs[0].seq
		for _, s := range segs[1:] {
			if int32(s.seq-base) < 0 {
				base = s.seq
			}
		}
	}

	sort.SliceStable(segs, func(i, j int) bool {
		return int32(segs[i].seq-base) < int32(segs[j].seq-base)
	})

	var buf []byte
	nextOff := 0
	hasGaps := false
	for _, s := range segs {
		off := int(int32(s.seq - base)) // signed 32-bit wrap-aware offset
		if off < 0 {
			continue // segment precedes the base (e.g. retransmitted SYN data)
		}
		end := off + len(s.data)
		if end <= nextOff {
			continue // fully overlapped by data already written
		}
		if off > nextOff {
			hasGaps = true // missing bytes between nextOff and off
			buf = append(buf, s.data...)
			nextOff = end
			continue
		}
		// off <= nextOff < end: trim the already-covered prefix.
		start := nextOff - off
		buf = append(buf, s.data[start:]...)
		nextOff = end
	}

	return &ReassembledStream{
		SrcIP: h.srcIP, DstIP: h.dstIP,
		SrcPort: h.srcPort, DstPort: h.dstPort,
		Data:        buf,
		Length:      len(buf),
		PacketCount: h.packetCount,
		HasGaps:     hasGaps,
		FIN:         h.fin,
		RST:         h.rst,
		FirstSeen:   h.firstSeen,
		LastSeen:    h.lastSeen,
	}
}

// Reset clears all accumulated state.
func (r *StreamReassembler) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.halves = make(map[string]*halfStream)
	r.order = nil
	r.pending = nil
	r.dropped = 0
}

// takePending returns and clears streams assembled on eviction. Caller holds mu.
func (r *StreamReassembler) takePending() []*ReassembledStream {
	p := r.pending
	r.pending = nil
	return p
}

// TakeEvicted returns and clears streams kept on eviction (KeepEvicted),
// without flushing any live stream.
func (r *StreamReassembler) TakeEvicted() []*ReassembledStream {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.takePending()
}

// Dropped reports how many evicted half-streams with payload were discarded:
// all of them without KeepEvicted, or those that overflowed the pending
// buffer with it.
func (r *StreamReassembler) Dropped() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}

// FlushReady assembles and removes any half-stream that has closed (FIN/RST),
// reached flushBytes of buffered payload, or been idle for at least
// idleTimeout seconds relative to now. Designed for bounded-memory live capture.
func (r *StreamReassembler) FlushReady(now float64, idleTimeout float64, flushBytes int) []*ReassembledStream {
	r.mu.Lock()
	defer r.mu.Unlock()

	flushed := r.takePending()
	kept := r.order[:0]
	for _, key := range r.order {
		h := r.halves[key]
		if h == nil {
			continue
		}
		ready := h.fin || h.rst ||
			(flushBytes > 0 && h.bytes >= flushBytes) ||
			(idleTimeout > 0 && now > 0 && h.lastSeen > 0 && now-h.lastSeen >= idleTimeout)
		if !ready {
			kept = append(kept, key)
			continue
		}
		delete(r.halves, key)
		if rs := h.assemble(); rs != nil {
			flushed = append(flushed, rs)
		}
	}
	r.order = kept
	return flushed
}

// FlushIdle assembles and removes every half-stream whose last segment is at
// least idleTimeout seconds older than now. Unlike FlushReady it does not flush
// on FIN/RST, so retransmissions that arrive just after a close are still
// merged into the same stream instead of being reported a second time.
// Designed for bounded-memory offline analysis of large captures.
func (r *StreamReassembler) FlushIdle(now float64, idleTimeout float64) []*ReassembledStream {
	if idleTimeout <= 0 || now <= 0 {
		return nil
	}
	return r.flushWhere(func(h *halfStream) bool {
		return h.lastSeen > 0 && now-h.lastSeen >= idleTimeout
	})
}

// flushWhere assembles and removes every half-stream for which ready
// returns true, preserving first-seen order.
func (r *StreamReassembler) flushWhere(ready func(h *halfStream) bool) []*ReassembledStream {
	r.mu.Lock()
	defer r.mu.Unlock()

	flushed := r.takePending()
	kept := r.order[:0]
	for _, key := range r.order {
		h := r.halves[key]
		if h == nil {
			continue
		}
		if !ready(h) {
			kept = append(kept, key)
			continue
		}
		delete(r.halves, key)
		if rs := h.assemble(); rs != nil {
			flushed = append(flushed, rs)
		}
	}
	r.order = kept
	return flushed
}

// Len reports how many half-streams are currently buffered.
func (r *StreamReassembler) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.halves)
}

// FlushAll assembles and removes all currently buffered half-streams.
func (r *StreamReassembler) FlushAll() []*ReassembledStream {
	r.mu.Lock()
	defer r.mu.Unlock()

	flushed := r.takePending()
	for _, key := range r.order {
		if h := r.halves[key]; h != nil {
			if rs := h.assemble(); rs != nil {
				flushed = append(flushed, rs)
			}
		}
	}
	r.halves = make(map[string]*halfStream)
	r.order = nil
	return flushed
}
