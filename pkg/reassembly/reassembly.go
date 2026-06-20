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

	"github.com/loudmumble/lamprey/pkg/capture"
)

// DefaultMaxStreamBytes bounds how many payload bytes are buffered per half
// stream, protecting against unbounded memory growth on long-lived flows.
const DefaultMaxStreamBytes = 8 << 20 // 8 MiB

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
	MaxStreamBytes int
	halves         map[string]*halfStream
	order          []string // preserve first-seen order for deterministic output
}

// New creates a StreamReassembler with default limits.
func New() *StreamReassembler {
	return &StreamReassembler{
		MaxStreamBytes: DefaultMaxStreamBytes,
		halves:         make(map[string]*halfStream),
	}
}

// AddPacket feeds a parsed packet into the reassembler. Non-TCP packets are
// ignored.
func (r *StreamReassembler) AddPacket(p *capture.ParsedPacket) {
	if p == nil || p.IP == nil || p.TCP == nil {
		return
	}
	key := fmt.Sprintf("%s:%d>%s:%d", p.IP.SrcIP, p.TCP.SrcPort, p.IP.DstIP, p.TCP.DstPort)
	h := r.halves[key]
	if h == nil {
		h = &halfStream{
			srcIP: p.IP.SrcIP, dstIP: p.IP.DstIP,
			srcPort: p.TCP.SrcPort, dstPort: p.TCP.DstPort,
		}
		r.halves[key] = h
		r.order = append(r.order, key)
	}

	if p.TCP.Flags&capture.TCPSyn != 0 && p.TCP.Flags&capture.TCPAck == 0 {
		h.isn = p.TCP.SeqNum
		h.haveISN = true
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
	var out []*ReassembledStream
	for _, key := range r.order {
		h := r.halves[key]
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
	sort.SliceStable(segs, func(i, j int) bool { return segs[i].seq < segs[j].seq })

	base := segs[0].seq
	if h.haveISN {
		base = h.isn + 1 // data begins one octet past the SYN
	}

	var buf []byte
	nextOff := 0
	hasGaps := false
	for _, s := range segs {
		off := int(s.seq - base) // wrap-aware uint32 subtraction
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
	r.halves = make(map[string]*halfStream)
	r.order = nil
}
