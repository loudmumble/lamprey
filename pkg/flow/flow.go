// Package flow performs bidirectional conversation accounting: it groups packets
// into flows keyed by the canonical 5-tuple and tracks per-direction packet and
// byte counts, duration, and observed TCP flags. This is the data model that
// upgrades host "peers" from a presence set to volumetric conversations.
package flow

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// DefaultMaxFlows bounds tracked flows to prevent unbounded memory growth.
const DefaultMaxFlows = 50_000

// Flow is one bidirectional conversation. The initiator (first packet seen) is
// recorded as Src; "Tx" counts initiator->responder, "Rx" the reverse.
type Flow struct {
	Proto     string          `json:"proto"`
	SrcIP     string          `json:"src_ip"`
	SrcPort   int             `json:"src_port"`
	DstIP     string          `json:"dst_ip"`
	DstPort   int             `json:"dst_port"`
	TxPackets int             `json:"tx_packets"`
	RxPackets int             `json:"rx_packets"`
	TxBytes   int             `json:"tx_bytes"`
	RxBytes   int             `json:"rx_bytes"`
	FirstSeen float64         `json:"first_seen"`
	LastSeen  float64         `json:"last_seen"`
	Flags     map[string]bool `json:"-"`
}

// Duration returns the flow duration in seconds.
func (f *Flow) Duration() float64 { return f.LastSeen - f.FirstSeen }

// Packets returns total packets in both directions.
func (f *Flow) Packets() int { return f.TxPackets + f.RxPackets }

// Bytes returns total bytes in both directions.
func (f *Flow) Bytes() int { return f.TxBytes + f.RxBytes }

// Summary implements the reporter SummaryItem interface.
func (f *Flow) Summary() map[string]interface{} {
	flags := make([]string, 0, len(f.Flags))
	for k := range f.Flags {
		flags = append(flags, k)
	}
	sort.Strings(flags)
	return map[string]interface{}{
		"proto":     f.Proto,
		"src":       net.JoinHostPort(f.SrcIP, strconv.Itoa(f.SrcPort)),
		"dst":       net.JoinHostPort(f.DstIP, strconv.Itoa(f.DstPort)),
		"packets":   f.Packets(),
		"bytes":     f.Bytes(),
		"tx_bytes":  f.TxBytes,
		"rx_bytes":  f.RxBytes,
		"duration":  f.Duration(),
		"tcp_flags": flags,
	}
}

// Tracker accumulates flows.
type Tracker struct {
	mu       sync.Mutex
	MaxFlows int
	flows    map[string]*Flow
	order    []string
}

// NewTracker creates a flow tracker.
func NewTracker() *Tracker {
	return &Tracker{
		MaxFlows: DefaultMaxFlows,
		flows:    make(map[string]*Flow),
	}
}

func proto(p *capture.ParsedPacket) string {
	if p.TCP != nil {
		return "tcp"
	}
	if p.UDP != nil {
		return "udp"
	}
	if p.IP != nil {
		return p.IP.ProtocolName()
	}
	return "other"
}

// canonicalKey returns a direction-independent key and whether (aIP,aPort) is
// the canonical "low" endpoint.
func canonicalKey(pr, aIP string, aPort int, bIP string, bPort int) (string, bool) {
	aLow := aIP < bIP || (aIP == bIP && aPort <= bPort)
	if aLow {
		return fmt.Sprintf("%s|%s:%d|%s:%d", pr, aIP, aPort, bIP, bPort), true
	}
	return fmt.Sprintf("%s|%s:%d|%s:%d", pr, bIP, bPort, aIP, aPort), false
}

// Add incorporates a packet into its flow.
func (t *Tracker) Add(p *capture.ParsedPacket) {
	if p.IP == nil {
		return
	}
	sp, dp, _ := p.L4Ports()
	pr := proto(p)
	key, _ := canonicalKey(pr, p.IP.SrcIP, sp, p.IP.DstIP, dp)

	t.mu.Lock()
	defer t.mu.Unlock()

	f := t.flows[key]
	if f == nil {
		maxF := t.MaxFlows
		if maxF <= 0 {
			maxF = DefaultMaxFlows
		}
		if len(t.flows) >= maxF && len(t.order) > 0 {
			oldest := t.order[0]
			t.order = t.order[1:]
			delete(t.flows, oldest)
		}
		f = &Flow{
			Proto: pr, SrcIP: p.IP.SrcIP, SrcPort: sp,
			DstIP: p.IP.DstIP, DstPort: dp,
			FirstSeen: p.Timestamp, LastSeen: p.Timestamp,
			Flags: make(map[string]bool),
		}
		t.flows[key] = f
		t.order = append(t.order, key)
	}

	nbytes := len(p.RawData)
	forward := p.IP.SrcIP == f.SrcIP && sp == f.SrcPort
	if forward {
		f.TxPackets++
		f.TxBytes += nbytes
	} else {
		f.RxPackets++
		f.RxBytes += nbytes
	}
	if p.Timestamp < f.FirstSeen {
		f.FirstSeen = p.Timestamp
	}
	if p.Timestamp > f.LastSeen {
		f.LastSeen = p.Timestamp
	}
	if p.TCP != nil {
		for _, name := range p.TCP.FlagNames() {
			f.Flags[name] = true
		}
	}
}

// AddMany incorporates a batch.
func (t *Tracker) AddMany(packets []*capture.ParsedPacket) {
	for _, p := range packets {
		t.Add(p)
	}
}

// Flows returns all flows in first-seen order.
func (t *Tracker) Flows() []*Flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Flow, 0, len(t.flows))
	for _, k := range t.order {
		if f, ok := t.flows[k]; ok {
			out = append(out, f)
		}
	}
	return out
}

// Reset clears all accumulated flow state.
func (t *Tracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flows = make(map[string]*Flow)
	t.order = nil
}
