package anomaly

import (
	"fmt"
	"math"
)

const (
	beaconWindowSize = 32
	beaconMinSamples = 8
	beaconMinPeriod  = 1.0  // seconds — ignore sub-second bulk transfers
	beaconMaxCV      = 0.15 // coefficient of variation (stddev / mean) threshold
)

// beaconTracker tracks inter-arrival deltas per (src, dst, dstPort) flow to
// detect periodic C2 beaconing even over encrypted channels (e.g. TLS 1.3).
type beaconTracker struct {
	lastTS  map[string]float64
	deltas  map[string][]float64
	alerted map[string]bool
	order   []string
	maxKeys int
}

func newBeaconTracker(maxKeys int) *beaconTracker {
	if maxKeys <= 0 {
		maxKeys = DefaultMaxTrackedFlows
	}
	return &beaconTracker{
		lastTS:  make(map[string]float64),
		deltas:  make(map[string][]float64),
		alerted: make(map[string]bool),
		maxKeys: maxKeys,
	}
}

func (bt *beaconTracker) reset() {
	bt.lastTS = make(map[string]float64)
	bt.deltas = make(map[string][]float64)
	bt.alerted = make(map[string]bool)
	bt.order = nil
}

// periodicInfraPorts are services that poll on a fixed schedule by design
// (DNS resolvers, NTP, DHCP renewals, NetBIOS/mDNS/SSDP/LLMNR announcements).
// Flagging them as C2 beacons is a guaranteed false positive; DNS-based C2 is
// covered by the DNS tunneling/DGA detectors instead.
var periodicInfraPorts = map[int]bool{53: true, 67: true, 68: true, 123: true, 137: true, 138: true, 1900: true, 5353: true, 5355: true}

// observe records a packet timestamp for (srcIP, dstIP, dstPort) and returns a
// TypeBeacon anomaly once when the flow exhibits regular periodic beaconing.
func (bt *beaconTracker) observe(srcIP, dstIP string, dstPort int, ts float64) *Anomaly {
	if srcIP == "" || dstIP == "" || ts <= 0 || periodicInfraPorts[dstPort] {
		return nil
	}
	key := fmt.Sprintf("%s->%s:%d", srcIP, dstIP, dstPort)
	prev, exists := bt.lastTS[key]
	if !exists {
		if len(bt.lastTS) >= bt.maxKeys && len(bt.order) > 0 {
			oldest := bt.order[0]
			bt.order = bt.order[1:]
			delete(bt.lastTS, oldest)
			delete(bt.deltas, oldest)
			delete(bt.alerted, oldest)
		}
		bt.lastTS[key] = ts
		bt.order = append(bt.order, key)
		return nil
	}
	delta := ts - prev
	bt.lastTS[key] = ts
	if delta < beaconMinPeriod || bt.alerted[key] {
		return nil
	}
	ring := append(bt.deltas[key], delta)
	if len(ring) > beaconWindowSize {
		ring = ring[len(ring)-beaconWindowSize:]
	}
	bt.deltas[key] = ring

	if len(ring) < beaconMinSamples {
		return nil
	}
	mean, stddev := meanStddev(ring)
	if mean < beaconMinPeriod {
		return nil
	}
	cv := stddev / mean
	if cv < beaconMaxCV {
		bt.alerted[key] = true
		score := math.Min(1.0, 0.75+(beaconMaxCV-cv)*1.5)
		return &Anomaly{
			AnomalyType: TypeBeacon,
			Description: fmt.Sprintf("Periodic C2 beacon suspected on %s: period=%.2fs (jitter CV=%.3f, n=%d)", key, mean, cv, len(ring)),
			Score:       score,
			FlowKey:     key,
			SrcIP:       srcIP,
			DstIP:       dstIP,
			Timestamp:   ts,
			Details: map[string]interface{}{
				"period_sec": math.Round(mean*100) / 100,
				"jitter_cv":  math.Round(cv*1000) / 1000,
				"samples":    len(ring),
				"dst_port":   dstPort,
			},
		}
	}
	return nil
}

func meanStddev(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	var sq float64
	for _, x := range xs {
		d := x - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(xs)))
}
