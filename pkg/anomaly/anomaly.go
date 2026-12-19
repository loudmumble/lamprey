// Package anomaly provides statistical anomaly detection for network traffic.
// It tracks per-flow and aggregate traffic statistics, detecting deviations
// from established baselines using configurable threshold methods.
package anomaly

import (
	"fmt"
	"math"
	"strconv"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// AnomalyType represents types of detected anomalies.
type AnomalyType string

const (
	TypeVolumeSpike     AnomalyType = "volume_spike"
	TypePortScan        AnomalyType = "port_scan"
	TypeNewConnection   AnomalyType = "new_connection"
	TypeUnusualPort     AnomalyType = "unusual_port"
	TypePayloadSize     AnomalyType = "payload_size"
	TypeTimingAnomaly   AnomalyType = "timing_anomaly"
	TypeProtocolAnomaly AnomalyType = "protocol_anomaly"
	TypeARPSpoof        AnomalyType = "arp_spoof"
	TypeICMPSweep       AnomalyType = "icmp_sweep"
	TypeBeacon          AnomalyType = "c2_beacon"
)

// TrafficBaseline tracks running statistics for a traffic metric using
// Welford's numerically stable online algorithm.
type TrafficBaseline struct {
	Count  int
	Total  float64
	SumSq  float64
	MinVal float64
	MaxVal float64
	mean   float64
	m2     float64
}

// NewTrafficBaseline creates a new baseline with infinity min/max.
func NewTrafficBaseline() *TrafficBaseline {
	return &TrafficBaseline{
		MinVal: math.Inf(1),
		MaxVal: math.Inf(-1),
	}
}

// Update adds a new observation to the baseline.
func (b *TrafficBaseline) Update(value float64) {
	b.Count++
	b.Total += value
	b.SumSq += value * value
	delta := value - b.mean
	b.mean += delta / float64(b.Count)
	delta2 := value - b.mean
	b.m2 += delta * delta2
	if value < b.MinVal {
		b.MinVal = value
	}
	if value > b.MaxVal {
		b.MaxVal = value
	}
}

// Mean returns the arithmetic mean.
func (b *TrafficBaseline) Mean() float64 {
	if b.Count == 0 {
		return 0.0
	}
	return b.mean
}

// Variance returns the population variance.
func (b *TrafficBaseline) Variance() float64 {
	if b.Count < 2 {
		return 0.0
	}
	v := b.m2 / float64(b.Count)
	if v < 0 {
		return 0.0
	}
	return v
}

// Stddev returns the population standard deviation.
func (b *TrafficBaseline) Stddev() float64 {
	v := b.Variance()
	if v <= 0 {
		return 0.0
	}
	return math.Sqrt(v)
}

// IsAnomalous checks if a value deviates beyond threshold standard deviations.
func (b *TrafficBaseline) IsAnomalous(value float64, threshold float64) bool {
	if b.Count < 5 {
		return false
	}
	return math.Abs(value-b.Mean()) > (threshold * b.Stddev())
}

// Anomaly represents a detected traffic anomaly.
type Anomaly struct {
	AnomalyType AnomalyType            `json:"type"`
	Description string                 `json:"description"`
	Score       float64                `json:"score"`
	FlowKey     string                 `json:"flow,omitempty"`
	SrcIP       string                 `json:"src_ip,omitempty"`
	DstIP       string                 `json:"dst_ip,omitempty"`
	Timestamp   float64                `json:"timestamp,omitempty"`
	Details     map[string]interface{} `json:"details,omitempty"`
}

// SeverityForScore maps an anomaly score to a finding severity. Scores are
// shared with the live alert pipeline so offline reports, --fail-on gates,
// SARIF levels, and SIEM alerts agree.
func SeverityForScore(score float64) string {
	switch {
	case score >= 0.8:
		return "high"
	case score >= 0.5:
		return "medium"
	default:
		return "low"
	}
}

// Severity returns the finding severity for this anomaly.
//
// New connections, non-standard ports and per-flow statistical deviations
// (packet size, volume, timing) are context for an analyst, not evidence of an
// attack: a normal file download or SSH session trips them routinely. They are
// reported as "info" so they stay visible without driving --fail-on gates,
// SARIF warnings or SIEM alerts. Behavioural detections (port scan, ARP
// spoofing, ICMP sweep, beaconing) keep their score-based severity.
func (a *Anomaly) Severity() string {
	switch a.AnomalyType {
	case TypeNewConnection, TypeUnusualPort, TypePayloadSize, TypeVolumeSpike, TypeTimingAnomaly:
		return "info"
	}
	return SeverityForScore(a.Score)
}

// Summary returns a structured summary of the anomaly.
func (a *Anomaly) Summary() map[string]interface{} {
	return map[string]interface{}{
		"type":        string(a.AnomalyType),
		"severity":    a.Severity(),
		"description": a.Description,
		"score":       math.Round(a.Score*1000) / 1000,
		"flow":        a.FlowKey,
		"src_ip":      a.SrcIP,
		"dst_ip":      a.DstIP,
	}
}

// FlowKey generates a flow identifier from a packet, including the transport
// protocol so TCP and UDP flows on the same 4-tuple do not collide.
func FlowKey(packet *capture.ParsedPacket) string {
	if packet.IP == nil {
		return ""
	}
	srcPort, dstPort, ok := packet.L4Ports()
	if !ok {
		return ""
	}
	proto := "tcp"
	if packet.UDP != nil {
		proto = "udp"
	}
	return fmt.Sprintf("%s/%s:%d->%s:%d", proto, packet.IP.SrcIP, srcPort, packet.IP.DstIP, dstPort)
}

// CommonPorts are expected ports; ports outside this set are "unusual".
var CommonPorts = map[int]bool{
	20: true, 21: true, 22: true, 23: true, 25: true, 53: true,
	80: true, 110: true, 143: true, 443: true, 465: true, 587: true,
	993: true, 995: true, 3306: true, 5432: true, 6379: true,
	8080: true, 8443: true, 27017: true,
}

const (
	DefaultMaxAnomalies    = 100_000
	DefaultMaxTrackedFlows = 20_000
)

// AnomalyDetector detects statistical anomalies in network traffic flows.
type AnomalyDetector struct {
	Threshold       float64
	MaxAnomalies    int
	MaxTrackedFlows int
	Anomalies       []*Anomaly
	sizeBaselines   map[string]*TrafficBaseline
	volumeBaselines map[string]*TrafficBaseline
	timingBaselines map[string]*TrafficBaseline
	lastTimestamp   map[string]float64
	seenPorts       map[string]map[int]bool
	portScanAlerted map[string]bool
	knownFlows      map[string]bool
	unusualAlerted  map[string]bool // flows already flagged for an unusual port
	flowOrder       []string
	ipToMAC         map[string]string          // ARP: IP -> last-seen MAC
	icmpTargets     map[string]map[string]bool // ICMP echo: src -> set of dst IPs
	beacons         *beaconTracker
	// listeners holds the server->client direction of TCP connections whose
	// SYN-ACK was seen, keyed by the exact 4-tuple, so replies from services
	// on high ports (8080, 8443, ...) are not mistaken for clients probing
	// ephemeral ports. Scoped per connection: the same endpoint opening new
	// connections (e.g. scanning) is still counted, and UDP never matches.
	listeners map[string]bool
	mu        sync.Mutex
}

// NewAnomalyDetector creates a new detector with the given threshold.
func NewAnomalyDetector(threshold float64) *AnomalyDetector {
	return &AnomalyDetector{
		Threshold:       threshold,
		MaxAnomalies:    DefaultMaxAnomalies,
		MaxTrackedFlows: DefaultMaxTrackedFlows,
		sizeBaselines:   make(map[string]*TrafficBaseline),
		volumeBaselines: make(map[string]*TrafficBaseline),
		timingBaselines: make(map[string]*TrafficBaseline),
		lastTimestamp:   make(map[string]float64),
		seenPorts:       make(map[string]map[int]bool),
		portScanAlerted: make(map[string]bool),
		knownFlows:      make(map[string]bool),
		unusualAlerted:  make(map[string]bool),
		ipToMAC:         make(map[string]string),
		icmpTargets:     make(map[string]map[string]bool),
		beacons:         newBeaconTracker(DefaultMaxTrackedFlows),
		listeners:       make(map[string]bool),
	}
}

// noteListener records the server->client direction of a TCP connection
// from its SYN-ACK. Caller holds d.mu.
func (d *AnomalyDetector) noteListener(packet *capture.ParsedPacket) {
	if packet.TCP == nil || packet.IP == nil || !packet.TCP.IsSynAck() {
		return
	}
	if d.listeners == nil {
		d.listeners = make(map[string]bool)
	}
	if len(d.listeners) >= DefaultMaxTrackedFlows {
		for k := range d.listeners {
			delete(d.listeners, k)
			break
		}
	}
	d.listeners[serverDirKey(packet.IP.SrcIP, packet.TCP.SrcPort, packet.IP.DstIP, packet.TCP.DstPort)] = true
}

func serverDirKey(srcIP string, srcPort int, dstIP string, dstPort int) string {
	return srcIP + "|" + strconv.Itoa(srcPort) + ">" + dstIP + "|" + strconv.Itoa(dstPort)
}

// isServerReply reports whether packet travels from a service back to its
// client: a SYN-ACK, a TCP packet on a connection whose SYN-ACK came from
// this side, or (when the handshake was not captured) a well-known port
// talking to an ephemeral one. Caller holds d.mu.
func (d *AnomalyDetector) isServerReply(packet *capture.ParsedPacket, srcPort, dstPort int) bool {
	if packet.TCP != nil && packet.TCP.IsSynAck() {
		return true
	}
	if packet.TCP != nil && packet.IP != nil && d.listeners[serverDirKey(packet.IP.SrcIP, srcPort, packet.IP.DstIP, dstPort)] {
		return true
	}
	return srcPort <= 1024 && dstPort > 1024
}

func (d *AnomalyDetector) appendAnomaliesLocked(results []*Anomaly) {
	if len(results) == 0 {
		return
	}
	maxA := d.MaxAnomalies
	if maxA <= 0 {
		maxA = DefaultMaxAnomalies
	}
	d.Anomalies = append(d.Anomalies, results...)
	if len(d.Anomalies) > maxA {
		d.Anomalies = d.Anomalies[len(d.Anomalies)-maxA:]
	}
}

func (d *AnomalyDetector) evictOldestFlowLocked() {
	maxF := d.MaxTrackedFlows
	if maxF <= 0 {
		maxF = DefaultMaxTrackedFlows
	}
	for len(d.knownFlows) >= maxF && len(d.flowOrder) > 0 {
		oldest := d.flowOrder[0]
		d.flowOrder = d.flowOrder[1:]
		delete(d.knownFlows, oldest)
		delete(d.unusualAlerted, oldest)
		delete(d.sizeBaselines, oldest)
		delete(d.volumeBaselines, oldest)
		delete(d.timingBaselines, oldest)
		delete(d.lastTimestamp, oldest)
	}
}

// GetAnomalies returns a thread-safe snapshot of accumulated anomalies.
func (d *AnomalyDetector) GetAnomalies() []*Anomaly {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]*Anomaly, len(d.Anomalies))
	copy(out, d.Anomalies)
	return out
}

// Analyze processes a single packet for anomalies.
func (d *AnomalyDetector) Analyze(packet *capture.ParsedPacket) []*Anomaly {
	d.mu.Lock()
	defer d.mu.Unlock()

	var results []*Anomaly
	d.noteListener(packet)

	// ARP spoofing: an IP suddenly mapping to a different MAC.
	if packet.ARP != nil {
		ip, mac := packet.ARP.SenderIP, packet.ARP.SenderMAC
		if ip != "" && mac != "" && mac != "00:00:00:00:00:00" {
			if prev, ok := d.ipToMAC[ip]; ok && prev != mac {
				results = append(results, &Anomaly{
					AnomalyType: TypeARPSpoof,
					Description: fmt.Sprintf("ARP conflict: %s moved from %s to %s", ip, prev, mac),
					Score:       0.9,
					SrcIP:       ip,
					Timestamp:   packet.Timestamp,
					Details:     map[string]interface{}{"ip": ip, "old_mac": prev, "new_mac": mac},
				})
			}
			d.ipToMAC[ip] = mac
		}
		d.appendAnomaliesLocked(results)
		return results
	}

	// ICMP echo sweep: one source pinging many distinct destinations.
	if packet.ICMP != nil && packet.ICMP.Type == 8 && packet.IP != nil { // type 8 = echo request
		src := packet.IP.SrcIP
		if _, ok := d.icmpTargets[src]; !ok {
			d.icmpTargets[src] = make(map[string]bool)
		}
		d.icmpTargets[src][packet.IP.DstIP] = true
		if len(d.icmpTargets[src]) == 15 { // emit once when crossing the threshold
			results = append(results, &Anomaly{
				AnomalyType: TypeICMPSweep,
				Description: fmt.Sprintf("Possible ICMP sweep from %s: %d distinct targets", src, len(d.icmpTargets[src])),
				Score:       0.7,
				SrcIP:       src,
				Timestamp:   packet.Timestamp,
				Details:     map[string]interface{}{"target_count": len(d.icmpTargets[src])},
			})
		}
		d.appendAnomaliesLocked(results)
		return results
	}

	fk := FlowKey(packet)
	if fk == "" {
		return results
	}

	// New connection detection
	if !d.knownFlows[fk] {
		d.evictOldestFlowLocked()
		d.knownFlows[fk] = true
		d.flowOrder = append(d.flowOrder, fk)
		srcIP := ""
		dstIP := ""
		if packet.IP != nil {
			srcIP = packet.IP.SrcIP
			dstIP = packet.IP.DstIP
		}
		results = append(results, &Anomaly{
			AnomalyType: TypeNewConnection,
			Description: fmt.Sprintf("New flow observed: %s", fk),
			Score:       0.2,
			FlowKey:     fk,
			SrcIP:       srcIP,
			DstIP:       dstIP,
			Timestamp:   packet.Timestamp,
		})
	}

	// Unusual port detection (skip server replies from well-known ports to ephemeral client ports)
	if srcPort, dstPort, ok := packet.L4Ports(); ok {
		isServerReply := d.isServerReply(packet, srcPort, dstPort)
		if !isServerReply && !CommonPorts[dstPort] && dstPort > 1024 && !d.unusualAlerted[fk] {
			d.unusualAlerted[fk] = true // once per flow, not once per packet
			srcIP := ""
			dstIP := ""
			if packet.IP != nil {
				srcIP = packet.IP.SrcIP
				dstIP = packet.IP.DstIP
			}
			results = append(results, &Anomaly{
				AnomalyType: TypeUnusualPort,
				Description: fmt.Sprintf("Unusual destination port: %d", dstPort),
				Score:       0.4,
				FlowKey:     fk,
				SrcIP:       srcIP,
				DstIP:       dstIP,
				Timestamp:   packet.Timestamp,
				Details:     map[string]interface{}{"port": dstPort},
			})
		}
	}

	// Volume spike detection (raw packet wire bytes per flow)
	if len(packet.RawData) > 0 {
		rawSize := float64(len(packet.RawData))
		volBL, ok := d.volumeBaselines[fk]
		if !ok {
			volBL = NewTrafficBaseline()
			d.volumeBaselines[fk] = volBL
		}
		if volBL.IsAnomalous(rawSize, d.Threshold) && rawSize > volBL.Mean()*3 && rawSize >= 1024 {
			deviation := math.Abs(rawSize-volBL.Mean()) / math.Max(volBL.Stddev(), 0.001)
			score := math.Min(1.0, deviation/5.0)
			srcIP, dstIP := "", ""
			if packet.IP != nil {
				srcIP, dstIP = packet.IP.SrcIP, packet.IP.DstIP
			}
			results = append(results, &Anomaly{
				AnomalyType: TypeVolumeSpike,
				Description: fmt.Sprintf("Volume spike in %s: %.0f bytes (mean=%.0f)", fk, rawSize, volBL.Mean()),
				Score:       score,
				FlowKey:     fk,
				SrcIP:       srcIP,
				DstIP:       dstIP,
				Timestamp:   packet.Timestamp,
				Details:     map[string]interface{}{"bytes": rawSize, "mean": volBL.Mean()},
			})
		}
		volBL.Update(rawSize)
	}

	// Payload size anomaly
	pktSize := 0.0
	if len(packet.Payload) > 0 {
		pktSize = float64(len(packet.Payload))
	}
	baseline, ok := d.sizeBaselines[fk]
	if !ok {
		baseline = NewTrafficBaseline()
		d.sizeBaselines[fk] = baseline
	}
	if baseline.IsAnomalous(pktSize, d.Threshold) {
		deviation := math.Abs(pktSize-baseline.Mean()) / math.Max(baseline.Stddev(), 0.001)
		score := math.Min(1.0, deviation/5.0)
		srcIP := ""
		dstIP := ""
		if packet.IP != nil {
			srcIP = packet.IP.SrcIP
			dstIP = packet.IP.DstIP
		}
		results = append(results, &Anomaly{
			AnomalyType: TypePayloadSize,
			Description: fmt.Sprintf("Payload size anomaly in %s: %.0f bytes (mean=%.0f, stddev=%.0f)", fk, pktSize, baseline.Mean(), baseline.Stddev()),
			Score:       score,
			FlowKey:     fk,
			SrcIP:       srcIP,
			DstIP:       dstIP,
			Timestamp:   packet.Timestamp,
			Details:     map[string]interface{}{"size": pktSize, "mean": baseline.Mean(), "stddev": baseline.Stddev()},
		})
	}
	baseline.Update(pktSize)

	// Timing anomaly
	if lastTS, exists := d.lastTimestamp[fk]; exists {
		delta := packet.Timestamp - lastTS
		if delta >= 0 {
			timingBL, ok := d.timingBaselines[fk]
			if !ok {
				timingBL = NewTrafficBaseline()
				d.timingBaselines[fk] = timingBL
			}
			if timingBL.IsAnomalous(delta, d.Threshold) {
				deviation := math.Abs(delta-timingBL.Mean()) / math.Max(timingBL.Stddev(), 0.001)
				score := math.Min(1.0, deviation/5.0)
				results = append(results, &Anomaly{
					AnomalyType: TypeTimingAnomaly,
					Description: fmt.Sprintf("Timing anomaly in %s: delta=%.4fs (mean=%.4fs)", fk, delta, timingBL.Mean()),
					Score:       score,
					FlowKey:     fk,
					Timestamp:   packet.Timestamp,
					Details:     map[string]interface{}{"delta": delta, "mean": timingBL.Mean()},
				})
			}
			timingBL.Update(delta)
		}
	}
	d.lastTimestamp[fk] = packet.Timestamp

	// Port scan detection (skip server replies; emit once per source crossing >20 ports)
	if srcPort, dstPort, ok := packet.L4Ports(); ok && packet.IP != nil {
		isServerReply := d.isServerReply(packet, srcPort, dstPort)
		if !isServerReply {
			srcKey := packet.IP.SrcIP
			if _, ok := d.seenPorts[srcKey]; !ok {
				if len(d.seenPorts) >= DefaultMaxTrackedFlows {
					// Bound tracked sources under spoofed-IP floods
					for k := range d.seenPorts {
						delete(d.seenPorts, k)
						delete(d.portScanAlerted, k)
						break
					}
				}
				d.seenPorts[srcKey] = make(map[int]bool)
			}
			if len(d.seenPorts[srcKey]) <= 1024 {
				d.seenPorts[srcKey][dstPort] = true
			}
			if len(d.seenPorts[srcKey]) > 20 && !d.portScanAlerted[srcKey] {
				d.portScanAlerted[srcKey] = true
				results = append(results, &Anomaly{
					AnomalyType: TypePortScan,
					Description: fmt.Sprintf("Possible port scan from %s: %d unique ports", srcKey, len(d.seenPorts[srcKey])),
					Score:       0.8,
					SrcIP:       srcKey,
					Timestamp:   packet.Timestamp,
					Details:     map[string]interface{}{"port_count": len(d.seenPorts[srcKey])},
				})
			}
		}
	}

	// C2 beaconing / periodicity check on client-initiated flows.
	if _, dstPort, ok := packet.L4Ports(); ok && packet.IP != nil && d.beacons != nil {
		if ba := d.beacons.observe(packet.IP.SrcIP, packet.IP.DstIP, dstPort, packet.Timestamp); ba != nil {
			results = append(results, ba)
		}
	}

	d.appendAnomaliesLocked(results)
	return results
}

// AnalyzeMany analyzes a batch of packets.
func (d *AnomalyDetector) AnalyzeMany(packets []*capture.ParsedPacket) []*Anomaly {
	var all []*Anomaly
	for _, pkt := range packets {
		all = append(all, d.Analyze(pkt)...)
	}
	return all
}

// GetBaselines returns baseline statistics for all flows.
func (d *AnomalyDetector) GetBaselines() map[string]map[string]interface{} {
	d.mu.Lock()
	defer d.mu.Unlock()

	result := make(map[string]map[string]interface{})
	for fk, bl := range d.sizeBaselines {
		result[fk] = map[string]interface{}{
			"count":       bl.Count,
			"mean_size":   math.Round(bl.Mean()*100) / 100,
			"stddev_size": math.Round(bl.Stddev()*100) / 100,
		}
	}
	return result
}

// Reset clears all baselines and state.
func (d *AnomalyDetector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.sizeBaselines = make(map[string]*TrafficBaseline)
	d.volumeBaselines = make(map[string]*TrafficBaseline)
	d.timingBaselines = make(map[string]*TrafficBaseline)
	d.lastTimestamp = make(map[string]float64)
	d.seenPorts = make(map[string]map[int]bool)
	d.portScanAlerted = make(map[string]bool)
	d.knownFlows = make(map[string]bool)
	d.unusualAlerted = make(map[string]bool)
	d.flowOrder = nil
	d.ipToMAC = make(map[string]string)
	d.icmpTargets = make(map[string]map[string]bool)
	d.listeners = make(map[string]bool)
	if d.beacons != nil {
		d.beacons.reset()
	}
	d.Anomalies = nil
}
