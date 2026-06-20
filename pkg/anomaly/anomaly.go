// Package anomaly provides statistical anomaly detection for network traffic.
// It tracks per-flow and aggregate traffic statistics, detecting deviations
// from established baselines using configurable threshold methods.
package anomaly

import (
	"fmt"
	"math"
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
)

// TrafficBaseline tracks running statistics for a traffic metric.
type TrafficBaseline struct {
	Count  int
	Total  float64
	SumSq  float64
	MinVal float64
	MaxVal float64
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
	return b.Total / float64(b.Count)
}

// Variance returns the population variance.
func (b *TrafficBaseline) Variance() float64 {
	if b.Count < 2 {
		return 0.0
	}
	mean := b.Mean()
	return (b.SumSq / float64(b.Count)) - (mean * mean)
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

// Summary returns a structured summary of the anomaly.
func (a *Anomaly) Summary() map[string]interface{} {
	return map[string]interface{}{
		"type":        string(a.AnomalyType),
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

// AnomalyDetector detects statistical anomalies in network traffic flows.
type AnomalyDetector struct {
	Threshold       float64
	Anomalies       []*Anomaly
	sizeBaselines   map[string]*TrafficBaseline
	timingBaselines map[string]*TrafficBaseline
	lastTimestamp   map[string]float64
	seenPorts       map[string]map[int]bool
	knownFlows      map[string]bool
	ipToMAC         map[string]string         // ARP: IP -> last-seen MAC
	icmpTargets     map[string]map[string]bool // ICMP echo: src -> set of dst IPs
	mu              sync.Mutex
}

// NewAnomalyDetector creates a new detector with the given threshold.
func NewAnomalyDetector(threshold float64) *AnomalyDetector {
	return &AnomalyDetector{
		Threshold:       threshold,
		sizeBaselines:   make(map[string]*TrafficBaseline),
		timingBaselines: make(map[string]*TrafficBaseline),
		lastTimestamp:   make(map[string]float64),
		seenPorts:       make(map[string]map[int]bool),
		knownFlows:      make(map[string]bool),
		ipToMAC:         make(map[string]string),
		icmpTargets:     make(map[string]map[string]bool),
	}
}

// Analyze processes a single packet for anomalies.
func (d *AnomalyDetector) Analyze(packet *capture.ParsedPacket) []*Anomaly {
	d.mu.Lock()
	defer d.mu.Unlock()

	var results []*Anomaly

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
		d.Anomalies = append(d.Anomalies, results...)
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
		d.Anomalies = append(d.Anomalies, results...)
		return results
	}

	fk := FlowKey(packet)
	if fk == "" {
		return results
	}

	// New connection detection
	if !d.knownFlows[fk] {
		d.knownFlows[fk] = true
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

	// Unusual port detection
	if _, dstPort, ok := packet.L4Ports(); ok {
		if !CommonPorts[dstPort] && dstPort > 1024 {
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

	// Port scan detection
	if _, dstPort, ok := packet.L4Ports(); ok && packet.IP != nil {
		srcKey := packet.IP.SrcIP
		if _, ok := d.seenPorts[srcKey]; !ok {
			d.seenPorts[srcKey] = make(map[int]bool)
		}
		d.seenPorts[srcKey][dstPort] = true
		if len(d.seenPorts[srcKey]) > 20 {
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

	d.Anomalies = append(d.Anomalies, results...)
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
	d.timingBaselines = make(map[string]*TrafficBaseline)
	d.lastTimestamp = make(map[string]float64)
	d.seenPorts = make(map[string]map[int]bool)
	d.knownFlows = make(map[string]bool)
	d.ipToMAC = make(map[string]string)
	d.icmpTargets = make(map[string]map[string]bool)
	d.Anomalies = nil
}
