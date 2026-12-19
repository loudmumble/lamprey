package anomaly

import (
	"math"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func TestTrafficBaselineEmpty(t *testing.T) {
	bl := NewTrafficBaseline()
	if bl.Count != 0 {
		t.Errorf("expected Count=0, got %d", bl.Count)
	}
	if bl.Mean() != 0.0 {
		t.Errorf("expected Mean=0, got %f", bl.Mean())
	}
	if bl.Variance() != 0.0 {
		t.Errorf("expected Variance=0, got %f", bl.Variance())
	}
	if bl.Stddev() != 0.0 {
		t.Errorf("expected Stddev=0, got %f", bl.Stddev())
	}
}

func TestTrafficBaselineSingleValue(t *testing.T) {
	bl := NewTrafficBaseline()
	bl.Update(100.0)
	if bl.Count != 1 {
		t.Errorf("expected Count=1, got %d", bl.Count)
	}
	if bl.Mean() != 100.0 {
		t.Errorf("expected Mean=100, got %f", bl.Mean())
	}
	if bl.MinVal != 100.0 {
		t.Errorf("expected MinVal=100, got %f", bl.MinVal)
	}
	if bl.MaxVal != 100.0 {
		t.Errorf("expected MaxVal=100, got %f", bl.MaxVal)
	}
	// Variance with 1 sample should be 0
	if bl.Variance() != 0.0 {
		t.Errorf("expected Variance=0 for single value, got %f", bl.Variance())
	}
}

func TestTrafficBaselineMultipleValues(t *testing.T) {
	bl := NewTrafficBaseline()
	values := []float64{10, 20, 30, 40, 50}
	for _, v := range values {
		bl.Update(v)
	}
	if bl.Count != 5 {
		t.Errorf("expected Count=5, got %d", bl.Count)
	}
	expectedMean := 30.0
	if math.Abs(bl.Mean()-expectedMean) > 0.001 {
		t.Errorf("expected Mean=%f, got %f", expectedMean, bl.Mean())
	}
	if bl.MinVal != 10.0 {
		t.Errorf("expected MinVal=10, got %f", bl.MinVal)
	}
	if bl.MaxVal != 50.0 {
		t.Errorf("expected MaxVal=50, got %f", bl.MaxVal)
	}
	if bl.Stddev() <= 0 {
		t.Errorf("expected positive Stddev, got %f", bl.Stddev())
	}
}

func TestIsNotAnomalousWithFewSamples(t *testing.T) {
	bl := NewTrafficBaseline()
	bl.Update(10)
	bl.Update(20)
	bl.Update(30)
	// With < 5 samples, nothing is anomalous
	if bl.IsAnomalous(1000.0, 2.0) {
		t.Error("expected not anomalous with < 5 samples")
	}
}

func TestIsAnomalousAfterBaseline(t *testing.T) {
	bl := NewTrafficBaseline()
	for i := 0; i < 10; i++ {
		bl.Update(100.0) // All same value, stddev ≈ 0
	}
	// With stddev=0, any different value should NOT be anomalous (since threshold * 0 = 0)
	// But let's use varied values
	bl2 := NewTrafficBaseline()
	for i := 0; i < 20; i++ {
		bl2.Update(float64(100 + i%3)) // values: 100, 101, 102
	}
	// A hugely different value should be anomalous
	if !bl2.IsAnomalous(500.0, 2.0) {
		t.Error("expected 500 to be anomalous against baseline ~101")
	}
}

func TestAnomalySummary(t *testing.T) {
	a := &Anomaly{
		AnomalyType: TypeNewConnection,
		Description: "New flow observed",
		Score:       0.2,
		FlowKey:     "1.1.1.1:80->2.2.2.2:54321",
		SrcIP:       "1.1.1.1",
		DstIP:       "2.2.2.2",
	}
	s := a.Summary()
	if s["type"] != "new_connection" {
		t.Errorf("expected type=new_connection, got %v", s["type"])
	}
	if s["flow"] != "1.1.1.1:80->2.2.2.2:54321" {
		t.Errorf("expected flow key, got %v", s["flow"])
	}
}

func makePacket(srcIP, dstIP string, srcPort, dstPort int, ts float64, payload []byte) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: ts,
		Ethernet:  &capture.EthernetFrame{DstMAC: "aa:bb:cc:dd:ee:ff", SrcMAC: "00:11:22:33:44:55"},
		IP:        &capture.IPHeader{SrcIP: srcIP, DstIP: dstIP, TTL: 64, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: srcPort, DstPort: dstPort, DataOffset: 5, Flags: capture.TCPPsh | capture.TCPAck},
		Payload:   payload,
	}
}

func TestNewConnectionDetected(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, nil)
	results := ad.Analyze(pkt)
	found := false
	for _, a := range results {
		if a.AnomalyType == TypeNewConnection {
			found = true
		}
	}
	if !found {
		t.Error("expected new_connection anomaly")
	}
}

func TestNoDoubleNewConnection(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, nil)
	ad.Analyze(pkt) // first time - new connection
	results := ad.Analyze(pkt)
	for _, a := range results {
		if a.AnomalyType == TypeNewConnection {
			t.Error("should not report new_connection for same flow twice")
		}
	}
}

func TestUnusualPort(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 31337, 1000.0, nil)
	results := ad.Analyze(pkt)
	found := false
	for _, a := range results {
		if a.AnomalyType == TypeUnusualPort {
			found = true
		}
	}
	if !found {
		t.Error("expected unusual_port anomaly for port 31337")
	}
}

func TestCommonPortNotUnusual(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, nil)
	results := ad.Analyze(pkt)
	for _, a := range results {
		if a.AnomalyType == TypeUnusualPort {
			t.Error("port 80 should not be flagged as unusual")
		}
	}
}

func TestAnalyzeMany(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	packets := []*capture.ParsedPacket{
		makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, nil),
		makePacket("192.168.1.1", "10.0.0.1", 54321, 31337, 1001.0, nil),
	}
	results := ad.AnalyzeMany(packets)
	if len(results) == 0 {
		t.Error("expected some anomalies")
	}
}

func TestReset(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, nil)
	ad.Analyze(pkt)
	ad.Reset()
	if len(ad.Anomalies) != 0 {
		t.Errorf("expected empty anomalies after reset, got %d", len(ad.Anomalies))
	}
	// After reset, same flow should trigger new_connection again
	results := ad.Analyze(pkt)
	found := false
	for _, a := range results {
		if a.AnomalyType == TypeNewConnection {
			found = true
		}
	}
	if !found {
		t.Error("expected new_connection after reset")
	}
}

func TestGetBaselines(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := makePacket("192.168.1.1", "10.0.0.1", 54321, 80, 1000.0, []byte("hello"))
	ad.Analyze(pkt)
	baselines := ad.GetBaselines()
	if len(baselines) == 0 {
		t.Error("expected baselines for the flow")
	}
	for _, bl := range baselines {
		if bl["count"].(int) < 1 {
			t.Error("expected at least 1 count")
		}
	}
}

func TestNoFlowKeyWithoutIP(t *testing.T) {
	pkt := &capture.ParsedPacket{Timestamp: 1000.0}
	fk := FlowKey(pkt)
	if fk != "" {
		t.Errorf("expected empty flow key without IP, got %q", fk)
	}
}

func TestFlowKeyFormat(t *testing.T) {
	pkt := makePacket("1.2.3.4", "5.6.7.8", 111, 222, 1000.0, nil)
	fk := FlowKey(pkt)
	expected := "tcp/1.2.3.4:111->5.6.7.8:222"
	if fk != expected {
		t.Errorf("expected %q, got %q", expected, fk)
	}
}

func TestAnalyzeNoIPReturnsEmpty(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	pkt := &capture.ParsedPacket{Timestamp: 1000.0}
	results := ad.Analyze(pkt)
	if len(results) != 0 {
		t.Errorf("expected no anomalies for packet without IP, got %d", len(results))
	}
}

func TestARPSpoofDetection(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	arp := func(ip, mac string) *capture.ParsedPacket {
		return &capture.ParsedPacket{ARP: &capture.ARPPacket{SenderIP: ip, SenderMAC: mac}}
	}
	ad.Analyze(arp("10.0.0.1", "aa:aa:aa:aa:aa:aa"))
	res := ad.Analyze(arp("10.0.0.1", "bb:bb:bb:bb:bb:bb"))
	found := false
	for _, a := range res {
		if a.AnomalyType == TypeARPSpoof {
			found = true
		}
	}
	if !found {
		t.Errorf("expected ARP spoof detection, got %+v", res)
	}
}

func TestICMPSweepDetection(t *testing.T) {
	ad := NewAnomalyDetector(2.0)
	triggered := false
	for i := 0; i < 20; i++ {
		pkt := &capture.ParsedPacket{
			IP:   &capture.IPHeader{Version: 4, SrcIP: "10.0.0.99", DstIP: "10.0.0." + itoaA(i)},
			ICMP: &capture.ICMPHeader{Type: 8},
		}
		for _, a := range ad.Analyze(pkt) {
			if a.AnomalyType == TypeICMPSweep {
				triggered = true
			}
		}
	}
	if !triggered {
		t.Error("expected ICMP sweep detection")
	}
}

func itoaA(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestUnusualPortOncePerFlowAndSeverity(t *testing.T) {
	d := NewAnomalyDetector(2.0)
	count := 0
	for i := 0; i < 10; i++ {
		p := &capture.ParsedPacket{
			Timestamp: float64(1000 + i),
			IP:        &capture.IPHeader{SrcIP: "10.0.0.5", DstIP: "10.0.0.80", TTL: 64, Protocol: capture.ProtoTCP},
			TCP:       &capture.TCPHeader{SrcPort: 40000, DstPort: 6667, DataOffset: 5, Flags: capture.TCPAck},
		}
		for _, a := range d.Analyze(p) {
			if a.AnomalyType == TypeUnusualPort {
				count++
				if a.Summary()["severity"] != "info" {
					t.Errorf("unusual_port severity = %v, want info (context, not a threat)", a.Summary()["severity"])
				}
			}
			if a.AnomalyType == TypeNewConnection && a.Summary()["severity"] != "info" {
				t.Errorf("new_connection severity = %v, want info", a.Summary()["severity"])
			}
		}
	}
	if count != 1 {
		t.Fatalf("unusual_port should fire once per flow, fired %d times", count)
	}
	if SeverityForScore(0.9) != "high" || SeverityForScore(0.6) != "medium" || SeverityForScore(0.1) != "low" {
		t.Fatal("SeverityForScore mapping changed")
	}
}

func tcpPkt(ts float64, src, dst string, sport, dport int, flags int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: ts,
		IP:        &capture.IPHeader{SrcIP: src, DstIP: dst, TTL: 64, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: sport, DstPort: dport, DataOffset: 5, Flags: flags},
	}
}

// A service on a high port answering many clients must not be reported as
// port-scanning its clients' ephemeral ports.
func TestHighPortServerIsNotAPortScanner(t *testing.T) {
	d := NewAnomalyDetector(2.0)
	for i := 0; i < 40; i++ {
		cport := 41000 + i
		ts := float64(1000 + i)
		d.Analyze(tcpPkt(ts, "10.0.0.5", "10.0.0.80", cport, 8080, capture.TCPSyn))
		d.Analyze(tcpPkt(ts+0.001, "10.0.0.80", "10.0.0.5", 8080, cport, capture.TCPSyn|capture.TCPAck))
		for _, a := range d.Analyze(tcpPkt(ts+0.002, "10.0.0.80", "10.0.0.5", 8080, cport, capture.TCPAck|capture.TCPPsh)) {
			if a.AnomalyType == TypePortScan {
				t.Fatalf("server on :8080 flagged as port scanner: %s", a.Description)
			}
		}
	}
}

// A real scan is still detected when the targets answer with RST.
func TestPortScanStillDetectedWithRSTReplies(t *testing.T) {
	d := NewAnomalyDetector(2.0)
	found := false
	for p := 1; p <= 60; p++ {
		ts := float64(1000 + p)
		for _, a := range d.Analyze(tcpPkt(ts, "203.0.113.9", "10.0.0.80", 61000, p, capture.TCPSyn)) {
			if a.AnomalyType == TypePortScan {
				found = true
			}
		}
		d.Analyze(tcpPkt(ts+0.001, "10.0.0.80", "203.0.113.9", p, 61000, capture.TCPRst|capture.TCPAck))
	}
	if !found {
		t.Fatal("expected port_scan for a 60-port SYN scan")
	}
}

func TestNTPPollingIsNotABeacon(t *testing.T) {
	d := NewAnomalyDetector(2.0)
	for i := 0; i < 20; i++ {
		p := &capture.ParsedPacket{
			Timestamp: float64(1000 + i*64),
			IP:        &capture.IPHeader{SrcIP: "10.0.0.5", DstIP: "10.0.0.1", TTL: 64, Protocol: capture.ProtoUDP},
			UDP:       &capture.UDPHeader{SrcPort: 123, DstPort: 123},
		}
		for _, a := range d.Analyze(p) {
			if a.AnomalyType == TypeBeacon {
				t.Fatalf("NTP polling flagged as C2 beacon: %s", a.Description)
			}
		}
	}
}

func TestStatisticalDeviationsAreInformational(t *testing.T) {
	for _, typ := range []AnomalyType{TypePayloadSize, TypeVolumeSpike, TypeTimingAnomaly, TypeUnusualPort, TypeNewConnection} {
		a := &Anomaly{AnomalyType: typ, Score: 0.95}
		if got := a.Severity(); got != "info" {
			t.Errorf("%s severity = %s, want info", typ, got)
		}
	}
	for _, typ := range []AnomalyType{TypePortScan, TypeARPSpoof, TypeICMPSweep, TypeBeacon} {
		a := &Anomaly{AnomalyType: typ, Score: 0.95}
		if got := a.Severity(); got != "high" {
			t.Errorf("%s severity = %s, want high", typ, got)
		}
	}
}

// A host that runs a high-port service must still be caught when it scans
// another host, and its TCP listener state must not affect UDP accounting.
func TestServerThatScansIsStillDetected(t *testing.T) {
	d := NewAnomalyDetector(2.0)
	d.Analyze(tcpPkt(999, "10.0.0.5", "10.0.0.80", 41000, 8080, capture.TCPSyn))
	d.Analyze(tcpPkt(999.001, "10.0.0.80", "10.0.0.5", 8080, 41000, capture.TCPSyn|capture.TCPAck))
	found := false
	for p := 1; p <= 30; p++ {
		for _, a := range d.Analyze(tcpPkt(float64(1000+p), "10.0.0.80", "10.0.0.99", 8080, p, capture.TCPSyn)) {
			if a.AnomalyType == TypePortScan {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("scan from a host that also serves :8080 was not detected")
	}
}
