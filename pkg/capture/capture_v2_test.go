package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// --- raw frame builders ---------------------------------------------------

func ethHdr(ethertype uint16) []byte {
	b := make([]byte, 14)
	copy(b[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})  // dst MAC
	copy(b[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}) // src MAC
	binary.BigEndian.PutUint16(b[12:14], ethertype)
	return b
}

func ipv4Hdr(proto byte, src, dst string, payloadLen int) []byte {
	b := make([]byte, 20)
	b[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(b[2:4], uint16(20+payloadLen))
	b[8] = 64 // TTL
	b[9] = proto
	copy(b[12:16], net.ParseIP(src).To4())
	copy(b[16:20], net.ParseIP(dst).To4())
	return b
}

func ipv6Hdr(nextHeader byte, src, dst string, payloadLen int) []byte {
	b := make([]byte, 40)
	b[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(b[4:6], uint16(payloadLen))
	b[6] = nextHeader
	b[7] = 64 // hop limit
	copy(b[8:24], net.ParseIP(src).To16())
	copy(b[24:40], net.ParseIP(dst).To16())
	return b
}

func udpHdr(srcPort, dstPort, payloadLen int) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(b[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(b[4:6], uint16(8+payloadLen))
	return b
}

func tcpHdr(srcPort, dstPort int) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(b[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(b[12:14], 0x5018) // data offset 5, PSH+ACK
	return b
}

// legacyPcap wraps frames into a classic little-endian pcap with the given magic.
func legacyPcap(magic uint32, frames [][]byte) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], magic)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1) // LINKTYPE_ETHERNET
	buf.Write(hdr)
	for i, f := range frames {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], uint32(1000+i))
		binary.LittleEndian.PutUint32(rec[4:8], 500000) // .5 in usec, or .0005 in nsec
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(f)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(f)))
		buf.Write(rec)
		buf.Write(f)
	}
	return buf.Bytes()
}

// --- tests ----------------------------------------------------------------

func TestParseUDPOverIPv4(t *testing.T) {
	payload := []byte("hello-udp")
	frame := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoUDP, "10.0.0.1", "10.0.0.2", 8+len(payload))...)
	frame = append(frame, udpHdr(5353, 53, len(payload))...)
	frame = append(frame, payload...)

	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(pkts))
	}
	p := pkts[0]
	if p.UDP == nil {
		t.Fatal("expected UDP header to be parsed")
	}
	if p.UDP.DstPort != 53 || p.UDP.SrcPort != 5353 {
		t.Errorf("wrong UDP ports: %+v", p.UDP)
	}
	if string(p.Payload) != "hello-udp" {
		t.Errorf("wrong UDP payload: %q", p.Payload)
	}
	src, dst, ok := p.L4Ports()
	if !ok || src != 5353 || dst != 53 {
		t.Errorf("L4Ports wrong: %d %d %v", src, dst, ok)
	}
}

func TestParseTCPOverIPv6(t *testing.T) {
	tcp := tcpHdr(443, 1234)
	payload := []byte("v6-payload")
	frame := append(ethHdr(EthertypeIPv6), ipv6Hdr(byte(ProtoTCP), "2001:db8::1", "2001:db8::2", len(tcp)+len(payload))...)
	frame = append(frame, tcp...)
	frame = append(frame, payload...)

	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	p := pkts[0]
	if p.IP == nil || p.IP.Version != 6 {
		t.Fatalf("expected IPv6 header, got %+v", p.IP)
	}
	if p.IP.SrcIP != "2001:db8::1" || p.IP.DstIP != "2001:db8::2" {
		t.Errorf("wrong IPv6 addrs: %s -> %s", p.IP.SrcIP, p.IP.DstIP)
	}
	if p.TCP == nil || p.TCP.SrcPort != 443 {
		t.Fatalf("expected TCP over IPv6, got %+v", p.TCP)
	}
	if string(p.Payload) != "v6-payload" {
		t.Errorf("wrong payload: %q", p.Payload)
	}
}

func TestParseUDPOverIPv6WithExtHeader(t *testing.T) {
	// IPv6 with a Hop-by-Hop (0) extension header, 8 bytes, then UDP.
	payload := []byte("ext-udp")
	udp := udpHdr(1000, 5000, len(payload))
	ext := make([]byte, 8)
	ext[0] = byte(ProtoUDP) // next header = UDP
	ext[1] = 0              // hdr ext len: (0+1)*8 = 8 bytes
	inner := append(append(ext, udp...), payload...)
	frame := append(ethHdr(EthertypeIPv6), ipv6Hdr(0 /* hop-by-hop */, "fe80::1", "fe80::2", len(inner))...)
	frame = append(frame, inner...)

	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	p := pkts[0]
	if p.UDP == nil {
		t.Fatalf("expected UDP after ext header, got IP=%+v UDP=%v", p.IP, p.UDP)
	}
	if p.UDP.DstPort != 5000 {
		t.Errorf("wrong dst port: %d", p.UDP.DstPort)
	}
	if string(p.Payload) != "ext-udp" {
		t.Errorf("wrong payload: %q", p.Payload)
	}
}

func TestNanosecondTimestamps(t *testing.T) {
	frame := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoUDP, "1.1.1.1", "2.2.2.2", 8)...)
	frame = append(frame, udpHdr(1, 2, 0)...)

	// In a nanosecond pcap, the frac field 500000 means 0.0005s, not 0.5s.
	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicNSLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	want := 1000.0 + 0.0005
	if pkts[0].Timestamp != want {
		t.Errorf("nanosecond ts wrong: got %f want %f", pkts[0].Timestamp, want)
	}
}

func TestPcapngRoundTrip(t *testing.T) {
	payload := []byte("ng-data")
	frame := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoTCP, "192.168.0.5", "192.168.0.9", len(tcpHdr(80, 81))+len(payload))...)
	frame = append(frame, tcpHdr(80, 81)...)
	frame = append(frame, payload...)

	var buf bytes.Buffer
	w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Unix(1700000000, 123456000),
		CaptureLength: len(frame),
		Length:        len(frame),
	}
	if err := w.WritePacket(ci, frame); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}

	// Verify the format sniffer recognizes PCAPNG by magic.
	if binary.BigEndian.Uint32(buf.Bytes()[0:4]) != PcapngMagic {
		t.Fatal("test setup: not a pcapng magic")
	}

	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(buf.Bytes())
	if err != nil {
		t.Fatalf("pcapng load failed: %v", err)
	}
	if len(pkts) != 1 {
		t.Fatalf("expected 1 packet from pcapng, got %d", len(pkts))
	}
	if pkts[0].TCP == nil || pkts[0].TCP.SrcPort != 80 {
		t.Errorf("pcapng TCP parse wrong: %+v", pkts[0].TCP)
	}
	if string(pkts[0].Payload) != "ng-data" {
		t.Errorf("pcapng payload wrong: %q", pkts[0].Payload)
	}
}

func TestStreamPacketsNoBuffering(t *testing.T) {
	var frames [][]byte
	for i := 0; i < 10; i++ {
		f := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoUDP, "1.1.1.1", "2.2.2.2", 8)...)
		f = append(f, udpHdr(i+1, 53, 0)...)
		frames = append(frames, f)
	}
	data := legacyPcap(PcapMagicLE, frames)

	count := 0
	pc := NewPacketCapture()
	err := pc.StreamPackets(bytes.NewReader(data), func(p *ParsedPacket) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count != 10 {
		t.Errorf("expected 10 streamed packets, got %d", count)
	}
	// StreamPackets must not accumulate into pc.Packets.
	if len(pc.Packets) != 0 {
		t.Errorf("StreamPackets should not buffer; pc.Packets=%d", len(pc.Packets))
	}
}

func TestInvalidMagic(t *testing.T) {
	pc := NewPacketCapture()
	_, err := pc.LoadPcapBytes([]byte{0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0})
	if err == nil {
		t.Error("expected error for invalid magic")
	}
}

func TestParseICMP(t *testing.T) {
	icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1} // echo request
	frame := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoICMP, "10.0.0.1", "10.0.0.2", len(icmp))...)
	frame = append(frame, icmp...)
	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	if pkts[0].ICMP == nil || pkts[0].ICMP.Type != 8 {
		t.Fatalf("expected ICMP echo request, got %+v", pkts[0].ICMP)
	}
}

func TestParseARP(t *testing.T) {
	arp := make([]byte, 28)
	arp[1], arp[5] = 0x01, 0x04 // hw=ethernet, hlen
	arp[7] = 0x02               // reply
	copy(arp[8:14], []byte{0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33})
	arp[14], arp[15], arp[16], arp[17] = 192, 168, 1, 1
	frame := append(ethHdr(EthertypeARP), arp...)
	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(legacyPcap(PcapMagicLE, [][]byte{frame}))
	if err != nil {
		t.Fatal(err)
	}
	if pkts[0].ARP == nil || pkts[0].ARP.Operation != 2 {
		t.Fatalf("expected ARP reply, got %+v", pkts[0].ARP)
	}
	if pkts[0].ARP.SenderIP != "192.168.1.1" {
		t.Errorf("ARP sender IP wrong: %s", pkts[0].ARP.SenderIP)
	}
}
