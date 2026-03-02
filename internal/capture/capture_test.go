package capture

import (
	"encoding/binary"
	"net"
	"testing"
)

func buildRawPacket(srcPort, dstPort int, payload []byte) []byte {
	// 14-byte Ethernet header
	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(eth[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	eth[12], eth[13] = 0x08, 0x00

	// 20-byte IP header
	ipPayloadLen := 20 + len(payload) // TCP header + payload
	ip := make([]byte, 20)
	ip[0] = 0x45 // version=4, IHL=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+ipPayloadLen))
	ip[8] = 64 // TTL
	ip[9] = 6  // TCP
	copy(ip[12:16], net.ParseIP("192.168.1.10").To4())
	copy(ip[16:20], net.ParseIP("10.0.0.1").To4())

	// 20-byte TCP header
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	tcp[12] = 0x50 // data offset = 5
	tcp[13] = 0x18 // PSH+ACK

	pkt := append(eth, ip...)
	pkt = append(pkt, tcp...)
	pkt = append(pkt, payload...)
	return pkt
}

func buildPcap(packets ...[]byte) []byte {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 1) // LINKTYPE_ETHERNET

	var result []byte
	result = append(result, header...)
	for i, pkt := range packets {
		pktHeader := make([]byte, 16)
		binary.LittleEndian.PutUint32(pktHeader[0:4], uint32(1000+i))
		binary.LittleEndian.PutUint32(pktHeader[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(pktHeader[12:16], uint32(len(pkt)))
		result = append(result, pktHeader...)
		result = append(result, pkt...)
	}
	return result
}

func TestFormatMAC(t *testing.T) {
	mac := FormatMAC([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	if mac != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("expected aa:bb:cc:dd:ee:ff, got %s", mac)
	}
}

func TestFormatMACZeros(t *testing.T) {
	mac := FormatMAC([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	if mac != "00:00:00:00:00:00" {
		t.Errorf("expected 00:00:00:00:00:00, got %s", mac)
	}
}

func TestFormatIP(t *testing.T) {
	ip := FormatIP([]byte{192, 168, 1, 1})
	if ip != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1, got %s", ip)
	}
}

func TestFormatIPZeros(t *testing.T) {
	ip := FormatIP([]byte{0, 0, 0, 0})
	if ip != "0.0.0.0" {
		t.Errorf("expected 0.0.0.0, got %s", ip)
	}
}

func TestParseEthernetFrameValid(t *testing.T) {
	data := make([]byte, 14)
	copy(data[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(data[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	data[12], data[13] = 0x08, 0x00

	frame, err := ParseEthernetFrame(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if frame.DstMAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("DstMAC = %s", frame.DstMAC)
	}
	if frame.SrcMAC != "00:11:22:33:44:55" {
		t.Errorf("SrcMAC = %s", frame.SrcMAC)
	}
	if frame.Ethertype != EthertypeIPv4 {
		t.Errorf("Ethertype = 0x%04x", frame.Ethertype)
	}
}

func TestParseEthernetFrameTooShort(t *testing.T) {
	_, err := ParseEthernetFrame([]byte{0x01, 0x02})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestParseIPHeaderValid(t *testing.T) {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 128 // TTL
	ip[9] = 6   // TCP
	copy(ip[12:16], net.ParseIP("10.0.0.1").To4())
	copy(ip[16:20], net.ParseIP("10.0.0.2").To4())

	hdr, err := ParseIPHeader(ip)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hdr.Version != 4 {
		t.Errorf("Version = %d", hdr.Version)
	}
	if hdr.IHL != 5 {
		t.Errorf("IHL = %d", hdr.IHL)
	}
	if hdr.TTL != 128 {
		t.Errorf("TTL = %d", hdr.TTL)
	}
	if hdr.Protocol != ProtoTCP {
		t.Errorf("Protocol = %d", hdr.Protocol)
	}
	if hdr.SrcIP != "10.0.0.1" {
		t.Errorf("SrcIP = %s", hdr.SrcIP)
	}
	if hdr.DstIP != "10.0.0.2" {
		t.Errorf("DstIP = %s", hdr.DstIP)
	}
}

func TestParseIPHeaderTooShort(t *testing.T) {
	_, err := ParseIPHeader([]byte{0x45, 0x00})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestParseIPHeaderNotIPv4(t *testing.T) {
	ip := make([]byte, 20)
	ip[0] = 0x65 // version=6
	_, err := ParseIPHeader(ip)
	if err == nil {
		t.Error("expected error for non-IPv4")
	}
}

func TestParseIPHeaderLengthBytes(t *testing.T) {
	hdr := &IPHeader{IHL: 5}
	if hdr.HeaderLengthBytes() != 20 {
		t.Errorf("expected 20, got %d", hdr.HeaderLengthBytes())
	}
	hdr.IHL = 7
	if hdr.HeaderLengthBytes() != 28 {
		t.Errorf("expected 28, got %d", hdr.HeaderLengthBytes())
	}
}

func TestIPProtocolName(t *testing.T) {
	tests := []struct {
		proto int
		name  string
	}{
		{ProtoTCP, "TCP"},
		{ProtoUDP, "UDP"},
		{ProtoICMP, "ICMP"},
		{99, "proto(99)"},
	}
	for _, tc := range tests {
		hdr := &IPHeader{Protocol: tc.proto}
		if hdr.ProtocolName() != tc.name {
			t.Errorf("Protocol %d: expected %s, got %s", tc.proto, tc.name, hdr.ProtocolName())
		}
	}
}

func TestParseTCPHeaderValid(t *testing.T) {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 12345)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 0x50 // data offset = 5
	tcp[13] = 0x02 // SYN

	hdr, err := ParseTCPHeader(tcp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hdr.SrcPort != 12345 {
		t.Errorf("SrcPort = %d", hdr.SrcPort)
	}
	if hdr.DstPort != 80 {
		t.Errorf("DstPort = %d", hdr.DstPort)
	}
	if hdr.DataOffset != 5 {
		t.Errorf("DataOffset = %d", hdr.DataOffset)
	}
}

func TestParseTCPHeaderTooShort(t *testing.T) {
	_, err := ParseTCPHeader([]byte{0x00, 0x50})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestTCPHeaderLengthBytes(t *testing.T) {
	hdr := &TCPHeader{DataOffset: 5}
	if hdr.HeaderLengthBytes() != 20 {
		t.Errorf("expected 20, got %d", hdr.HeaderLengthBytes())
	}
}

func TestTCPIsSyn(t *testing.T) {
	hdr := &TCPHeader{Flags: TCPSyn}
	if !hdr.IsSyn() {
		t.Error("expected IsSyn=true for SYN-only")
	}
	hdr.Flags = TCPSyn | TCPAck
	if hdr.IsSyn() {
		t.Error("expected IsSyn=false for SYN+ACK")
	}
}

func TestTCPIsSynAck(t *testing.T) {
	hdr := &TCPHeader{Flags: TCPSyn | TCPAck}
	if !hdr.IsSynAck() {
		t.Error("expected IsSynAck=true")
	}
	hdr.Flags = TCPSyn
	if hdr.IsSynAck() {
		t.Error("expected IsSynAck=false for SYN-only")
	}
}

func TestTCPFlagNames(t *testing.T) {
	hdr := &TCPHeader{Flags: TCPSyn | TCPAck}
	names := hdr.FlagNames()
	found := make(map[string]bool)
	for _, n := range names {
		found[n] = true
	}
	if !found["SYN"] || !found["ACK"] {
		t.Errorf("expected SYN and ACK, got %v", names)
	}
}

func TestEthertypeNameIPv4(t *testing.T) {
	f := &EthernetFrame{Ethertype: EthertypeIPv4}
	if f.EthertypeName() != "IPv4" {
		t.Errorf("expected IPv4, got %s", f.EthertypeName())
	}
}

func TestEthertypeNameIPv6(t *testing.T) {
	f := &EthernetFrame{Ethertype: EthertypeIPv6}
	if f.EthertypeName() != "IPv6" {
		t.Errorf("expected IPv6, got %s", f.EthertypeName())
	}
}

func TestEthertypeNameARP(t *testing.T) {
	f := &EthernetFrame{Ethertype: EthertypeARP}
	if f.EthertypeName() != "ARP" {
		t.Errorf("expected ARP, got %s", f.EthertypeName())
	}
}

func TestEthertypeNameUnknown(t *testing.T) {
	f := &EthernetFrame{Ethertype: 0x9999}
	name := f.EthertypeName()
	if name != "0x9999" {
		t.Errorf("expected 0x9999, got %s", name)
	}
}

func TestLoadPcapBytesValid(t *testing.T) {
	pkt := buildRawPacket(12345, 80, []byte("GET / HTTP/1.1\r\n"))
	pcap := buildPcap(pkt)

	pc := NewPacketCapture()
	packets, err := pc.LoadPcapBytes(pcap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}
	if packets[0].Ethernet == nil {
		t.Fatal("expected Ethernet layer")
	}
	if packets[0].IP == nil {
		t.Fatal("expected IP layer")
	}
	if packets[0].TCP == nil {
		t.Fatal("expected TCP layer")
	}
	if packets[0].TCP.SrcPort != 12345 {
		t.Errorf("SrcPort = %d", packets[0].TCP.SrcPort)
	}
	if packets[0].TCP.DstPort != 80 {
		t.Errorf("DstPort = %d", packets[0].TCP.DstPort)
	}
	if string(packets[0].Payload) != "GET / HTTP/1.1\r\n" {
		t.Errorf("Payload = %q", string(packets[0].Payload))
	}
}

func TestLoadPcapBytesTooShort(t *testing.T) {
	pc := NewPacketCapture()
	_, err := pc.LoadPcapBytes([]byte{0x01, 0x02, 0x03})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestLoadPcapBytesBadMagic(t *testing.T) {
	bad := make([]byte, 24)
	binary.LittleEndian.PutUint32(bad[0:4], 0xDEADBEEF)
	pc := NewPacketCapture()
	_, err := pc.LoadPcapBytes(bad)
	if err == nil {
		t.Error("expected error for bad magic")
	}
}

func TestLoadPcapBytesMultiplePackets(t *testing.T) {
	pkt1 := buildRawPacket(1111, 80, []byte("GET / HTTP/1.1\r\n"))
	pkt2 := buildRawPacket(2222, 443, []byte("data"))
	pcap := buildPcap(pkt1, pkt2)

	pc := NewPacketCapture()
	packets, err := pc.LoadPcapBytes(pcap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(packets) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(packets))
	}
}

func TestPacketSummary(t *testing.T) {
	pkt := buildRawPacket(12345, 80, []byte("hello"))
	pcap := buildPcap(pkt)

	pc := NewPacketCapture()
	packets, err := pc.LoadPcapBytes(pcap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	summary := pc.PacketSummary(packets[0])
	if summary["src_ip"] != "192.168.1.10" {
		t.Errorf("src_ip = %v", summary["src_ip"])
	}
	if summary["dst_ip"] != "10.0.0.1" {
		t.Errorf("dst_ip = %v", summary["dst_ip"])
	}
	if summary["src_port"] != 12345 {
		t.Errorf("src_port = %v", summary["src_port"])
	}
	if summary["dst_port"] != 80 {
		t.Errorf("dst_port = %v", summary["dst_port"])
	}
	if summary["payload_length"] != 5 {
		t.Errorf("payload_length = %v", summary["payload_length"])
	}
}

func TestAttachInterface(t *testing.T) {
	pc := NewPacketCapture()
	info := pc.AttachInterface("eth0", "tcp port 80")
	if info["status"] != "configured" {
		t.Errorf("status = %v", info["status"])
	}
	if info["interface"] != "eth0" {
		t.Errorf("interface = %v", info["interface"])
	}
	if info["bpf_filter"] != "tcp port 80" {
		t.Errorf("bpf_filter = %v", info["bpf_filter"])
	}
}

func TestAttachInterfaceNoBPF(t *testing.T) {
	pc := NewPacketCapture()
	info := pc.AttachInterface("wlan0", "")
	if info["bpf_filter"] != "(none)" {
		t.Errorf("bpf_filter = %v", info["bpf_filter"])
	}
}

func TestPacketSummaryNoPayload(t *testing.T) {
	pkt := buildRawPacket(1111, 22, nil)
	pcap := buildPcap(pkt)

	pc := NewPacketCapture()
	packets, _ := pc.LoadPcapBytes(pcap)
	summary := pc.PacketSummary(packets[0])
	if _, ok := summary["payload_length"]; ok {
		t.Error("expected no payload_length key when payload is empty")
	}
}

func TestEthertypeNameVLAN(t *testing.T) {
	f := &EthernetFrame{Ethertype: EthertypeVLAN}
	if f.EthertypeName() != "802.1Q" {
		t.Errorf("expected 802.1Q, got %s", f.EthertypeName())
	}
}
