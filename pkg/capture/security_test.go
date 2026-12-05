package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPCAPOversizedInclLenRejected(t *testing.T) {
	// 24-byte PCAP header + 16-byte record header with inclLen = 0xFFFFFFFF (4 GiB)
	var buf bytes.Buffer
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], PcapMagicLE)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], 1)
	buf.Write(gh[:])

	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[8:12], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(rec[12:16], 0xFFFFFFFF)
	buf.Write(rec[:])

	pc := NewPacketCapture()
	if _, err := pc.LoadPcapBytes(buf.Bytes()); err == nil {
		t.Fatal("expected error for 4 GiB inclLen record, got nil")
	}
}

func TestInvalidIHLAndDataOffsetRejected(t *testing.T) {
	ip := make([]byte, 20)
	ip[0] = 0x40 // version 4, IHL 0
	if _, err := ParseIPHeader(ip); err == nil {
		t.Error("expected error for IPv4 IHL=0")
	}

	tcp := make([]byte, 20)
	tcp[12] = 0x00 // DataOffset 0
	if _, err := ParseTCPHeader(tcp); err == nil {
		t.Error("expected error for TCP DataOffset=0")
	}
}

func TestFormatHelpersShortSliceNoPanic(t *testing.T) {
	if got := FormatMAC([]byte{1, 2}); got != "" {
		t.Errorf("expected empty string for short MAC, got %q", got)
	}
	if got := FormatIP([]byte{1, 2}); got != "" {
		t.Errorf("expected empty string for short IP, got %q", got)
	}
}

func TestIPv6HopLimitAndAH(t *testing.T) {
	// Build IPv6 + AH (proto 51, hdrlen=1 -> (1+2)*4 = 12 bytes) + TCP (20 bytes) + "hi"
	hdr := make([]byte, 40+12+20+2)
	hdr[0] = 0x60 // v6
	binary.BigEndian.PutUint16(hdr[4:6], 12+20+2)
	hdr[6] = 51 // AH
	hdr[7] = 64 // HopLimit = 64
	copy(hdr[8:24], net.ParseIP("2001:db8::1").To16())
	copy(hdr[24:40], net.ParseIP("2001:db8::2").To16())

	// AH header at 40..52
	hdr[40] = ProtoTCP
	hdr[41] = 1 // (1+2)*4 = 12 bytes

	// TCP header at 52..72
	binary.BigEndian.PutUint16(hdr[52:54], 12345)
	binary.BigEndian.PutUint16(hdr[54:56], 443)
	hdr[52+12] = 0x50 // DataOffset = 5
	copy(hdr[72:], []byte("hi"))

	ip, hdrLen, err := ParseIPv6Header(hdr)
	if err != nil {
		t.Fatalf("ParseIPv6Header: %v", err)
	}
	if ip.TTL != 64 {
		t.Errorf("expected HopLimit 64, got %d", ip.TTL)
	}
	if ip.Protocol != ProtoTCP {
		t.Errorf("expected ProtoTCP (%d), got %d", ProtoTCP, ip.Protocol)
	}
	if hdrLen != 52 {
		t.Errorf("expected hdrLen 52 (40+12 AH), got %d", hdrLen)
	}
}

func TestVLANAndEthernetPaddingClamped(t *testing.T) {
	// Ethernet (14) + 802.1Q VLAN (4) + IPv4 (20) + TCP (20) + "OK" (2) + 10 bytes Ethernet padding
	frame := make([]byte, 14+4+20+20+2+10)
	binary.BigEndian.PutUint16(frame[12:14], EthertypeVLAN)
	binary.BigEndian.PutUint16(frame[14:16], 100) // VLAN ID 100
	binary.BigEndian.PutUint16(frame[16:18], EthertypeIPv4)

	ip := frame[18:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 20+20+2) // TotalLength excludes trailing 10-byte padding
	ip[8] = 64
	ip[9] = ProtoTCP
	copy(ip[12:16], net.IPv4(10, 0, 0, 1).To4())
	copy(ip[16:20], net.IPv4(10, 0, 0, 2).To4())

	tcp := frame[38:]
	binary.BigEndian.PutUint16(tcp[0:2], 5555)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 0x50
	copy(tcp[20:22], []byte("OK"))
	copy(tcp[22:], []byte("PADDINGXXX"))

	pc := NewPacketCapture()
	pkt := pc.parsePacket(frame, 1.0)
	if pkt.IP == nil || pkt.TCP == nil {
		t.Fatal("expected VLAN-tagged IPv4/TCP packet to parse")
	}
	if string(pkt.Payload) != "OK" {
		t.Errorf("expected payload %q (padding trimmed), got %q", "OK", string(pkt.Payload))
	}
}

func TestBigEndianNanosecondPCAPAndLoadPcap(t *testing.T) {
	var buf bytes.Buffer
	var gh [24]byte
	// Big-endian nanosecond magic: 0x4D3CB2A1 when read as LE == 0xA1B23C4D in BE
	binary.LittleEndian.PutUint32(gh[0:4], PcapMagicNSBE)
	binary.BigEndian.PutUint16(gh[4:6], 2)
	binary.BigEndian.PutUint16(gh[6:8], 4)
	binary.BigEndian.PutUint32(gh[16:20], 65535)
	binary.BigEndian.PutUint32(gh[20:24], 1)
	buf.Write(gh[:])

	pktBytes := make([]byte, 14)
	var rec [16]byte
	binary.BigEndian.PutUint32(rec[0:4], 1700000000)
	binary.BigEndian.PutUint32(rec[4:8], 500_000_000)
	binary.BigEndian.PutUint32(rec[8:12], uint32(len(pktBytes)))
	binary.BigEndian.PutUint32(rec[12:16], uint32(len(pktBytes)))
	buf.Write(rec[:])
	buf.Write(pktBytes)

	path := filepath.Join(t.TempDir(), "nsbe.pcap")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	pc := NewPacketCapture()
	pkts, err := pc.LoadPcap(path)
	if err != nil {
		t.Fatalf("LoadPcap failed: %v", err)
	}
	if len(pkts) != 1 || pkts[0].Timestamp != 1700000000.5 {
		t.Errorf("unexpected packets/timestamp: len=%d ts=%v", len(pkts), pkts[0].Timestamp)
	}
}
