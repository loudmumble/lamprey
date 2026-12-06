// Package capture handles PCAP file loading and raw byte-level parsing of
// Ethernet, IP, and TCP headers without requiring CGO or libpcap.
package capture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/google/gopacket/pcapgo"
)

// PCAP file magic numbers.
const (
	PcapMagicLE   = 0xA1B2C3D4
	PcapMagicBE   = 0xD4C3B2A1
	PcapMagicNSLE = 0xA1B23C4D
	PcapMagicNSBE = 0x4D3CB2A1
	// PcapngMagic is the first 4 bytes of a PCAPNG Section Header Block.
	PcapngMagic = 0x0A0D0D0A

	// MaxPacketSize bounds the maximum single-packet allocation when reading
	// untrusted PCAP files, preventing OOM from crafted inclLen headers.
	MaxPacketSize = 64 << 20 // 64 MiB
)

// Ethernet constants.
const (
	EthHeaderLen  = 14
	EthertypeIPv4 = 0x0800
	EthertypeIPv6 = 0x86DD
	EthertypeARP  = 0x0806
	EthertypeVLAN = 0x8100
)

// IP protocol numbers.
const (
	ProtoTCP  = 6
	ProtoUDP  = 17
	ProtoICMP = 1
)

// TCP flags.
const (
	TCPFin = 0x01
	TCPSyn = 0x02
	TCPRst = 0x04
	TCPPsh = 0x08
	TCPAck = 0x10
	TCPUrg = 0x20
)

// TCPFlagNames maps flag bits to their names.
var TCPFlagNames = map[int]string{
	TCPFin: "FIN",
	TCPSyn: "SYN",
	TCPRst: "RST",
	TCPPsh: "PSH",
	TCPAck: "ACK",
	TCPUrg: "URG",
}

// EthernetFrame represents a parsed Ethernet frame header.
type EthernetFrame struct {
	DstMAC    string
	SrcMAC    string
	Ethertype uint16
}

// EthertypeName returns a human-readable name for the ethertype.
func (f *EthernetFrame) EthertypeName() string {
	names := map[uint16]string{
		EthertypeIPv4: "IPv4",
		EthertypeIPv6: "IPv6",
		EthertypeARP:  "ARP",
		EthertypeVLAN: "802.1Q",
	}
	if name, ok := names[f.Ethertype]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", f.Ethertype)
}

// IPHeader represents a parsed IPv4 header.
type IPHeader struct {
	Version        int
	IHL            int
	TOS            int
	TotalLength    int
	Identification int
	Flags          int
	FragmentOffset int
	TTL            int
	Protocol       int
	Checksum       int
	SrcIP          string
	DstIP          string
}

// HeaderLengthBytes returns the IP header length in bytes.
func (h *IPHeader) HeaderLengthBytes() int {
	return h.IHL * 4
}

// ProtocolName returns a human-readable protocol name.
func (h *IPHeader) ProtocolName() string {
	names := map[int]string{ProtoTCP: "TCP", ProtoUDP: "UDP", ProtoICMP: "ICMP"}
	if name, ok := names[h.Protocol]; ok {
		return name
	}
	return fmt.Sprintf("proto(%d)", h.Protocol)
}

// TCPHeader represents a parsed TCP header, including selected options.
type TCPHeader struct {
	SrcPort       int
	DstPort       int
	SeqNum        uint32
	AckNum        uint32
	DataOffset    int
	Flags         int
	WindowSize    int
	Checksum      int
	UrgentPtr     int
	MSS           int  // from MSS option (0 if absent)
	WindowScale   int  // from window-scale option (-1 if absent)
	SACKPermitted bool // SACK-permitted option present
}

// HeaderLengthBytes returns the TCP header length in bytes.
func (h *TCPHeader) HeaderLengthBytes() int {
	return h.DataOffset * 4
}

// FlagNames returns a list of active TCP flag names.
func (h *TCPHeader) FlagNames() []string {
	var names []string
	for bit, name := range TCPFlagNames {
		if h.Flags&bit != 0 {
			names = append(names, name)
		}
	}
	return names
}

// IsSyn returns true if SYN is set and ACK is not.
func (h *TCPHeader) IsSyn() bool {
	return h.Flags&TCPSyn != 0 && h.Flags&TCPAck == 0
}

// IsSynAck returns true if both SYN and ACK are set.
func (h *TCPHeader) IsSynAck() bool {
	return h.Flags&TCPSyn != 0 && h.Flags&TCPAck != 0
}

// UDPHeader represents a parsed UDP header.
type UDPHeader struct {
	SrcPort  int
	DstPort  int
	Length   int
	Checksum int
}

// ParseUDPHeader parses a UDP header from raw bytes.
func ParseUDPHeader(data []byte) (*UDPHeader, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("UDP header too short: %d bytes (need 8)", len(data))
	}
	return &UDPHeader{
		SrcPort:  int(binary.BigEndian.Uint16(data[0:2])),
		DstPort:  int(binary.BigEndian.Uint16(data[2:4])),
		Length:   int(binary.BigEndian.Uint16(data[4:6])),
		Checksum: int(binary.BigEndian.Uint16(data[6:8])),
	}, nil
}

// ICMPHeader represents a parsed ICMP (v4) header.
type ICMPHeader struct {
	Type     int
	Code     int
	Checksum int
}

// ParseICMPHeader parses an ICMP header from raw bytes.
func ParseICMPHeader(data []byte) (*ICMPHeader, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("ICMP header too short: %d bytes (need 4)", len(data))
	}
	return &ICMPHeader{
		Type:     int(data[0]),
		Code:     int(data[1]),
		Checksum: int(binary.BigEndian.Uint16(data[2:4])),
	}, nil
}

// ARPPacket represents a parsed ARP packet.
type ARPPacket struct {
	Operation int // 1=request, 2=reply
	SenderMAC string
	SenderIP  string
	TargetMAC string
	TargetIP  string
}

// IsGratuitous reports whether sender and target IP match (gratuitous ARP).
func (a *ARPPacket) IsGratuitous() bool { return a.SenderIP == a.TargetIP }

// ParseARP parses an ARP packet (IPv4-over-Ethernet) from raw bytes.
func ParseARP(data []byte) (*ARPPacket, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("ARP packet too short: %d bytes (need 28)", len(data))
	}
	return &ARPPacket{
		Operation: int(binary.BigEndian.Uint16(data[6:8])),
		SenderMAC: FormatMAC(data[8:14]),
		SenderIP:  FormatIP(data[14:18]),
		TargetMAC: FormatMAC(data[18:24]),
		TargetIP:  FormatIP(data[24:28]),
	}, nil
}

// IPv6 extension header numbers that are not upper-layer protocols. When the
// Protocol/NextHeader field holds one of these, parsing must skip the extension
// header and continue down the chain to find the upper-layer protocol.
var ipv6ExtHeaders = map[int]bool{
	0:  true, // Hop-by-Hop Options
	43: true, // Routing
	44: true, // Fragment
	51: true, // Authentication Header
	60: true, // Destination Options
}

// PcapGlobalHeader represents a PCAP file global header.
type PcapGlobalHeader struct {
	Magic        uint32
	VersionMajor uint16
	VersionMinor uint16
	ThisZone     int32
	SigFigs      uint32
	SnapLen      uint32
	Network      uint32
}

// ParsedPacket is a fully parsed packet with all layer information.
type ParsedPacket struct {
	Timestamp float64
	RawData   []byte
	Ethernet  *EthernetFrame
	IP        *IPHeader
	TCP       *TCPHeader
	UDP       *UDPHeader
	ICMP      *ICMPHeader
	ARP       *ARPPacket
	Payload   []byte
}

// L4Ports returns the source and destination transport ports for the packet,
// from TCP or UDP, and whether a transport header was present.
func (p *ParsedPacket) L4Ports() (src, dst int, ok bool) {
	if p.TCP != nil {
		return p.TCP.SrcPort, p.TCP.DstPort, true
	}
	if p.UDP != nil {
		return p.UDP.SrcPort, p.UDP.DstPort, true
	}
	return 0, 0, false
}

// FormatMAC formats 6 raw bytes as a MAC address string.
func FormatMAC(raw []byte) string {
	if len(raw) < 6 {
		return ""
	}
	parts := make([]string, 6)
	for i, b := range raw[:6] {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// FormatIP formats 4 raw bytes as a dotted-decimal IP string.
func FormatIP(raw []byte) string {
	if len(raw) < 4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", raw[0], raw[1], raw[2], raw[3])
}

// FormatIPv6 formats 16 raw bytes as a canonical IPv6 string.
func FormatIPv6(raw []byte) string {
	if len(raw) < 16 {
		return ""
	}
	ip := make(net.IP, 16)
	copy(ip, raw[:16])
	return ip.String()
}

// ParseIPv6Header parses an IPv6 header (and its extension-header chain) from
// raw bytes. The returned IPHeader carries the upper-layer protocol in Protocol,
// the hop limit in TTL, and the byte length of all headers in IHL*... — instead
// the total header length (fixed 40 + extension headers) is returned separately.
func ParseIPv6Header(data []byte) (hdr *IPHeader, headerLen int, err error) {
	if len(data) < 40 {
		return nil, 0, fmt.Errorf("IPv6 header too short: %d bytes (need 40)", len(data))
	}
	version := int((data[0] >> 4) & 0xF)
	if version != 6 {
		return nil, 0, fmt.Errorf("Not IPv6: version=%d", version)
	}
	payloadLength := int(binary.BigEndian.Uint16(data[4:6]))
	nextHeader := int(data[6])
	hopLimit := int(data[7])
	srcIP := FormatIPv6(data[8:24])  // 16-byte source address at offset 8
	dstIP := FormatIPv6(data[24:40]) // 16-byte destination address at offset 24

	// Walk the extension-header chain to find the upper-layer protocol.
	offset := 40
	proto := nextHeader
	for ipv6ExtHeaders[proto] {
		if offset+8 > len(data) {
			break
		}
		nh := int(data[offset])
		var extLen int
		switch proto {
		case 44:
			// Fragment header is a fixed 8 bytes.
			extLen = 8
		case 51:
			// Authentication Header (RFC 4302): length in 32-bit words minus 2.
			extLen = (int(data[offset+1]) + 2) * 4
		default:
			// Hdr Ext Len is in 8-octet units, not counting the first 8 octets.
			extLen = (int(data[offset+1]) + 1) * 8
		}
		if extLen <= 0 || offset+extLen > len(data) {
			break
		}
		offset += extLen
		proto = nh
	}

	hdr = &IPHeader{
		Version:     6,
		TotalLength: 40 + payloadLength,
		Protocol:    proto,
		TTL:         hopLimit,
		SrcIP:       srcIP,
		DstIP:       dstIP,
	}
	return hdr, offset, nil
}

// ParseEthernetFrame parses an Ethernet frame header from raw bytes.
func ParseEthernetFrame(data []byte) (*EthernetFrame, error) {
	if len(data) < EthHeaderLen {
		return nil, fmt.Errorf("Ethernet frame too short: %d bytes (need %d)", len(data), EthHeaderLen)
	}
	dstMAC := FormatMAC(data[0:6])
	srcMAC := FormatMAC(data[6:12])
	ethertype := binary.BigEndian.Uint16(data[12:14])
	return &EthernetFrame{DstMAC: dstMAC, SrcMAC: srcMAC, Ethertype: ethertype}, nil
}

// ParseIPHeader parses an IPv4 header from raw bytes.
func ParseIPHeader(data []byte) (*IPHeader, error) {
	if len(data) < 20 {
		return nil, fmt.Errorf("IP header too short: %d bytes (need 20)", len(data))
	}
	versionIHL := data[0]
	version := int((versionIHL >> 4) & 0xF)
	ihl := int(versionIHL & 0xF)
	if version != 4 {
		return nil, fmt.Errorf("Not IPv4: version=%d", version)
	}
	if ihl < 5 {
		return nil, fmt.Errorf("invalid IPv4 IHL: %d (must be >= 5)", ihl)
	}
	if len(data) < ihl*4 {
		return nil, fmt.Errorf("IPv4 header truncated: have %d bytes, need %d", len(data), ihl*4)
	}
	tos := int(data[1])
	totalLength := int(binary.BigEndian.Uint16(data[2:4]))
	identification := int(binary.BigEndian.Uint16(data[4:6]))
	flagsFrag := binary.BigEndian.Uint16(data[6:8])
	flags := int((flagsFrag >> 13) & 0x7)
	fragmentOffset := int(flagsFrag & 0x1FFF)
	ttl := int(data[8])
	protocol := int(data[9])
	checksum := int(binary.BigEndian.Uint16(data[10:12]))
	srcIP := FormatIP(data[12:16])
	dstIP := FormatIP(data[16:20])
	return &IPHeader{
		Version: version, IHL: ihl, TOS: tos, TotalLength: totalLength,
		Identification: identification, Flags: flags, FragmentOffset: fragmentOffset,
		TTL: ttl, Protocol: protocol, Checksum: checksum,
		SrcIP: srcIP, DstIP: dstIP,
	}, nil
}

// ParseTCPHeader parses a TCP header from raw bytes.
func ParseTCPHeader(data []byte) (*TCPHeader, error) {
	if len(data) < 20 {
		return nil, fmt.Errorf("TCP header too short: %d bytes (need 20)", len(data))
	}
	srcPort := int(binary.BigEndian.Uint16(data[0:2]))
	dstPort := int(binary.BigEndian.Uint16(data[2:4]))
	seqNum := binary.BigEndian.Uint32(data[4:8])
	ackNum := binary.BigEndian.Uint32(data[8:12])
	dataOffsetFlags := binary.BigEndian.Uint16(data[12:14])
	dataOffset := int((dataOffsetFlags >> 12) & 0xF)
	if dataOffset < 5 {
		return nil, fmt.Errorf("invalid TCP data offset: %d (must be >= 5)", dataOffset)
	}
	flags := int(dataOffsetFlags & 0x3F)
	windowSize := int(binary.BigEndian.Uint16(data[14:16]))
	checksum := int(binary.BigEndian.Uint16(data[16:18]))
	urgentPtr := int(binary.BigEndian.Uint16(data[18:20]))
	h := &TCPHeader{
		SrcPort: srcPort, DstPort: dstPort, SeqNum: seqNum, AckNum: ackNum,
		DataOffset: dataOffset, Flags: flags, WindowSize: windowSize,
		Checksum: checksum, UrgentPtr: urgentPtr, WindowScale: -1,
	}

	// Parse TCP options if present and available.
	hlen := dataOffset * 4
	if hlen > 20 && len(data) >= hlen {
		opts := data[20:hlen]
		for i := 0; i < len(opts); {
			kind := opts[i]
			if kind == 0 { // End of options
				break
			}
			if kind == 1 { // NOP
				i++
				continue
			}
			if i+1 >= len(opts) {
				break
			}
			olen := int(opts[i+1])
			if olen < 2 || i+olen > len(opts) {
				break
			}
			switch kind {
			case 2: // MSS
				if olen == 4 {
					h.MSS = int(binary.BigEndian.Uint16(opts[i+2 : i+4]))
				}
			case 3: // Window scale
				if olen == 3 {
					h.WindowScale = int(opts[i+2])
				}
			case 4: // SACK permitted
				h.SACKPermitted = true
			}
			i += olen
		}
	}
	return h, nil
}

// PacketCapture manages packet capture from PCAP files.
type PacketCapture struct {
	Packets      []*ParsedPacket
	GlobalHeader *PcapGlobalHeader
}

// NewPacketCapture creates a new PacketCapture instance.
func NewPacketCapture() *PacketCapture {
	return &PacketCapture{}
}

// LoadPcap loads and parses a PCAP or PCAPNG file from a file path using the
// streaming reader.
func (pc *PacketCapture) LoadPcap(path string) ([]*ParsedPacket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	pc.Packets = nil
	if err := pc.StreamPackets(f, func(p *ParsedPacket) error {
		pc.Packets = append(pc.Packets, p)
		return nil
	}); err != nil {
		return nil, err
	}
	return pc.Packets, nil
}

// LoadPcapBytes parses capture data (classic PCAP or PCAPNG) from raw bytes,
// accumulating all packets into pc.Packets. Retained for backward compatibility;
// for large captures prefer StreamPackets, which does not buffer the whole file.
func (pc *PacketCapture) LoadPcapBytes(data []byte) ([]*ParsedPacket, error) {
	pc.Packets = nil
	err := pc.StreamPackets(bytes.NewReader(data), func(p *ParsedPacket) error {
		pc.Packets = append(pc.Packets, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pc.Packets, nil
}

// StreamPackets sniffs the capture format from r (classic PCAP little/big-endian,
// nanosecond PCAP, or PCAPNG) and invokes fn for each parsed packet without
// buffering the entire input in memory. If fn returns an error, streaming stops
// and that error is returned.
func (pc *PacketCapture) StreamPackets(r io.Reader, fn func(*ParsedPacket) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	magic, err := br.Peek(4)
	if err != nil {
		return fmt.Errorf("read capture magic: %w", err)
	}
	if binary.BigEndian.Uint32(magic) == PcapngMagic {
		return pc.streamPcapng(br, fn)
	}
	return pc.streamLegacy(br, fn)
}

func (pc *PacketCapture) streamLegacy(r io.Reader, fn func(*ParsedPacket) error) error {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("read PCAP global header: %w", err)
	}

	magic := binary.LittleEndian.Uint32(hdr[0:4])
	var byteOrder binary.ByteOrder
	nanos := false
	switch magic {
	case PcapMagicLE:
		byteOrder = binary.LittleEndian
	case PcapMagicNSLE:
		byteOrder = binary.LittleEndian
		nanos = true
	case PcapMagicBE:
		byteOrder = binary.BigEndian
	case PcapMagicNSBE:
		byteOrder = binary.BigEndian
		nanos = true
	default:
		return fmt.Errorf("Invalid PCAP magic: 0x%08x", magic)
	}

	pc.GlobalHeader = &PcapGlobalHeader{
		Magic:        magic,
		VersionMajor: byteOrder.Uint16(hdr[4:6]),
		VersionMinor: byteOrder.Uint16(hdr[6:8]),
		ThisZone:     int32(byteOrder.Uint32(hdr[8:12])),
		SigFigs:      byteOrder.Uint32(hdr[12:16]),
		SnapLen:      byteOrder.Uint32(hdr[16:20]),
		Network:      byteOrder.Uint32(hdr[20:24]),
	}

	var rec [16]byte
	for {
		_, err := io.ReadFull(r, rec[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil // clean end (or truncated trailing record)
		}
		if err != nil {
			return fmt.Errorf("read PCAP record header: %w", err)
		}
		tsSec := byteOrder.Uint32(rec[0:4])
		tsFrac := byteOrder.Uint32(rec[4:8])
		rawInclLen := byteOrder.Uint32(rec[8:12])
		if rawInclLen > MaxPacketSize {
			return fmt.Errorf("invalid record length: %d exceeds max %d", rawInclLen, MaxPacketSize)
		}
		inclLen := int(rawInclLen)

		pktData := make([]byte, inclLen)
		if _, err := io.ReadFull(r, pktData); err != nil {
			return nil // truncated final packet; stop cleanly
		}

		var frac float64
		if nanos {
			frac = float64(tsFrac) / 1_000_000_000.0
		} else {
			frac = float64(tsFrac) / 1_000_000.0
		}
		packet := pc.parsePacket(pktData, float64(tsSec)+frac)
		if err := fn(packet); err != nil {
			return err
		}
	}
}

func (pc *PacketCapture) streamPcapng(r io.Reader, fn func(*ParsedPacket) error) error {
	ngr, err := pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return fmt.Errorf("open pcapng: %w", err)
	}
	pc.GlobalHeader = &PcapGlobalHeader{Magic: PcapngMagic}
	for {
		data, ci, err := ngr.ReadPacketData()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read pcapng packet: %w", err)
		}
		ts := float64(ci.Timestamp.UnixNano()) / 1_000_000_000.0
		packet := pc.parsePacket(data, ts)
		if err := fn(packet); err != nil {
			return err
		}
	}
}

func (pc *PacketCapture) parsePacket(data []byte, timestamp float64) *ParsedPacket {
	packet := &ParsedPacket{Timestamp: timestamp, RawData: data}

	if len(data) < EthHeaderLen {
		return packet
	}

	eth, err := ParseEthernetFrame(data)
	if err != nil {
		return packet
	}
	packet.Ethernet = eth

	// Locate the start of the L4 header by parsing the network layer.
	// Unwrap up to two 802.1Q VLAN tags (including QinQ) if present.
	ipStart := EthHeaderLen
	ethertype := eth.Ethertype
	for tags := 0; tags < 2 && ethertype == EthertypeVLAN; tags++ {
		if len(data) < ipStart+4 {
			return packet
		}
		ethertype = binary.BigEndian.Uint16(data[ipStart+2 : ipStart+4])
		ipStart += 4
	}
	eth.Ethertype = ethertype

	var l4Start int
	pktEnd := len(data)

	switch ethertype {
	case EthertypeIPv4:
		if len(data) < ipStart+20 {
			return packet
		}
		ip, err := ParseIPHeader(data[ipStart:])
		if err != nil {
			return packet
		}
		packet.IP = ip
		l4Start = ipStart + ip.HeaderLengthBytes()
		if ip.TotalLength >= ip.HeaderLengthBytes() && ipStart+ip.TotalLength < pktEnd {
			pktEnd = ipStart + ip.TotalLength
		}
	case EthertypeIPv6:
		ip, hdrLen, err := ParseIPv6Header(data[ipStart:])
		if err != nil {
			return packet
		}
		packet.IP = ip
		l4Start = ipStart + hdrLen
		if ip.TotalLength >= 40 && ipStart+ip.TotalLength < pktEnd {
			pktEnd = ipStart + ip.TotalLength
		}
	case EthertypeARP:
		if arp, err := ParseARP(data[ipStart:]); err == nil {
			packet.ARP = arp
		}
		return packet
	default:
		return packet
	}

	if l4Start > pktEnd {
		return packet
	}

	switch packet.IP.Protocol {
	case ProtoICMP:
		if pktEnd >= l4Start+4 {
			if icmp, err := ParseICMPHeader(data[l4Start:pktEnd]); err == nil {
				packet.ICMP = icmp
				if l4Start+4 < pktEnd {
					packet.Payload = data[l4Start+4 : pktEnd]
				}
			}
		}
	case ProtoTCP:
		if pktEnd < l4Start+20 {
			return packet
		}
		tcp, err := ParseTCPHeader(data[l4Start:pktEnd])
		if err != nil {
			return packet
		}
		packet.TCP = tcp
		payloadStart := l4Start + tcp.HeaderLengthBytes()
		if payloadStart < pktEnd {
			packet.Payload = data[payloadStart:pktEnd]
		}
	case ProtoUDP:
		if pktEnd < l4Start+8 {
			return packet
		}
		udp, err := ParseUDPHeader(data[l4Start:pktEnd])
		if err != nil {
			return packet
		}
		packet.UDP = udp
		udpEnd := pktEnd
		if udp.Length >= 8 && l4Start+udp.Length < udpEnd {
			udpEnd = l4Start + udp.Length
		}
		payloadStart := l4Start + 8
		if payloadStart < udpEnd {
			packet.Payload = data[payloadStart:udpEnd]
		}
	}

	return packet
}

// StartLiveCapture is implemented per-platform: a raw AF_PACKET socket on Linux
// (capture_live_linux.go) and an unsupported-platform stub elsewhere
// (capture_live_other.go).

// PacketSummary returns a structured summary map for a parsed packet.
func (pc *PacketCapture) PacketSummary(packet *ParsedPacket) map[string]interface{} {
	summary := map[string]interface{}{
		"timestamp":  packet.Timestamp,
		"raw_length": len(packet.RawData),
	}

	if packet.Ethernet != nil {
		summary["src_mac"] = packet.Ethernet.SrcMAC
		summary["dst_mac"] = packet.Ethernet.DstMAC
		summary["ethertype"] = packet.Ethernet.EthertypeName()
	}

	if packet.IP != nil {
		summary["src_ip"] = packet.IP.SrcIP
		summary["dst_ip"] = packet.IP.DstIP
		summary["protocol"] = packet.IP.ProtocolName()
		summary["ttl"] = packet.IP.TTL
		summary["ip_version"] = packet.IP.Version
	}

	if packet.TCP != nil {
		summary["src_port"] = packet.TCP.SrcPort
		summary["dst_port"] = packet.TCP.DstPort
		summary["tcp_flags"] = packet.TCP.FlagNames()
		summary["seq"] = packet.TCP.SeqNum
		summary["ack"] = packet.TCP.AckNum
	}

	if packet.UDP != nil {
		summary["src_port"] = packet.UDP.SrcPort
		summary["dst_port"] = packet.UDP.DstPort
		summary["udp_length"] = packet.UDP.Length
	}

	if packet.ICMP != nil {
		summary["icmp_type"] = packet.ICMP.Type
		summary["icmp_code"] = packet.ICMP.Code
	}

	if packet.ARP != nil {
		summary["arp_op"] = packet.ARP.Operation
		summary["arp_sender"] = fmt.Sprintf("%s (%s)", packet.ARP.SenderIP, packet.ARP.SenderMAC)
		summary["arp_target"] = packet.ARP.TargetIP
	}

	if len(packet.Payload) > 0 {
		summary["payload_length"] = len(packet.Payload)
	}

	return summary
}
