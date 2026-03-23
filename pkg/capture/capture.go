// Package capture handles PCAP file loading and raw byte-level parsing of
// Ethernet, IP, and TCP headers without requiring CGO or libpcap.
package capture

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// PCAP file magic numbers.
const (
	PcapMagicLE   = 0xA1B2C3D4
	PcapMagicBE   = 0xD4C3B2A1
	PcapMagicNSLE = 0xA1B23C4D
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

// TCPHeader represents a parsed TCP header.
type TCPHeader struct {
	SrcPort    int
	DstPort    int
	SeqNum     uint32
	AckNum     uint32
	DataOffset int
	Flags      int
	WindowSize int
	Checksum   int
	UrgentPtr  int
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
	Payload   []byte
}

// FormatMAC formats 6 raw bytes as a MAC address string.
func FormatMAC(raw []byte) string {
	parts := make([]string, 6)
	for i, b := range raw[:6] {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// FormatIP formats 4 raw bytes as a dotted-decimal IP string.
func FormatIP(raw []byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", raw[0], raw[1], raw[2], raw[3])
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
	flags := int(dataOffsetFlags & 0x3F)
	windowSize := int(binary.BigEndian.Uint16(data[14:16]))
	checksum := int(binary.BigEndian.Uint16(data[16:18]))
	urgentPtr := int(binary.BigEndian.Uint16(data[18:20]))
	return &TCPHeader{
		SrcPort: srcPort, DstPort: dstPort, SeqNum: seqNum, AckNum: ackNum,
		DataOffset: dataOffset, Flags: flags, WindowSize: windowSize,
		Checksum: checksum, UrgentPtr: urgentPtr,
	}, nil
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

// LoadPcap loads and parses a PCAP file from a file path.
func (pc *PacketCapture) LoadPcap(path string) ([]*ParsedPacket, error) {
	// This is handled by LoadPcapBytes after reading the file
	// The caller should read the file and pass bytes
	return nil, fmt.Errorf("use LoadPcapBytes for direct byte loading, or use the CLI which reads the file")
}

// LoadPcapBytes parses PCAP data from raw bytes.
func (pc *PacketCapture) LoadPcapBytes(data []byte) ([]*ParsedPacket, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("PCAP data too short for global header")
	}

	magic := binary.LittleEndian.Uint32(data[0:4])
	var byteOrder binary.ByteOrder
	switch magic {
	case PcapMagicLE, PcapMagicNSLE:
		byteOrder = binary.LittleEndian
	case PcapMagicBE:
		byteOrder = binary.BigEndian
	default:
		return nil, fmt.Errorf("Invalid PCAP magic: 0x%08x", magic)
	}

	verMajor := byteOrder.Uint16(data[4:6])
	verMinor := byteOrder.Uint16(data[6:8])
	thisZone := int32(byteOrder.Uint32(data[8:12]))
	sigFigs := byteOrder.Uint32(data[12:16])
	snapLen := byteOrder.Uint32(data[16:20])
	network := byteOrder.Uint32(data[20:24])

	pc.GlobalHeader = &PcapGlobalHeader{
		Magic: magic, VersionMajor: verMajor, VersionMinor: verMinor,
		ThisZone: thisZone, SigFigs: sigFigs, SnapLen: snapLen, Network: network,
	}

	pc.Packets = nil
	offset := 24

	for offset+16 <= len(data) {
		tsSec := byteOrder.Uint32(data[offset : offset+4])
		tsUsec := byteOrder.Uint32(data[offset+4 : offset+8])
		inclLen := int(byteOrder.Uint32(data[offset+8 : offset+12]))
		_ = byteOrder.Uint32(data[offset+12 : offset+16]) // origLen
		offset += 16

		if offset+inclLen > len(data) {
			break
		}

		pktData := make([]byte, inclLen)
		copy(pktData, data[offset:offset+inclLen])
		offset += inclLen

		timestamp := float64(tsSec) + float64(tsUsec)/1_000_000.0
		packet := pc.parsePacket(pktData, timestamp)
		pc.Packets = append(pc.Packets, packet)
	}

	return pc.Packets, nil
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

	if eth.Ethertype != EthertypeIPv4 {
		return packet
	}

	ipStart := EthHeaderLen
	if len(data) < ipStart+20 {
		return packet
	}

	ip, err := ParseIPHeader(data[ipStart:])
	if err != nil {
		return packet
	}
	packet.IP = ip

	if ip.Protocol != ProtoTCP {
		return packet
	}

	tcpStart := ipStart + ip.HeaderLengthBytes()
	if len(data) < tcpStart+20 {
		return packet
	}

	tcp, err := ParseTCPHeader(data[tcpStart:])
	if err != nil {
		return packet
	}
	packet.TCP = tcp

	payloadStart := tcpStart + tcp.HeaderLengthBytes()
	if payloadStart < len(data) {
		packet.Payload = data[payloadStart:]
	}

	return packet
}

// StartLiveCapture starts a live capture on the specified interface.
// It uses raw sockets (pcapgo.NewEthernetHandle) and calls back for each packet.
func (pc *PacketCapture) StartLiveCapture(iface string, callback func(*ParsedPacket)) error {
	handle, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)
	for packet := range packetSource.Packets() {
		// Convert gopacket.Packet to ParsedPacket
		ts := float64(packet.Metadata().Timestamp.UnixNano()) / 1_000_000_000.0
		parsed := pc.parsePacket(packet.Data(), ts)
		callback(parsed)
	}
	return nil
}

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
	}

	if packet.TCP != nil {
		summary["src_port"] = packet.TCP.SrcPort
		summary["dst_port"] = packet.TCP.DstPort
		summary["tcp_flags"] = packet.TCP.FlagNames()
		summary["seq"] = packet.TCP.SeqNum
		summary["ack"] = packet.TCP.AckNum
	}

	if len(packet.Payload) > 0 {
		summary["payload_length"] = len(packet.Payload)
	}

	return summary
}
