"""Packet capture and raw packet parsing.

Handles PCAP file loading and raw byte-level parsing of Ethernet, IP, and TCP
headers without requiring scapy at import time.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from scapy.all import sniff as scapy_sniff, IP, TCP, UDP, DNS, Raw

    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

# PCAP file magic numbers
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_MAGIC_NS_LE = 0xA1B23C4D  # nanosecond resolution

# Ethernet constants
ETH_HEADER_LEN = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100

# IP protocol numbers
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1

# TCP flags
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

TCP_FLAG_NAMES = {
    TCP_FIN: "FIN",
    TCP_SYN: "SYN",
    TCP_RST: "RST",
    TCP_PSH: "PSH",
    TCP_ACK: "ACK",
    TCP_URG: "URG",
}


@dataclass
class EthernetFrame:
    """Parsed Ethernet frame header."""

    dst_mac: str
    src_mac: str
    ethertype: int

    @property
    def ethertype_name(self) -> str:
        names = {
            ETHERTYPE_IPV4: "IPv4",
            ETHERTYPE_IPV6: "IPv6",
            ETHERTYPE_ARP: "ARP",
            ETHERTYPE_VLAN: "802.1Q",
        }
        return names.get(self.ethertype, f"0x{self.ethertype:04x}")


@dataclass
class IPHeader:
    """Parsed IPv4 header."""

    version: int
    ihl: int  # header length in 32-bit words
    tos: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    src_ip: str
    dst_ip: str

    @property
    def header_length_bytes(self) -> int:
        return self.ihl * 4

    @property
    def protocol_name(self) -> str:
        names = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP"}
        return names.get(self.protocol, f"proto({self.protocol})")


@dataclass
class TCPHeader:
    """Parsed TCP header."""

    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    data_offset: int  # in 32-bit words
    flags: int
    window_size: int
    checksum: int
    urgent_ptr: int

    @property
    def header_length_bytes(self) -> int:
        return self.data_offset * 4

    @property
    def flag_names(self) -> list[str]:
        return [name for bit, name in TCP_FLAG_NAMES.items() if self.flags & bit]

    @property
    def is_syn(self) -> bool:
        return bool(self.flags & TCP_SYN) and not bool(self.flags & TCP_ACK)

    @property
    def is_syn_ack(self) -> bool:
        return bool(self.flags & TCP_SYN) and bool(self.flags & TCP_ACK)


@dataclass
class PcapGlobalHeader:
    """PCAP file global header."""

    magic: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int  # link-layer type (1 = Ethernet)


@dataclass
class ParsedPacket:
    """A fully parsed packet with all layer information."""

    timestamp: float
    raw_data: bytes
    ethernet: Optional[EthernetFrame] = None
    ip: Optional[IPHeader] = None
    tcp: Optional[TCPHeader] = None
    payload: bytes = field(default_factory=bytes)


def _format_mac(raw: bytes) -> str:
    """Format 6 raw bytes as a MAC address string."""
    return ":".join(f"{b:02x}" for b in raw)


def _format_ip(raw: bytes) -> str:
    """Format 4 raw bytes as a dotted-decimal IP string."""
    return ".".join(str(b) for b in raw)


def parse_ethernet_frame(data: bytes) -> EthernetFrame:
    """Parse an Ethernet frame header from raw bytes.

    Args:
        data: At least 14 bytes of raw Ethernet frame data.

    Returns:
        Parsed EthernetFrame with src/dst MAC and ethertype.

    Raises:
        ValueError: If data is too short.
    """
    if len(data) < ETH_HEADER_LEN:
        raise ValueError(
            f"Ethernet frame too short: {len(data)} bytes (need {ETH_HEADER_LEN})"
        )

    dst_mac = _format_mac(data[0:6])
    src_mac = _format_mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]

    return EthernetFrame(dst_mac=dst_mac, src_mac=src_mac, ethertype=ethertype)


def parse_ip_header(data: bytes) -> IPHeader:
    """Parse an IPv4 header from raw bytes.

    Args:
        data: Raw bytes starting at the IP header (after Ethernet).

    Returns:
        Parsed IPHeader with all fields.

    Raises:
        ValueError: If data is too short or not IPv4.
    """
    if len(data) < 20:
        raise ValueError(f"IP header too short: {len(data)} bytes (need 20)")

    version_ihl = data[0]
    version = (version_ihl >> 4) & 0xF
    ihl = version_ihl & 0xF

    if version != 4:
        raise ValueError(f"Not IPv4: version={version}")

    tos = data[1]
    total_length = struct.unpack("!H", data[2:4])[0]
    identification = struct.unpack("!H", data[4:6])[0]
    flags_frag = struct.unpack("!H", data[6:8])[0]
    flags = (flags_frag >> 13) & 0x7
    fragment_offset = flags_frag & 0x1FFF
    ttl = data[8]
    protocol = data[9]
    checksum = struct.unpack("!H", data[10:12])[0]
    src_ip = _format_ip(data[12:16])
    dst_ip = _format_ip(data[16:20])

    return IPHeader(
        version=version,
        ihl=ihl,
        tos=tos,
        total_length=total_length,
        identification=identification,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )


def parse_tcp_header(data: bytes) -> TCPHeader:
    """Parse a TCP header from raw bytes.

    Args:
        data: Raw bytes starting at the TCP header.

    Returns:
        Parsed TCPHeader with ports, flags, seq/ack numbers.

    Raises:
        ValueError: If data is too short.
    """
    if len(data) < 20:
        raise ValueError(f"TCP header too short: {len(data)} bytes (need 20)")

    src_port, dst_port = struct.unpack("!HH", data[0:4])
    seq_num = struct.unpack("!I", data[4:8])[0]
    ack_num = struct.unpack("!I", data[8:12])[0]
    data_offset_flags = struct.unpack("!H", data[12:14])[0]
    data_offset = (data_offset_flags >> 12) & 0xF
    flags = data_offset_flags & 0x3F
    window_size = struct.unpack("!H", data[14:16])[0]
    checksum = struct.unpack("!H", data[16:18])[0]
    urgent_ptr = struct.unpack("!H", data[18:20])[0]

    return TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq_num=seq_num,
        ack_num=ack_num,
        data_offset=data_offset,
        flags=flags,
        window_size=window_size,
        checksum=checksum,
        urgent_ptr=urgent_ptr,
    )


class PacketCapture:
    """Manages packet capture from PCAP files and live interfaces."""

    def __init__(self) -> None:
        self.packets: list[ParsedPacket] = []
        self._global_header: Optional[PcapGlobalHeader] = None

    def load_pcap(self, path: Path | str) -> list[ParsedPacket]:
        """Load and parse a PCAP file.

        Reads the global header, then iterates through packet records,
        parsing Ethernet/IP/TCP headers for each.

        Args:
            path: Path to a .pcap file.

        Returns:
            List of ParsedPacket objects.

        Raises:
            ValueError: If the file is not a valid PCAP.
        """
        path = Path(path)
        data = path.read_bytes()
        return self.load_pcap_bytes(data)

    def load_pcap_bytes(self, data: bytes) -> list[ParsedPacket]:
        """Parse PCAP data from raw bytes.

        Args:
            data: Raw PCAP file content.

        Returns:
            List of ParsedPacket objects.
        """
        if len(data) < 24:
            raise ValueError("PCAP data too short for global header")

        magic = struct.unpack("<I", data[0:4])[0]
        if magic == PCAP_MAGIC_LE or magic == PCAP_MAGIC_NS_LE:
            endian = "<"
        elif magic == PCAP_MAGIC_BE:
            endian = ">"
        else:
            raise ValueError(f"Invalid PCAP magic: 0x{magic:08x}")

        ver_major, ver_minor = struct.unpack(f"{endian}HH", data[4:8])
        thiszone, sigfigs, snaplen, network = struct.unpack(f"{endian}iIII", data[8:24])

        self._global_header = PcapGlobalHeader(
            magic=magic,
            version_major=ver_major,
            version_minor=ver_minor,
            thiszone=thiszone,
            sigfigs=sigfigs,
            snaplen=snaplen,
            network=network,
        )

        self.packets = []
        offset = 24

        while offset + 16 <= len(data):
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                f"{endian}IIII", data[offset : offset + 16]
            )
            offset += 16

            if offset + incl_len > len(data):
                break

            pkt_data = data[offset : offset + incl_len]
            offset += incl_len

            timestamp = ts_sec + ts_usec / 1_000_000.0
            packet = self._parse_packet(pkt_data, timestamp)
            self.packets.append(packet)

        return self.packets

    def _parse_packet(self, data: bytes, timestamp: float) -> ParsedPacket:
        """Parse a single packet through all protocol layers."""
        packet = ParsedPacket(timestamp=timestamp, raw_data=data)

        if len(data) < ETH_HEADER_LEN:
            return packet

        try:
            packet.ethernet = parse_ethernet_frame(data)
        except ValueError:
            return packet

        if packet.ethernet.ethertype != ETHERTYPE_IPV4:
            return packet

        ip_start = ETH_HEADER_LEN
        if len(data) < ip_start + 20:
            return packet

        try:
            packet.ip = parse_ip_header(data[ip_start:])
        except ValueError:
            return packet

        if packet.ip.protocol != PROTO_TCP:
            return packet

        tcp_start = ip_start + packet.ip.header_length_bytes
        if len(data) < tcp_start + 20:
            return packet

        try:
            packet.tcp = parse_tcp_header(data[tcp_start:])
        except ValueError:
            return packet

        payload_start = tcp_start + packet.tcp.header_length_bytes
        if payload_start < len(data):
            packet.payload = data[payload_start:]

        return packet

    def attach_interface(
        self,
        interface: str,
        bpf_filter: str = "",
        packet_limit: Optional[int] = None,
        timeout: Optional[int] = None,
    ) -> dict:
        """Configure and optionally start live capture on a network interface.

        When called without packet_limit/timeout, returns a configuration dict.
        When called with either parameter, performs actual live capture using
        scapy and returns captured packet results.

        Args:
            interface: Network interface name (e.g., 'eth0').
            bpf_filter: Optional BPF filter expression.
            packet_limit: Max packets to capture (triggers live capture).
            timeout: Capture timeout in seconds (triggers live capture).

        Returns:
            Configuration dict or capture results dict.

        Raises:
            RuntimeError: If live capture requested but scapy is not installed.
        """
        config = {
            "status": "configured",
            "interface": interface,
            "bpf_filter": bpf_filter or "(none)",
            "backend": "scapy",
            "requires": "pip install lamprey[live]",
        }

        if packet_limit is None and timeout is None:
            return config

        # Live capture requested — scapy required
        if not HAS_SCAPY:
            raise RuntimeError(
                "Live capture requires scapy. Install with: pip install lamprey[live]"
            )

        captured: list[ParsedPacket] = []

        def _callback(pkt: object) -> None:
            raw_data = bytes(pkt)
            ts = float(pkt.time) if hasattr(pkt, "time") else time.time()
            parsed = self._parse_packet(raw_data, ts)
            captured.append(parsed)
            self.packets.append(parsed)

        sniff_kwargs: dict = {"iface": interface, "prn": _callback}
        if packet_limit is not None:
            sniff_kwargs["count"] = packet_limit
        if timeout is not None:
            sniff_kwargs["timeout"] = timeout
        if bpf_filter:
            sniff_kwargs["filter"] = bpf_filter

        scapy_sniff(**sniff_kwargs)

        return {
            "status": "completed",
            "interface": interface,
            "packets_captured": len(captured),
            "packets": captured,
        }

    def packet_summary(self, packet: ParsedPacket) -> dict:
        """Return a structured summary dict for a parsed packet.

        Args:
            packet: A ParsedPacket to summarize.

        Returns:
            Dict with timestamp, layer info, src/dst, protocol, ports.
        """
        summary: dict = {
            "timestamp": packet.timestamp,
            "raw_length": len(packet.raw_data),
        }

        if packet.ethernet:
            summary["src_mac"] = packet.ethernet.src_mac
            summary["dst_mac"] = packet.ethernet.dst_mac
            summary["ethertype"] = packet.ethernet.ethertype_name

        if packet.ip:
            summary["src_ip"] = packet.ip.src_ip
            summary["dst_ip"] = packet.ip.dst_ip
            summary["protocol"] = packet.ip.protocol_name
            summary["ttl"] = packet.ip.ttl

        if packet.tcp:
            summary["src_port"] = packet.tcp.src_port
            summary["dst_port"] = packet.tcp.dst_port
            summary["tcp_flags"] = packet.tcp.flag_names
            summary["seq"] = packet.tcp.seq_num
            summary["ack"] = packet.tcp.ack_num

        if packet.payload:
            summary["payload_length"] = len(packet.payload)

        return summary
