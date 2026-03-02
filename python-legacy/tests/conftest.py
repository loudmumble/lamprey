"""Shared fixtures for Lamprey test suite."""

import struct

import pytest

from lamprey.capture import (
    ETH_HEADER_LEN,
    ETHERTYPE_IPV4,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_SYN,
    EthernetFrame,
    IPHeader,
    ParsedPacket,
    TCPHeader,
)
from lamprey.config import LampreyConfig


def _build_ethernet(
    src_mac: bytes = b"\x00\x11\x22\x33\x44\x55",
    dst_mac: bytes = b"\xaa\xbb\xcc\xdd\xee\xff",
    ethertype: int = ETHERTYPE_IPV4,
) -> bytes:
    """Build raw Ethernet header bytes."""
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def _build_ip(
    src: str = "192.168.1.10",
    dst: str = "10.0.0.1",
    protocol: int = PROTO_TCP,
    ttl: int = 64,
    total_length: int = 60,
) -> bytes:
    """Build a minimal raw IPv4 header (20 bytes, IHL=5)."""
    version_ihl = (4 << 4) | 5
    tos = 0
    identification = 0x1234
    flags_frag = 0
    checksum = 0
    src_parts = [int(x) for x in src.split(".")]
    dst_parts = [int(x) for x in dst.split(".")]
    return struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        identification,
        flags_frag,
        ttl,
        protocol,
        checksum,
        bytes(src_parts),
        bytes(dst_parts),
    )


def _build_tcp(
    src_port: int = 54321,
    dst_port: int = 80,
    seq: int = 1000,
    ack: int = 0,
    flags: int = TCP_SYN,
) -> bytes:
    """Build a minimal raw TCP header (20 bytes, data_offset=5)."""
    data_offset_flags = (5 << 12) | flags
    window = 65535
    checksum = 0
    urgent = 0
    return struct.pack(
        "!HHIIHHH H",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset_flags,
        window,
        checksum,
        urgent,
    )


def build_raw_packet(
    payload: bytes = b"",
    src_ip: str = "192.168.1.10",
    dst_ip: str = "10.0.0.1",
    src_port: int = 54321,
    dst_port: int = 80,
    ttl: int = 64,
    tcp_flags: int = TCP_ACK,
) -> bytes:
    """Build a complete raw Ethernet+IP+TCP packet."""
    tcp = _build_tcp(src_port, dst_port, flags=tcp_flags)
    ip_total = 20 + len(tcp) + len(payload)
    ip = _build_ip(src_ip, dst_ip, total_length=ip_total, ttl=ttl)
    eth = _build_ethernet()
    return eth + ip + tcp + payload


def build_pcap(packets: list[tuple[float, bytes]]) -> bytes:
    """Build a valid PCAP file from (timestamp, raw_bytes) pairs."""
    # Global header: magic, ver_major, ver_minor, thiszone, sigfigs, snaplen, network
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    records = b""
    for ts, data in packets:
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        rec_header = struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data))
        records += rec_header + data
    return header + records


@pytest.fixture
def default_config():
    """Default LampreyConfig."""
    return LampreyConfig()


@pytest.fixture
def sample_packet():
    """A single ParsedPacket with TCP on port 80."""
    raw = build_raw_packet(payload=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    return ParsedPacket(
        timestamp=1000.0,
        raw_data=raw,
        ethernet=EthernetFrame(
            dst_mac="aa:bb:cc:dd:ee:ff",
            src_mac="00:11:22:33:44:55",
            ethertype=ETHERTYPE_IPV4,
        ),
        ip=IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0x1234,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_TCP,
            checksum=0,
            src_ip="192.168.1.10",
            dst_ip="10.0.0.1",
        ),
        tcp=TCPHeader(
            src_port=54321,
            dst_port=80,
            seq_num=1000,
            ack_num=0,
            data_offset=5,
            flags=TCP_ACK,
            window_size=65535,
            checksum=0,
            urgent_ptr=0,
        ),
        payload=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )


@pytest.fixture
def ssh_packet():
    """A ParsedPacket with SSH banner payload."""
    return ParsedPacket(
        timestamp=1001.0,
        raw_data=b"",
        ethernet=EthernetFrame(
            dst_mac="aa:bb:cc:dd:ee:ff",
            src_mac="00:11:22:33:44:55",
            ethertype=ETHERTYPE_IPV4,
        ),
        ip=IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=80,
            identification=0x5678,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_TCP,
            checksum=0,
            src_ip="10.0.0.5",
            dst_ip="192.168.1.20",
        ),
        tcp=TCPHeader(
            src_port=22,
            dst_port=55555,
            seq_num=2000,
            ack_num=0,
            data_offset=5,
            flags=TCP_ACK,
            window_size=65535,
            checksum=0,
            urgent_ptr=0,
        ),
        payload=b"SSH-2.0-OpenSSH_9.6\r\n",
    )


@pytest.fixture
def credential_packet():
    """A ParsedPacket with password in the payload."""
    return ParsedPacket(
        timestamp=1002.0,
        raw_data=b"",
        ip=IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=120,
            identification=0x9ABC,
            flags=0,
            fragment_offset=0,
            ttl=128,
            protocol=PROTO_TCP,
            checksum=0,
            src_ip="172.16.0.50",
            dst_ip="10.0.0.1",
        ),
        tcp=TCPHeader(
            src_port=12345,
            dst_port=8080,
            seq_num=3000,
            ack_num=0,
            data_offset=5,
            flags=TCP_ACK,
            window_size=65535,
            checksum=0,
            urgent_ptr=0,
        ),
        payload=b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=admin&password=SuperSecret123!",
    )


@pytest.fixture
def packet_batch(sample_packet, ssh_packet, credential_packet):
    """Batch of 3 diverse packets."""
    return [sample_packet, ssh_packet, credential_packet]


@pytest.fixture
def pcap_bytes():
    """Valid PCAP file bytes with 3 packets."""
    pkts = [
        (1000.0, build_raw_packet(payload=b"GET / HTTP/1.1\r\n\r\n", dst_port=80)),
        (
            1001.0,
            build_raw_packet(
                payload=b"SSH-2.0-OpenSSH_9.6\r\n", src_port=22, dst_port=55555
            ),
        ),
        (1002.0, build_raw_packet(payload=b"password=hunter2", dst_port=8080)),
    ]
    return build_pcap(pkts)
