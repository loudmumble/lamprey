"""Lamprey alpha test suite — comprehensive coverage of all modules."""

import json
import struct
from pathlib import Path

import pytest
from click.testing import CliRunner

from lamprey import __version__
from lamprey.anomaly import (
    Anomaly,
    AnomalyDetector,
    AnomalyType,
    TrafficBaseline,
)
from lamprey.capture import (
    ETH_HEADER_LEN,
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    PCAP_MAGIC_LE,
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    EthernetFrame,
    IPHeader,
    PacketCapture,
    ParsedPacket,
    PcapGlobalHeader,
    TCPHeader,
    parse_ethernet_frame,
    parse_ip_header,
    parse_tcp_header,
)
from lamprey.cli import main
from lamprey.config import LampreyConfig, OutputFormat
from lamprey.detector import (
    CredentialDetector,
    CredentialFinding,
    CredentialType,
    Severity,
    SEVERITY_MAP,
    _redact,
)
from lamprey.dissector import (
    AppProtocol,
    DissectionResult,
    PORT_MAP,
    ProtocolDissector,
)
from lamprey.reporter import (
    ReportSection,
    TrafficReport,
    TrafficReporter,
)
from lamprey.server import StreamServer, WSClient, WSMessage
from lamprey.target import (
    HostProfile,
    ServiceInfo,
    TargetIdentifier,
    _guess_os,
)

from tests.conftest import build_pcap, build_raw_packet


# ═══════════════════════════════════════════════════════════════════
# CONFIG MODULE
# ═══════════════════════════════════════════════════════════════════


class TestLampreyConfig:
    def test_defaults(self, default_config):
        assert default_config.interface == "eth0"
        assert default_config.ollama_url == "http://localhost:11434"
        assert default_config.output_format == OutputFormat.JSON
        assert default_config.max_packets == 10000
        assert default_config.anomaly_threshold == 2.0
        assert default_config.credential_scan is True
        assert default_config.ws_host == "127.0.0.1"
        assert default_config.ws_port == 8765

    def test_is_live_default(self, default_config):
        assert default_config.is_live() is True

    def test_is_live_with_pcap(self):
        config = LampreyConfig(pcap_path=Path("/tmp/test.pcap"))
        assert config.is_live() is False

    def test_to_bpf_empty(self, default_config):
        assert default_config.to_bpf() == ""

    def test_to_bpf_with_filter(self):
        config = LampreyConfig(bpf_filter="  tcp port 80  ")
        assert config.to_bpf() == "tcp port 80"

    def test_summary_live(self, default_config):
        s = default_config.summary()
        assert s["mode"] == "live"
        assert s["interface"] == "eth0"
        assert s["bpf_filter"] == "(none)"

    def test_summary_offline(self):
        config = LampreyConfig(pcap_path=Path("/tmp/test.pcap"))
        s = config.summary()
        assert s["mode"] == "offline"

    def test_output_formats(self):
        for fmt in OutputFormat:
            config = LampreyConfig(output_format=fmt)
            assert config.output_format == fmt

    def test_custom_interface(self):
        config = LampreyConfig(interface="wlan0")
        assert config.interface == "wlan0"

    def test_custom_threshold(self):
        config = LampreyConfig(anomaly_threshold=3.5)
        assert config.anomaly_threshold == 3.5


# ═══════════════════════════════════════════════════════════════════
# CAPTURE MODULE
# ═══════════════════════════════════════════════════════════════════


class TestEthernetFrame:
    def test_ethertype_name_ipv4(self):
        f = EthernetFrame(
            dst_mac="aa:bb:cc:dd:ee:ff",
            src_mac="00:11:22:33:44:55",
            ethertype=ETHERTYPE_IPV4,
        )
        assert f.ethertype_name == "IPv4"

    def test_ethertype_name_ipv6(self):
        f = EthernetFrame(dst_mac="a", src_mac="b", ethertype=ETHERTYPE_IPV6)
        assert f.ethertype_name == "IPv6"

    def test_ethertype_name_arp(self):
        f = EthernetFrame(dst_mac="a", src_mac="b", ethertype=ETHERTYPE_ARP)
        assert f.ethertype_name == "ARP"

    def test_ethertype_name_unknown(self):
        f = EthernetFrame(dst_mac="a", src_mac="b", ethertype=0x9999)
        assert f.ethertype_name == "0x9999"


class TestIPHeader:
    def test_header_length_bytes(self):
        h = IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_TCP,
            checksum=0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
        )
        assert h.header_length_bytes == 20

    def test_protocol_name_tcp(self):
        h = IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_TCP,
            checksum=0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
        )
        assert h.protocol_name == "TCP"

    def test_protocol_name_udp(self):
        h = IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_UDP,
            checksum=0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
        )
        assert h.protocol_name == "UDP"

    def test_protocol_name_icmp(self):
        h = IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=PROTO_ICMP,
            checksum=0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
        )
        assert h.protocol_name == "ICMP"

    def test_protocol_name_unknown(self):
        h = IPHeader(
            version=4,
            ihl=5,
            tos=0,
            total_length=60,
            identification=0,
            flags=0,
            fragment_offset=0,
            ttl=64,
            protocol=99,
            checksum=0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
        )
        assert "99" in h.protocol_name


class TestTCPHeader:
    def test_header_length_bytes(self):
        h = TCPHeader(
            src_port=80,
            dst_port=443,
            seq_num=0,
            ack_num=0,
            data_offset=5,
            flags=0,
            window_size=0,
            checksum=0,
            urgent_ptr=0,
        )
        assert h.header_length_bytes == 20

    def test_flag_names_syn(self):
        h = TCPHeader(
            src_port=80,
            dst_port=443,
            seq_num=0,
            ack_num=0,
            data_offset=5,
            flags=TCP_SYN,
            window_size=0,
            checksum=0,
            urgent_ptr=0,
        )
        assert "SYN" in h.flag_names

    def test_flag_names_syn_ack(self):
        h = TCPHeader(
            src_port=80,
            dst_port=443,
            seq_num=0,
            ack_num=0,
            data_offset=5,
            flags=TCP_SYN | TCP_ACK,
            window_size=0,
            checksum=0,
            urgent_ptr=0,
        )
        assert "SYN" in h.flag_names
        assert "ACK" in h.flag_names

    def test_is_syn(self):
        h = TCPHeader(
            src_port=80,
            dst_port=443,
            seq_num=0,
            ack_num=0,
            data_offset=5,
            flags=TCP_SYN,
            window_size=0,
            checksum=0,
            urgent_ptr=0,
        )
        assert h.is_syn is True
        assert h.is_syn_ack is False

    def test_is_syn_ack(self):
        h = TCPHeader(
            src_port=80,
            dst_port=443,
            seq_num=0,
            ack_num=0,
            data_offset=5,
            flags=TCP_SYN | TCP_ACK,
            window_size=0,
            checksum=0,
            urgent_ptr=0,
        )
        assert h.is_syn_ack is True
        assert h.is_syn is False


class TestParseEthernet:
    def test_valid_frame(self):
        raw = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55\x08\x00"
        frame = parse_ethernet_frame(raw)
        assert frame.src_mac == "00:11:22:33:44:55"
        assert frame.dst_mac == "aa:bb:cc:dd:ee:ff"
        assert frame.ethertype == ETHERTYPE_IPV4

    def test_too_short(self):
        with pytest.raises(ValueError, match="too short"):
            parse_ethernet_frame(b"\x00" * 10)


class TestParseIP:
    def test_valid_header(self):
        raw = build_raw_packet()
        ip_data = raw[ETH_HEADER_LEN:]
        h = parse_ip_header(ip_data)
        assert h.version == 4
        assert h.src_ip == "192.168.1.10"
        assert h.dst_ip == "10.0.0.1"
        assert h.protocol == PROTO_TCP

    def test_too_short(self):
        with pytest.raises(ValueError, match="too short"):
            parse_ip_header(b"\x45" + b"\x00" * 10)

    def test_not_ipv4(self):
        raw = b"\x60" + b"\x00" * 19  # version 6
        with pytest.raises(ValueError, match="Not IPv4"):
            parse_ip_header(raw)


class TestParseTCP:
    def test_valid_header(self):
        raw = build_raw_packet(src_port=12345, dst_port=443)
        tcp_offset = ETH_HEADER_LEN + 20
        h = parse_tcp_header(raw[tcp_offset:])
        assert h.src_port == 12345
        assert h.dst_port == 443

    def test_too_short(self):
        with pytest.raises(ValueError, match="too short"):
            parse_tcp_header(b"\x00" * 10)


class TestPacketCapture:
    def test_load_pcap_bytes(self, pcap_bytes):
        cap = PacketCapture()
        packets = cap.load_pcap_bytes(pcap_bytes)
        assert len(packets) == 3

    def test_pcap_too_short(self):
        cap = PacketCapture()
        with pytest.raises(ValueError, match="too short"):
            cap.load_pcap_bytes(b"\x00" * 10)

    def test_pcap_bad_magic(self):
        cap = PacketCapture()
        bad = b"\x00\x00\x00\x00" + b"\x00" * 20
        with pytest.raises(ValueError, match="Invalid PCAP"):
            cap.load_pcap_bytes(bad)

    def test_packet_summary(self, sample_packet):
        cap = PacketCapture()
        s = cap.packet_summary(sample_packet)
        assert s["src_ip"] == "192.168.1.10"
        assert s["dst_ip"] == "10.0.0.1"
        assert s["src_port"] == 54321
        assert s["dst_port"] == 80
        assert "payload_length" in s

    def test_attach_interface(self):
        cap = PacketCapture()
        result = cap.attach_interface("wlan0", "tcp port 443")
        assert result["status"] == "configured"
        assert result["interface"] == "wlan0"

    def test_parsed_packet_no_layers(self):
        pkt = ParsedPacket(timestamp=0.0, raw_data=b"\x00" * 4)
        cap = PacketCapture()
        s = cap.packet_summary(pkt)
        assert "src_ip" not in s


# ═══════════════════════════════════════════════════════════════════
# DISSECTOR MODULE
# ═══════════════════════════════════════════════════════════════════


class TestDissectionResult:
    def test_is_cleartext_http(self):
        r = DissectionResult(protocol=AppProtocol.HTTP, confidence=0.9, method="sig")
        assert r.is_cleartext is True

    def test_is_cleartext_https(self):
        r = DissectionResult(protocol=AppProtocol.HTTPS, confidence=0.9, method="port")
        assert r.is_cleartext is False

    def test_is_cleartext_ssh(self):
        r = DissectionResult(protocol=AppProtocol.SSH, confidence=0.9, method="sig")
        assert r.is_cleartext is False

    def test_summary(self):
        r = DissectionResult(
            protocol=AppProtocol.HTTP, confidence=0.95, method="signature"
        )
        s = r.summary()
        assert s["protocol"] == "http"
        assert s["confidence"] == 0.95
        assert s["cleartext"] is True


class TestProtocolDissector:
    def test_dissect_http_request(self, sample_packet):
        d = ProtocolDissector()
        result = d.dissect(sample_packet)
        assert result.protocol == AppProtocol.HTTP
        assert result.confidence >= 0.9
        assert result.method == "signature"

    def test_dissect_ssh_banner(self, ssh_packet):
        d = ProtocolDissector()
        result = d.dissect(ssh_packet)
        assert result.protocol == AppProtocol.SSH
        assert result.confidence >= 0.9

    def test_dissect_by_port_only(self):
        pkt = ParsedPacket(
            timestamp=0.0,
            raw_data=b"",
            tcp=TCPHeader(
                src_port=54321,
                dst_port=443,
                seq_num=0,
                ack_num=0,
                data_offset=5,
                flags=0,
                window_size=0,
                checksum=0,
                urgent_ptr=0,
            ),
        )
        d = ProtocolDissector()
        result = d.dissect(pkt)
        assert result.protocol == AppProtocol.HTTPS
        assert result.method == "port"

    def test_dissect_unknown(self):
        pkt = ParsedPacket(timestamp=0.0, raw_data=b"", payload=b"random binary data")
        d = ProtocolDissector()
        result = d.dissect(pkt)
        assert result.protocol == AppProtocol.UNKNOWN

    def test_dissect_many(self, packet_batch):
        d = ProtocolDissector()
        results = d.dissect_many(packet_batch)
        assert len(results) == 3

    def test_stats(self, sample_packet, ssh_packet):
        d = ProtocolDissector()
        d.dissect(sample_packet)
        d.dissect(ssh_packet)
        stats = d.get_stats()
        assert stats["http"] == 1
        assert stats["ssh"] == 1

    def test_reset_stats(self, sample_packet):
        d = ProtocolDissector()
        d.dissect(sample_packet)
        d.reset_stats()
        assert d.get_stats() == {}

    def test_prefer_signature_over_port(self, sample_packet):
        d = ProtocolDissector(prefer_signature=True)
        result = d.dissect(sample_packet)
        assert result.method == "signature"

    def test_prefer_port_over_signature(self, sample_packet):
        d = ProtocolDissector(prefer_signature=False)
        result = d.dissect(sample_packet)
        assert result.method == "port"

    def test_http_response_signature(self):
        pkt = ParsedPacket(
            timestamp=0.0,
            raw_data=b"",
            tcp=TCPHeader(
                src_port=80,
                dst_port=54321,
                seq_num=0,
                ack_num=0,
                data_offset=5,
                flags=0,
                window_size=0,
                checksum=0,
                urgent_ptr=0,
            ),
            payload=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
        )
        d = ProtocolDissector()
        result = d.dissect(pkt)
        assert result.protocol == AppProtocol.HTTP

    def test_ftp_banner(self):
        pkt = ParsedPacket(
            timestamp=0.0,
            raw_data=b"",
            tcp=TCPHeader(
                src_port=21,
                dst_port=54321,
                seq_num=0,
                ack_num=0,
                data_offset=5,
                flags=0,
                window_size=0,
                checksum=0,
                urgent_ptr=0,
            ),
            payload=b"220 Welcome to FTP server\r\n",
        )
        d = ProtocolDissector()
        result = d.dissect(pkt)
        assert result.protocol == AppProtocol.FTP

    def test_redis_protocol(self):
        pkt = ParsedPacket(
            timestamp=0.0,
            raw_data=b"",
            tcp=TCPHeader(
                src_port=54321,
                dst_port=6379,
                seq_num=0,
                ack_num=0,
                data_offset=5,
                flags=0,
                window_size=0,
                checksum=0,
                urgent_ptr=0,
            ),
            payload=b"*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n",
        )
        d = ProtocolDissector()
        result = d.dissect(pkt)
        assert result.protocol == AppProtocol.REDIS


# ═══════════════════════════════════════════════════════════════════
# DETECTOR MODULE
# ═══════════════════════════════════════════════════════════════════


class TestRedact:
    def test_redact_long(self):
        assert _redact("SuperSecretPassword") == "Supe************"

    def test_redact_short(self):
        assert _redact("abc") == "abc"

    def test_redact_exact_keep(self):
        assert _redact("abcd") == "abcd"


class TestCredentialFinding:
    def test_summary(self):
        f = CredentialFinding(
            credential_type=CredentialType.PASSWORD,
            severity=Severity.CRITICAL,
            matched_value="SuperSecret123",
            context="password=Super...",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=1234,
            dst_port=80,
        )
        s = f.summary()
        assert s["type"] == "password"
        assert s["severity"] == "critical"
        assert s["src"] == "10.0.0.1:1234"

    def test_summary_no_ip(self):
        f = CredentialFinding(
            credential_type=CredentialType.API_KEY,
            severity=Severity.HIGH,
            matched_value="AKIAXXXX",
            context="api_key=AKI...",
        )
        s = f.summary()
        assert s["src"] is None


class TestSeverityMap:
    def test_all_types_mapped(self):
        for ct in CredentialType:
            assert ct in SEVERITY_MAP


class TestCredentialDetector:
    def test_detect_password(self):
        d = CredentialDetector()
        findings = d.scan_payload(b"username=admin&password=SuperSecret123!")
        types = [f.credential_type for f in findings]
        assert CredentialType.PASSWORD in types

    def test_detect_bearer_token(self):
        d = CredentialDetector()
        findings = d.scan_payload(
            b"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        )
        types = [f.credential_type for f in findings]
        assert CredentialType.BEARER_TOKEN in types

    def test_detect_basic_auth(self):
        d = CredentialDetector()
        findings = d.scan_payload(b"Authorization: Basic YWRtaW46cGFzc3dvcmQ=")
        types = [f.credential_type for f in findings]
        assert CredentialType.BASIC_AUTH in types

    def test_detect_aws_key(self):
        d = CredentialDetector()
        findings = d.scan_payload(b"aws_access_key_id=AKIAIOSFODNN7EXAMPLE")
        types = [f.credential_type for f in findings]
        assert CredentialType.AWS_KEY in types

    def test_detect_database_uri(self):
        d = CredentialDetector()
        findings = d.scan_payload(b"postgres://admin:password@db.example.com:5432/mydb")
        types = [f.credential_type for f in findings]
        assert CredentialType.DATABASE_URI in types

    def test_no_findings_clean_payload(self):
        d = CredentialDetector()
        findings = d.scan_payload(b"Hello world, this is normal traffic")
        assert len(findings) == 0

    def test_scan_packet(self, credential_packet):
        d = CredentialDetector()
        findings = d.scan_packet(credential_packet)
        assert len(findings) > 0
        assert findings[0].src_ip == "172.16.0.50"
        assert findings[0].timestamp == 1002.0

    def test_scan_packet_no_payload(self):
        pkt = ParsedPacket(timestamp=0.0, raw_data=b"")
        d = CredentialDetector()
        assert d.scan_packet(pkt) == []

    def test_scan_many(self, packet_batch):
        d = CredentialDetector()
        findings = d.scan_many(packet_batch)
        assert len(findings) >= 1

    def test_accumulation(self, credential_packet):
        d = CredentialDetector()
        d.scan_packet(credential_packet)
        assert len(d.get_findings()) > 0
        d.clear()
        assert len(d.get_findings()) == 0

    def test_stats(self, credential_packet):
        d = CredentialDetector()
        d.scan_packet(credential_packet)
        s = d.stats()
        assert s["total"] > 0
        assert "by_type" in s

    def test_redact_disabled(self):
        d = CredentialDetector(redact=False)
        findings = d.scan_payload(b"password=VeryLongSecretPassword123")
        for f in findings:
            assert "***" not in f.matched_value


# ═══════════════════════════════════════════════════════════════════
# ANOMALY MODULE
# ═══════════════════════════════════════════════════════════════════


class TestTrafficBaseline:
    def test_empty(self):
        b = TrafficBaseline()
        assert b.count == 0
        assert b.mean == 0.0
        assert b.stddev == 0.0

    def test_single_value(self):
        b = TrafficBaseline()
        b.update(10.0)
        assert b.count == 1
        assert b.mean == 10.0
        assert b.min_val == 10.0
        assert b.max_val == 10.0

    def test_multiple_values(self):
        b = TrafficBaseline()
        for v in [10, 20, 30]:
            b.update(v)
        assert b.count == 3
        assert b.mean == 20.0

    def test_not_anomalous_few_samples(self):
        b = TrafficBaseline()
        for v in [10, 10, 10]:
            b.update(v)
        assert b.is_anomalous(1000) is False  # <5 samples

    def test_anomalous_after_baseline(self):
        b = TrafficBaseline()
        for v in [10, 10, 10, 10, 10, 10, 10]:
            b.update(v)
        assert b.is_anomalous(100) is True
        assert b.is_anomalous(10) is False


class TestAnomaly:
    def test_summary(self):
        a = Anomaly(
            anomaly_type=AnomalyType.PORT_SCAN,
            description="Port scan detected",
            score=0.8,
            src_ip="10.0.0.1",
        )
        s = a.summary()
        assert s["type"] == "port_scan"
        assert s["score"] == 0.8


class TestAnomalyDetector:
    def test_new_connection(self, sample_packet):
        d = AnomalyDetector()
        anomalies = d.analyze(sample_packet)
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.NEW_CONNECTION in types

    def test_no_double_new_connection(self, sample_packet):
        d = AnomalyDetector()
        d.analyze(sample_packet)
        anomalies2 = d.analyze(sample_packet)
        types2 = [a.anomaly_type for a in anomalies2]
        assert AnomalyType.NEW_CONNECTION not in types2

    def test_unusual_port(self):
        pkt = ParsedPacket(
            timestamp=100.0,
            raw_data=b"",
            ip=IPHeader(
                version=4,
                ihl=5,
                tos=0,
                total_length=60,
                identification=0,
                flags=0,
                fragment_offset=0,
                ttl=64,
                protocol=PROTO_TCP,
                checksum=0,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
            ),
            tcp=TCPHeader(
                src_port=54321,
                dst_port=31337,
                seq_num=0,
                ack_num=0,
                data_offset=5,
                flags=0,
                window_size=0,
                checksum=0,
                urgent_ptr=0,
            ),
        )
        d = AnomalyDetector()
        anomalies = d.analyze(pkt)
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.UNUSUAL_PORT in types

    def test_common_port_not_unusual(self, sample_packet):
        # port 80 is common
        d = AnomalyDetector()
        anomalies = d.analyze(sample_packet)
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.UNUSUAL_PORT not in types

    def test_analyze_many(self, packet_batch):
        d = AnomalyDetector()
        anomalies = d.analyze_many(packet_batch)
        assert len(anomalies) > 0

    def test_reset(self, sample_packet):
        d = AnomalyDetector()
        d.analyze(sample_packet)
        d.reset()
        assert d.anomalies == []
        assert d.get_baselines() == {}

    def test_baselines(self, sample_packet):
        d = AnomalyDetector()
        d.analyze(sample_packet)
        bl = d.get_baselines()
        assert len(bl) > 0

    def test_no_flow_key_without_ip(self):
        pkt = ParsedPacket(timestamp=0.0, raw_data=b"\x00" * 14)
        d = AnomalyDetector()
        anomalies = d.analyze(pkt)
        assert anomalies == []


# ═══════════════════════════════════════════════════════════════════
# TARGET MODULE
# ═══════════════════════════════════════════════════════════════════


class TestGuessOS:
    def test_linux(self):
        assert _guess_os(64) == "Linux/Unix"

    def test_windows(self):
        assert _guess_os(128) == "Windows"

    def test_low_ttl(self):
        assert _guess_os(1) == "Unknown/Custom"

    def test_high_ttl(self):
        assert _guess_os(255) == "Solaris/AIX"


class TestServiceInfo:
    def test_update(self):
        s = ServiceInfo(
            port=80, protocol="tcp", first_seen=100.0, last_seen=100.0, packet_count=1
        )
        s.update(200.0)
        assert s.last_seen == 200.0
        assert s.packet_count == 2

    def test_update_earlier(self):
        s = ServiceInfo(
            port=80, protocol="tcp", first_seen=100.0, last_seen=200.0, packet_count=2
        )
        s.update(50.0)
        assert s.first_seen == 50.0


class TestHostProfile:
    def test_add_service(self):
        h = HostProfile(ip="10.0.0.1")
        svc = h.add_service(80, "tcp", timestamp=100.0)
        assert svc.port == 80
        assert 80 in h.services

    def test_add_service_update(self):
        h = HostProfile(ip="10.0.0.1")
        h.add_service(80, "tcp", timestamp=100.0)
        h.add_service(80, "tcp", timestamp=200.0)
        assert h.services[80].packet_count == 2

    def test_update_timing(self):
        h = HostProfile(ip="10.0.0.1")
        h.update_timing(100.0)
        h.update_timing(200.0)
        assert h.first_seen == 100.0
        assert h.last_seen == 200.0
        assert h.total_packets == 2

    def test_add_ttl(self):
        h = HostProfile(ip="10.0.0.1")
        h.add_ttl(64)
        assert "Linux/Unix" in h.os_hints
        h.add_ttl(128)
        assert "Windows" in h.os_hints
        assert len(h.os_hints) == 2

    def test_summary(self):
        h = HostProfile(ip="10.0.0.1")
        h.add_service(80, "tcp")
        h.add_service(443, "tcp")
        s = h.summary()
        assert s["ip"] == "10.0.0.1"
        assert len(s["services"]) == 2


class TestTargetIdentifier:
    def test_process_packet(self, sample_packet):
        ti = TargetIdentifier()
        updated = ti.process(sample_packet)
        assert len(updated) == 2  # src and dst host

    def test_get_host(self, sample_packet):
        ti = TargetIdentifier()
        ti.process(sample_packet)
        host = ti.get_host("192.168.1.10")
        assert host is not None
        assert host.ip == "192.168.1.10"

    def test_get_all_hosts(self, sample_packet):
        ti = TargetIdentifier()
        ti.process(sample_packet)
        hosts = ti.get_all_hosts()
        assert len(hosts) == 2

    def test_process_many(self, packet_batch):
        ti = TargetIdentifier()
        result = ti.process_many(packet_batch)
        assert len(result) >= 2

    def test_peer_tracking(self, sample_packet):
        ti = TargetIdentifier()
        ti.process(sample_packet)
        src = ti.get_host("192.168.1.10")
        assert "10.0.0.1" in src.peers

    def test_services_by_port(self, sample_packet):
        ti = TargetIdentifier()
        ti.process(sample_packet)
        results = ti.get_services_by_port(80)
        assert len(results) >= 1

    def test_reset(self, sample_packet):
        ti = TargetIdentifier()
        ti.process(sample_packet)
        ti.reset()
        assert ti.get_all_hosts() == []


# ═══════════════════════════════════════════════════════════════════
# REPORTER MODULE
# ═══════════════════════════════════════════════════════════════════


class TestReportSection:
    def test_add(self):
        s = ReportSection(title="Test")
        s.add({"key": "value"})
        assert s.count == 1

    def test_empty(self):
        s = ReportSection(title="Empty")
        assert s.count == 0


class TestTrafficReport:
    def test_to_dict(self):
        r = TrafficReport(packet_count=100, duration_seconds=10.0)
        d = r.to_dict()
        assert d["packet_count"] == 100
        assert d["duration_seconds"] == 10.0

    def test_add_section(self):
        r = TrafficReport()
        r.add_section(ReportSection(title="Protos"))
        assert len(r.sections) == 1


class TestTrafficReporter:
    def test_build_report_empty(self):
        r = TrafficReporter()
        report = r.build_report(packet_count=0)
        assert report.packet_count == 0
        assert report.sections == []

    def test_build_report_with_dissections(self):
        d1 = DissectionResult(protocol=AppProtocol.HTTP, confidence=0.9, method="sig")
        d2 = DissectionResult(protocol=AppProtocol.SSH, confidence=0.9, method="sig")
        r = TrafficReporter()
        report = r.build_report(dissections=[d1, d2], packet_count=2)
        assert len(report.sections) == 1
        assert report.sections[0].title == "Protocol Analysis"

    def test_build_report_with_credentials(self):
        cf = CredentialFinding(
            credential_type=CredentialType.PASSWORD,
            severity=Severity.CRITICAL,
            matched_value="***",
            context="***",
        )
        r = TrafficReporter()
        report = r.build_report(credentials=[cf], packet_count=1)
        assert any(s.title == "Credential Detections" for s in report.sections)

    def test_render_json(self):
        r = TrafficReporter(output_format=OutputFormat.JSON)
        report = r.build_report(packet_count=5)
        output = r.render(report)
        parsed = json.loads(output)
        assert parsed["packet_count"] == 5

    def test_render_markdown(self):
        d1 = DissectionResult(protocol=AppProtocol.HTTP, confidence=0.9, method="sig")
        r = TrafficReporter(output_format=OutputFormat.TABLE)
        report = r.build_report(dissections=[d1], packet_count=1)
        output = r.render(report)
        assert "# Lamprey" in output
        assert "Protocol Analysis" in output

    def test_render_csv(self):
        d1 = DissectionResult(protocol=AppProtocol.HTTP, confidence=0.9, method="sig")
        r = TrafficReporter(output_format=OutputFormat.CSV)
        report = r.build_report(dissections=[d1], packet_count=1)
        output = r.render(report)
        assert "Protocol Analysis" in output

    def test_render_yaml(self):
        d1 = DissectionResult(protocol=AppProtocol.HTTP, confidence=0.9, method="sig")
        r = TrafficReporter(output_format=OutputFormat.YAML)
        report = r.build_report(dissections=[d1], packet_count=1)
        output = r.render(report)
        assert "title:" in output


# ═══════════════════════════════════════════════════════════════════
# SERVER MODULE
# ═══════════════════════════════════════════════════════════════════


class TestWSMessage:
    def test_to_json(self):
        m = WSMessage(event="packet", data={"src": "10.0.0.1"})
        j = json.loads(m.to_json())
        assert j["event"] == "packet"
        assert j["data"]["src"] == "10.0.0.1"

    def test_from_json(self):
        raw = '{"event": "alert", "data": {"level": "high"}}'
        m = WSMessage.from_json(raw)
        assert m.event == "alert"
        assert m.data["level"] == "high"

    def test_roundtrip(self):
        m = WSMessage(event="test", data={"x": 1}, timestamp=123.456)
        m2 = WSMessage.from_json(m.to_json())
        assert m2.event == m.event
        assert m2.timestamp == m.timestamp


class TestWSClient:
    def test_subscribe(self):
        c = WSClient(client_id="c1")
        c.subscribe("packet")
        assert c.is_subscribed("packet") is True
        assert c.is_subscribed("alert") is False

    def test_unsubscribe(self):
        c = WSClient(client_id="c1")
        c.subscribe("packet")
        c.unsubscribe("packet")
        assert c.is_subscribed("packet") is True  # empty set = all

    def test_no_subscriptions_means_all(self):
        c = WSClient(client_id="c1")
        assert c.is_subscribed("anything") is True


class TestStreamServer:
    def test_add_remove_client(self):
        s = StreamServer()
        s.add_client("c1")
        assert s.get_client_count() == 1
        s.remove_client("c1")
        assert s.get_client_count() == 0

    def test_remove_nonexistent(self):
        s = StreamServer()
        assert s.remove_client("nope") is False

    def test_broadcast(self):
        s = StreamServer()
        s.add_client("c1")
        s.add_client("c2")
        msg = WSMessage(event="packet", data={"x": 1})
        recipients = s.broadcast(msg)
        assert len(recipients) == 2

    def test_broadcast_filtered(self):
        s = StreamServer()
        c = s.add_client("c1")
        c.subscribe("alert")
        s.add_client("c2")  # no filter = receives all

        msg = WSMessage(event="packet", data={})
        recipients = s.broadcast(msg)
        assert "c1" not in recipients
        assert "c2" in recipients

    def test_message_log(self):
        s = StreamServer()
        s.add_client("c1")
        s.broadcast(WSMessage(event="e1"))
        s.broadcast(WSMessage(event="e2"))
        log = s.get_message_log()
        assert len(log) == 2

    def test_server_info(self):
        s = StreamServer(host="0.0.0.0", port=9999)
        info = s.get_server_info()
        assert info["host"] == "0.0.0.0"
        assert info["port"] == 9999
        assert info["running"] is False

    def test_start_stop(self):
        s = StreamServer()
        info = s.start()
        assert info["running"] is True
        info = s.stop()
        assert info["running"] is False
        assert s.get_client_count() == 0


# ═══════════════════════════════════════════════════════════════════
# CLI MODULE
# ═══════════════════════════════════════════════════════════════════


class TestCLI:
    def test_version(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "Lamprey" in result.output

    def test_analyze_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["analyze", "--help"])
        assert result.exit_code == 0
        assert "PCAP" in result.output

    def test_credentials_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["credentials", "--help"])
        assert result.exit_code == 0

    def test_hosts_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["hosts", "--help"])
        assert result.exit_code == 0

    def test_serve_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["serve", "--help"])
        assert result.exit_code == 0

    def test_analyze_pcap(self, tmp_path, pcap_bytes):
        pcap_file = tmp_path / "test.pcap"
        pcap_file.write_bytes(pcap_bytes)
        runner = CliRunner()
        result = runner.invoke(main, ["analyze", str(pcap_file)])
        assert result.exit_code == 0
        assert "Loaded" in result.output

    def test_credentials_pcap(self, tmp_path, pcap_bytes):
        pcap_file = tmp_path / "test.pcap"
        pcap_file.write_bytes(pcap_bytes)
        runner = CliRunner()
        result = runner.invoke(main, ["credentials", str(pcap_file)])
        assert result.exit_code == 0

    def test_hosts_pcap(self, tmp_path, pcap_bytes):
        pcap_file = tmp_path / "test.pcap"
        pcap_file.write_bytes(pcap_bytes)
        runner = CliRunner()
        result = runner.invoke(main, ["hosts", str(pcap_file)])
        assert result.exit_code == 0
        assert "Discovered" in result.output or "No hosts" in result.output
