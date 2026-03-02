"""Target identification and host profiling.

Builds host profiles from observed traffic, tracking services,
operating system hints, and communication patterns.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from lamprey.capture import ParsedPacket


@dataclass
class ServiceInfo:
    """A detected service on a target host."""

    port: int
    protocol: str  # "tcp" or "udp"
    service_name: Optional[str] = None
    banner: Optional[str] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    packet_count: int = 0

    def update(self, timestamp: float) -> None:
        """Update timestamps and packet count."""
        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
        if self.last_seen is None or timestamp > self.last_seen:
            self.last_seen = timestamp
        self.packet_count += 1


# TTL ranges commonly associated with OS families
TTL_OS_MAP: list[tuple[range, str]] = [
    (range(0, 33), "Unknown/Custom"),
    (range(33, 65), "Linux/Unix"),
    (range(65, 129), "Windows"),
    (range(129, 256), "Solaris/AIX"),
]


def _guess_os(ttl: int) -> str:
    """Guess OS family from IP TTL value."""
    for r, os_name in TTL_OS_MAP:
        if ttl in r:
            return os_name
    return "Unknown"


@dataclass
class HostProfile:
    """Profile of a discovered network host."""

    ip: str
    services: dict[int, ServiceInfo] = field(default_factory=dict)
    os_hints: list[str] = field(default_factory=list)
    ttl_values: list[int] = field(default_factory=list)
    mac_address: Optional[str] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    total_packets: int = 0
    peers: set[str] = field(default_factory=set)  # IPs this host communicated with

    def add_service(
        self,
        port: int,
        protocol: str = "tcp",
        service_name: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> ServiceInfo:
        """Register a service on this host."""
        if port not in self.services:
            self.services[port] = ServiceInfo(
                port=port,
                protocol=protocol,
                service_name=service_name,
                first_seen=timestamp,
                last_seen=timestamp,
                packet_count=1,
            )
        else:
            svc = self.services[port]
            if timestamp:
                svc.update(timestamp)
            if service_name and not svc.service_name:
                svc.service_name = service_name
        return self.services[port]

    def update_timing(self, timestamp: float) -> None:
        """Update host first/last seen timestamps."""
        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
        if self.last_seen is None or timestamp > self.last_seen:
            self.last_seen = timestamp
        self.total_packets += 1

    def add_ttl(self, ttl: int) -> None:
        """Record a TTL observation and update OS hints."""
        self.ttl_values.append(ttl)
        os_guess = _guess_os(ttl)
        if os_guess not in self.os_hints:
            self.os_hints.append(os_guess)

    def summary(self) -> dict:
        """Return a structured summary of this host."""
        return {
            "ip": self.ip,
            "mac": self.mac_address,
            "os_hints": self.os_hints,
            "services": [
                {
                    "port": s.port,
                    "protocol": s.protocol,
                    "service": s.service_name,
                    "packets": s.packet_count,
                }
                for s in sorted(self.services.values(), key=lambda s: s.port)
            ],
            "peers": sorted(self.peers),
            "total_packets": self.total_packets,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class TargetIdentifier:
    """Builds host profiles from observed network traffic.

    Processes packets to discover hosts, their services, and
    communication patterns.
    """

    def __init__(self) -> None:
        self.hosts: dict[str, HostProfile] = {}

    def process(self, packet: ParsedPacket) -> list[HostProfile]:
        """Process a single packet to update host profiles.

        Args:
            packet: A parsed packet.

        Returns:
            List of HostProfile objects updated by this packet.
        """
        updated = []

        if not packet.ip:
            return updated

        # Process source host
        src = self._get_or_create(packet.ip.src_ip)
        src.update_timing(packet.timestamp)
        src.add_ttl(packet.ip.ttl)
        src.peers.add(packet.ip.dst_ip)
        if packet.ethernet:
            src.mac_address = packet.ethernet.src_mac
        if packet.tcp:
            src.add_service(
                port=packet.tcp.src_port,
                protocol="tcp",
                timestamp=packet.timestamp,
            )
        updated.append(src)

        # Process destination host
        dst = self._get_or_create(packet.ip.dst_ip)
        dst.update_timing(packet.timestamp)
        dst.peers.add(packet.ip.src_ip)
        if packet.ethernet:
            dst.mac_address = packet.ethernet.dst_mac
        if packet.tcp:
            dst.add_service(
                port=packet.tcp.dst_port,
                protocol="tcp",
                timestamp=packet.timestamp,
            )
        updated.append(dst)

        return updated

    def process_many(self, packets: list[ParsedPacket]) -> dict[str, HostProfile]:
        """Process multiple packets."""
        for pkt in packets:
            self.process(pkt)
        return dict(self.hosts)

    def get_host(self, ip: str) -> Optional[HostProfile]:
        """Get a host profile by IP."""
        return self.hosts.get(ip)

    def get_all_hosts(self) -> list[HostProfile]:
        """Return all discovered host profiles."""
        return list(self.hosts.values())

    def get_services_by_port(self, port: int) -> list[tuple[str, ServiceInfo]]:
        """Find all hosts running a service on a given port."""
        results = []
        for ip, host in self.hosts.items():
            if port in host.services:
                results.append((ip, host.services[port]))
        return results

    def reset(self) -> None:
        """Clear all discovered hosts."""
        self.hosts.clear()

    def _get_or_create(self, ip: str) -> HostProfile:
        """Get or create a host profile."""
        if ip not in self.hosts:
            self.hosts[ip] = HostProfile(ip=ip)
        return self.hosts[ip]
