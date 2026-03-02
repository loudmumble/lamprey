"""Statistical anomaly detection for network traffic.

Tracks per-flow and aggregate traffic statistics, detecting deviations
from established baselines using configurable threshold methods.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from lamprey.capture import ParsedPacket


class AnomalyType(str, Enum):
    """Types of detected anomalies."""

    VOLUME_SPIKE = "volume_spike"
    PORT_SCAN = "port_scan"
    NEW_CONNECTION = "new_connection"
    UNUSUAL_PORT = "unusual_port"
    PAYLOAD_SIZE = "payload_size"
    TIMING_ANOMALY = "timing_anomaly"
    PROTOCOL_ANOMALY = "protocol_anomaly"


@dataclass
class TrafficBaseline:
    """Running statistics for a traffic metric."""

    count: int = 0
    total: float = 0.0
    sum_sq: float = 0.0
    min_val: float = float("inf")
    max_val: float = float("-inf")

    def update(self, value: float) -> None:
        """Add a new observation."""
        self.count += 1
        self.total += value
        self.sum_sq += value * value
        self.min_val = min(self.min_val, value)
        self.max_val = max(self.max_val, value)

    @property
    def mean(self) -> float:
        if self.count == 0:
            return 0.0
        return self.total / self.count

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        mean = self.mean
        return (self.sum_sq / self.count) - (mean * mean)

    @property
    def stddev(self) -> float:
        v = self.variance
        if v <= 0:
            return 0.0
        return math.sqrt(v)

    def is_anomalous(self, value: float, threshold: float = 2.0) -> bool:
        """Check if a value deviates beyond threshold standard deviations."""
        if self.count < 5:
            return False  # not enough data
        return abs(value - self.mean) > (threshold * self.stddev)


@dataclass
class Anomaly:
    """A detected traffic anomaly."""

    anomaly_type: AnomalyType
    description: str
    score: float  # 0.0 - 1.0 severity
    flow_key: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    timestamp: Optional[float] = None
    details: dict = field(default_factory=dict)

    def summary(self) -> dict:
        return {
            "type": self.anomaly_type.value,
            "description": self.description,
            "score": round(self.score, 3),
            "flow": self.flow_key,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
        }


def _flow_key(packet: ParsedPacket) -> Optional[str]:
    """Generate a flow identifier from a packet."""
    if not packet.ip or not packet.tcp:
        return None
    return f"{packet.ip.src_ip}:{packet.tcp.src_port}->{packet.ip.dst_ip}:{packet.tcp.dst_port}"


# Common ports that are expected — ports outside this set are "unusual"
COMMON_PORTS = {
    20,
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    465,
    587,
    993,
    995,
    3306,
    5432,
    6379,
    8080,
    8443,
    27017,
}


class AnomalyDetector:
    """Detects statistical anomalies in network traffic flows.

    Maintains running baselines for packet sizes and inter-arrival
    times per flow, flagging deviations.
    """

    def __init__(self, threshold: float = 2.0) -> None:
        """Initialize the detector.

        Args:
            threshold: Standard deviation multiplier for anomaly flagging.
        """
        self.threshold = threshold
        self._size_baselines: dict[str, TrafficBaseline] = defaultdict(TrafficBaseline)
        self._timing_baselines: dict[str, TrafficBaseline] = defaultdict(
            TrafficBaseline
        )
        self._last_timestamp: dict[str, float] = {}
        self._seen_ports: dict[str, set[int]] = defaultdict(set)
        self._known_flows: set[str] = set()
        self.anomalies: list[Anomaly] = []

    def analyze(self, packet: ParsedPacket) -> list[Anomaly]:
        """Analyze a single packet for anomalies.

        Args:
            packet: A parsed packet to analyze.

        Returns:
            List of Anomaly objects detected in this packet.
        """
        results: list[Anomaly] = []
        fk = _flow_key(packet)

        if fk:
            # New connection detection
            if fk not in self._known_flows:
                self._known_flows.add(fk)
                results.append(
                    Anomaly(
                        anomaly_type=AnomalyType.NEW_CONNECTION,
                        description=f"New flow observed: {fk}",
                        score=0.2,
                        flow_key=fk,
                        src_ip=packet.ip.src_ip if packet.ip else None,
                        dst_ip=packet.ip.dst_ip if packet.ip else None,
                        timestamp=packet.timestamp,
                    )
                )

            # Unusual port detection
            if packet.tcp:
                dst_port = packet.tcp.dst_port
                if dst_port not in COMMON_PORTS and dst_port > 1024:
                    results.append(
                        Anomaly(
                            anomaly_type=AnomalyType.UNUSUAL_PORT,
                            description=f"Unusual destination port: {dst_port}",
                            score=0.4,
                            flow_key=fk,
                            src_ip=packet.ip.src_ip if packet.ip else None,
                            dst_ip=packet.ip.dst_ip if packet.ip else None,
                            timestamp=packet.timestamp,
                            details={"port": dst_port},
                        )
                    )

            # Payload size anomaly
            pkt_size = float(len(packet.payload)) if packet.payload else 0.0
            baseline = self._size_baselines[fk]
            if baseline.is_anomalous(pkt_size, self.threshold):
                deviation = abs(pkt_size - baseline.mean) / max(baseline.stddev, 0.001)
                score = min(1.0, deviation / 5.0)
                results.append(
                    Anomaly(
                        anomaly_type=AnomalyType.PAYLOAD_SIZE,
                        description=f"Payload size anomaly in {fk}: {pkt_size:.0f} bytes (mean={baseline.mean:.0f}, stddev={baseline.stddev:.0f})",
                        score=score,
                        flow_key=fk,
                        src_ip=packet.ip.src_ip if packet.ip else None,
                        dst_ip=packet.ip.dst_ip if packet.ip else None,
                        timestamp=packet.timestamp,
                        details={
                            "size": pkt_size,
                            "mean": baseline.mean,
                            "stddev": baseline.stddev,
                        },
                    )
                )
            baseline.update(pkt_size)

            # Timing anomaly
            if fk in self._last_timestamp:
                delta = packet.timestamp - self._last_timestamp[fk]
                if delta >= 0:
                    timing_bl = self._timing_baselines[fk]
                    if timing_bl.is_anomalous(delta, self.threshold):
                        deviation = abs(delta - timing_bl.mean) / max(
                            timing_bl.stddev, 0.001
                        )
                        score = min(1.0, deviation / 5.0)
                        results.append(
                            Anomaly(
                                anomaly_type=AnomalyType.TIMING_ANOMALY,
                                description=f"Timing anomaly in {fk}: delta={delta:.4f}s (mean={timing_bl.mean:.4f}s)",
                                score=score,
                                flow_key=fk,
                                timestamp=packet.timestamp,
                                details={"delta": delta, "mean": timing_bl.mean},
                            )
                        )
                    timing_bl.update(delta)
            self._last_timestamp[fk] = packet.timestamp

            # Port scan detection: many ports from same source
            if packet.ip and packet.tcp:
                src_key = packet.ip.src_ip
                self._seen_ports[src_key].add(packet.tcp.dst_port)
                if len(self._seen_ports[src_key]) > 20:
                    results.append(
                        Anomaly(
                            anomaly_type=AnomalyType.PORT_SCAN,
                            description=f"Possible port scan from {src_key}: {len(self._seen_ports[src_key])} unique ports",
                            score=0.8,
                            src_ip=src_key,
                            timestamp=packet.timestamp,
                            details={"port_count": len(self._seen_ports[src_key])},
                        )
                    )

        self.anomalies.extend(results)
        return results

    def analyze_many(self, packets: list[ParsedPacket]) -> list[Anomaly]:
        """Analyze a batch of packets."""
        all_anomalies = []
        for pkt in packets:
            all_anomalies.extend(self.analyze(pkt))
        return all_anomalies

    def get_baselines(self) -> dict[str, dict]:
        """Return baseline statistics for all flows."""
        result = {}
        for fk, bl in self._size_baselines.items():
            result[fk] = {
                "count": bl.count,
                "mean_size": round(bl.mean, 2),
                "stddev_size": round(bl.stddev, 2),
            }
        return result

    def reset(self) -> None:
        """Reset all baselines and state."""
        self._size_baselines.clear()
        self._timing_baselines.clear()
        self._last_timestamp.clear()
        self._seen_ports.clear()
        self._known_flows.clear()
        self.anomalies.clear()
