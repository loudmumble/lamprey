"""Lamprey — Real-time network traffic analysis companion.

Part of the 11-tool AI Attack Suite. Feeds traffic analysis to Sentinel
for host correlation and Aegis for behavioral detection.
"""

__version__ = "0.3.0b1"
__all__ = [
    "LampreyConfig",
    "PacketCapture",
    "ProtocolDissector",
    "CredentialDetector",
    "AnomalyDetector",
    "TargetIdentifier",
    "TrafficReporter",
]
