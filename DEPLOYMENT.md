# Lamprey: Network-Wide Deployment Guide

This guide covers advanced deployment strategies for using Lamprey as a persistent network sensor on low-power devices like Raspberry Pi.

## 1. SPAN/Mirror Port Configuration (Recommended)
This is the standard "Passive IDS" deployment.

1.  **Hardware**: Raspberry Pi 4/5 (4GB+ RAM recommended for high-volume traffic).
2.  **Managed Switch**: A switch that supports Port Mirroring (e.g., Ubiquiti UniFi, TP-Link JetStream, Cisco Catalyst).
3.  **Setup**:
    - Select the port connected to your Router/Gateway as the **Source**.
    - Select the port connected to your Raspberry Pi as the **Destination**.
    - All traffic entering/leaving your network will now be copied to the Pi.

## 2. Interface Preparation
On the Raspberry Pi, ensure the interface is in promiscuous mode:
```bash
sudo ip link set eth0 promisc on
```

## 3. Running Lamprey as a Service
Create a systemd service file at `/etc/systemd/system/lamprey.service`:

```ini
[Unit]
Description=Lamprey Network IDS
After=network.target

[Service]
Environment="LAMPREY_STREAM_TOKEN=change-me-to-a-strong-random-token"
ExecStart=/usr/local/bin/lamprey stream --iface eth0 --host 0.0.0.0 --port 8420 --tls-cert /etc/lamprey/cert.pem --tls-key /etc/lamprey/key.pem
Restart=always
DynamicUser=yes
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
# Lamprey only requires CAP_NET_RAW for live sniffing — avoid running as root.
# Always set LAMPREY_STREAM_TOKEN (or --token) and --tls-cert/--tls-key when binding 0.0.0.0.

[Install]
WantedBy=multi-user.target
```

## 4. Cross-Compiling for Raspberry Pi
If you are building on a x86_64 machine:
```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o build/lamprey-arm64 .
scp build/lamprey-arm64 pi@raspberrypi.local:/usr/local/bin/lamprey
```

## 5. Streaming Network-Wide Traffic
Connect a WebSocket client (e.g. `websocat`) to `wss://<pi_ip>:8420/ws` with `Authorization: Bearer <token>` to receive real-time JSON packet and alert events. For a desktop dashboard UI, use the Wails GUI in `gui/`.
