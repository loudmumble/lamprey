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
ExecStart=/usr/local/bin/lamprey stream --iface eth0 --host 0.0.0.0 --port 8420
Restart=always
User=root
# Lamprey needs root or CAP_NET_RAW for live sniffing

[Install]
WantedBy=multi-user.target
```

## 4. Cross-Compiling for Raspberry Pi
If you are building on a x86_64 machine:
```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o build/lamprey-arm64 ./cmd/lamprey
scp build/lamprey-arm64 pi@raspberrypi.local:/usr/local/bin/lamprey
```

## 5. Visualizing Network-Wide Traffic
Connect your browser to `http://<pi_ip>:8420` to view the real-time IDS dashboard.
