# 🕵️ LocalNetSpy

A passive local-network monitor and packet analyser built with Python 3 and Scapy.
Displays a live Streamlit dashboard showing connected devices, traffic graphs,
DNS queries, and new-device alerts.

---

## ⚠️ Legal & Ethical Warning

> **This tool must ONLY be used on networks and devices YOU OWN or have
> EXPLICIT WRITTEN permission to monitor.**
>
> Unauthorised packet capture on public networks or devices you do not own
> is **illegal** in most jurisdictions, including under:
> - The Computer Fraud and Abuse Act (USA)
> - The Computer Misuse Act (UK)
> - GDPR / national equivalents (EU)
>
> The authors accept NO responsibility for misuse. Use responsibly.

---

## Features

| Feature | Details |
|---|---|
| Device discovery | ARP scan + passive ARP monitoring |
| Packet parsing | IP, TCP, UDP, ICMP, DNS, HTTP headers |
| Per-device stats | Bytes sent/received, protocol breakdown |
| Web dashboard | Streamlit — live graphs, device list, DNS top-list |
| New device alerts | Visual alert + log entry on first sight |
| SQLite storage | Persistent across runs |
| Graceful shutdown | Ctrl+C restores ARP tables (if MITM active) |
| ⚠️ MITM mode | ARP spoofing — **own devices only** |

---

## Installation (macOS)

### 1. Prerequisites

```bash
# Homebrew (if not installed)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Python 3.10+
brew install python

# libpcap is included on macOS — no extras needed
```

### 2. Clone / download the project

```bash
git clone https://github.com/yourname/localnetspy.git
cd localnetspy
```

### 3. Create a virtual environment (recommended)

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Python dependencies

```bash
pip install -r requirements.txt
```

> **Note:** `netifaces` sometimes needs a compiler:
> `brew install gcc` if the pip install fails.

---

## Finding Your Network Interface

### macOS

```bash
ifconfig
# Look for en0 (WiFi) or en1 (Ethernet)
# The active interface will have an inet address like 192.168.x.x

networksetup -listallhardwareports
```

Common macOS interfaces:
- `en0` — Wi-Fi
- `en1` — Thunderbolt / USB Ethernet
- `lo0` — Loopback (not useful for sniffing)

### Linux

```bash
ip link show
# or
ifconfig -a
```

---

## Running

### Basic usage (auto-detects interface)

```bash
sudo python main.py
```

### Specify interface and subnet

```bash
sudo python main.py -i en0 -s 192.168.1.0/24
```

### Passive sniff only (no ARP scan)

```bash
sudo python main.py --passive-only
```

### No dashboard (CLI only)

```bash
sudo python main.py --no-dashboard
```

### Dashboard only (no root needed)

```bash
# Run sniffer first in another terminal, then:
streamlit run dashboard.py
```

Open your browser at: **http://localhost:8501**

---

## Advanced: ARP Spoof / MITM Mode

> **⚠️ WARNING — ONLY USE ON YOUR OWN DEVICES ⚠️**
>
> ARP spoofing redirects another device's traffic through your machine.
> This is a criminal offence if used without permission.

```bash
sudo python main.py -i en0 --mitm 192.168.1.50 --gateway 192.168.1.1
```

The tool will:
1. Poison the ARP cache of `192.168.1.50` and the gateway
2. Enable IP forwarding so traffic still flows normally
3. Restore ARP tables on exit (Ctrl+C)

---

## Safe Testing with Virtual Machines

The safest way to test this tool without touching anyone else's traffic:

### Option A — UTM / VirtualBox on macOS

1. Create 2–3 VMs (Kali Linux, Ubuntu, Windows)
2. Set all VM network adapters to **"Host-Only"** or **"Internal Network"**
3. Run LocalNetSpy inside one VM (or on the host watching the host-only interface)

### Option B — Docker network

```bash
docker network create testnet
docker run -d --network testnet --name victim1 nginx
docker run -d --network testnet --name victim2 alpine sleep 3600
# Then sniff on the docker bridge interface (docker0 on Linux)
sudo python main.py -i docker0 -s 172.17.0.0/24
```

### Option C — macOS vmnet interfaces

```bash
# List vmnet interfaces
ifconfig | grep vmnet
# Use with -i vmnet8 etc.
```

---

## Project Structure

```
localnetspy/
├── main.py          ← Entry point, CLI, orchestration
├── sniffer.py       ← Scapy packet capture engine
├── dashboard.py     ← Streamlit web dashboard
├── utils.py         ← ARP scan, MAC vendor lookup, helpers
├── database.py      ← SQLite persistence layer
├── requirements.txt
└── README.md
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Operation not permitted` | Run with `sudo` |
| `No such device en0` | Run `ifconfig` and pick the right interface |
| `ModuleNotFoundError: scapy` | `pip install scapy` (inside venv) |
| Dashboard shows "Sniffer STOPPED" | Open a second terminal: `sudo python main.py` |
| ARP scan returns no devices | Check subnet with `ipconfig getifaddr en0` |
| `netifaces` build fails | `brew install gcc && pip install netifaces` |

---

## License

MIT License. Use responsibly and legally.
