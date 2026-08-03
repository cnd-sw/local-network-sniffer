# LocalNetSpy — Run Guide

Commands for watching **your own** network: list who's connected, mark devices
as trusted, and spot newcomers. Run everything from the project directory.

> [!] Authorised use only. Use this on a network you own (your home router or
> your own phone hotspot). Do not run it on hostel / office / public Wi-Fi.

---

## 0. One-time setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Packet capture and ARP scanning need root, so most commands use `sudo`.

---

## 1. The core workflow (what you actually need)

### List everyone on the network

```bash
sudo python main.py --list
```

Scans the network right now, prints every device split into
`[ TRUSTED / KNOWN ]` and `[ UNKNOWN / NEW ]`, then exits.

```
   [UP] = online now   [--] = seen previously (offline)

[ TRUSTED / KNOWN ]  (1)
====================================================================
   [UP] 192.168.1.10   0e:6a:c4:f5:82:64  Apple, Inc.   my-iphone

[ UNKNOWN / NEW ]  (1)
====================================================================
   [UP] 192.168.1.55   de:ad:be:ef:00:01  Samsung ...   -

[!] 1 unknown device(s) online right now. If you don't recognise
    one, change your Wi-Fi password at your router.
```

Each device shows: online/offline, IP, MAC, vendor, hostname, last-seen time.
The **MAC** is the permanent ID you trust on (the IP can change).

### Mark a device as trusted

Once you've identified a device (your phone, laptop, TV), trust it so it stops
showing up under UNKNOWN. Requires the sudo password (only you can change the
trusted list):

```bash
sudo python main.py --mark-known 0e:6a:c4:f5:82:64
```

### Un-trust a device

```bash
sudo python main.py --mark-unknown 0e:6a:c4:f5:82:64
```

### Everyday loop

```
sudo python main.py --list        # who's connected?
# recognise a device? trust it:
sudo python main.py --mark-known <mac>
# see an UNKNOWN device you don't recognise?
#   -> go to your router admin page and change the Wi-Fi password
```

---

## 2. Viewing the stored data

All data lives in `netspy.db` (a SQLite database — not a text file). Read it
with queries:

```bash
# All devices, nicely formatted
sqlite3 -header -column netspy.db \
  "SELECT ip, mac, vendor, hostname, is_known, last_seen FROM devices ORDER BY last_seen DESC;"

# Just the IP addresses
sqlite3 netspy.db "SELECT ip FROM devices;"

# Only trusted devices          (is_known = 1 means trusted)
sqlite3 netspy.db "SELECT ip, mac FROM devices WHERE is_known = 1;"

# Domains that were looked up
sqlite3 netspy.db "SELECT * FROM dns_queries ORDER BY ts DESC LIMIT 20;"
```

Tables: `devices`, `traffic` (packets), `dns_queries` (domains), `bandwidth`.

---

## 3. Full monitor + dashboard (optional)

Runs the live packet sniffer plus the Streamlit web dashboard.

```bash
sudo python main.py                         # auto-detect interface + subnet
sudo python main.py -i en0 -s 192.168.1.0/24   # pick interface + subnet
```

Then open **http://localhost:8501** in a browser. Press `Ctrl+C` to stop.

Dashboard on its own (no root; reads the DB only):

```bash
streamlit run dashboard.py
```

Other flags:

| Flag | Meaning |
|------|---------|
| `-i, --iface en0` | Network interface (e.g. `en0` Wi-Fi, `eth0`) |
| `-s, --subnet 192.168.1.0/24` | Subnet to scan |
| `--passive-only` | Skip the active ARP scan, just sniff |
| `--no-dashboard` | CLI only, no Streamlit |
| `--no-arp-scan` | Disable periodic re-scans |
| `--filter "tcp port 80"` | BPF capture filter |
| `--log PATH` | Log file (default `netspy.log`) |

Find your interface:

```bash
ifconfig                       # look for en0/en1 with an inet 192.168.x.x
ipconfig getifaddr en0         # your IP on that interface
```

---

## 4. [!] ADVANCED — MITM / ARP spoof (own devices only)

> [!] This actively hijacks another device's connection by ARP-poisoning it.
> Only legal on devices/networks you own. It disrupts the target device, and
> because traffic is HTTPS it still only reveals domain names, not content.
> For blocking adult content on a kid's phone, on-device parental controls
> (Family Link / Screen Time) + family-safe DNS on the router work far better.

```bash
sudo python main.py -i en0 --mitm <target_ip> --gateway <router_ip>
```

Enables IP forwarding, poisons the target + gateway ARP caches, and restores
the ARP tables cleanly on `Ctrl+C`.

---

## 5. Troubleshooting

| Problem | Fix |
|---------|-----|
| `Operation not permitted` / no devices | Run with `sudo` |
| `PermissionError: netspy.log` (or `.db`) | Files got created by root. Run the command with `sudo`, or reclaim them: `sudo chown $(id -un) netspy.db netspy.log mac_vendor_cache.json` |
| `<mac> not found` when marking | Run `sudo python main.py --list` first so the device is discovered |
| `No such device en0` | Run `ifconfig` and pick the right interface with `-i` |
| Dashboard shows "STOPPED" | Start the sniffer: `sudo python main.py` in another terminal |

---

## Files it creates

- `netspy.db` — all stored data (devices, traffic, DNS, bandwidth)
- `netspy.log` — event log (new-device alerts, shutdown)
- `mac_vendor_cache.json` — cached MAC-vendor lookups
