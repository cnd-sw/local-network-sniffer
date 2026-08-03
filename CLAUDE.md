# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

LocalNetSpy — a passive local-network monitor and packet analyser built on Python 3 + Scapy, with a live Streamlit dashboard. It discovers devices (ARP), parses traffic (IP/TCP/UDP/ICMP/DNS/HTTP), tracks per-device bandwidth, and alerts on new devices. It also includes a clearly gated, optional ARP-spoof/MITM mode.

This is authorised-use-only security tooling: it is intended for networks and devices the operator owns or has explicit written permission to monitor. The MITM/ARP-spoof path (`ARPSpoofer` in `sniffer.py`, `--mitm`/`--gateway` flags) is deliberately opt-in and loudly warns. Keep that gating and the warnings intact when editing.

## Running

Packet capture needs root; the dashboard does not.

```bash
sudo python main.py                                  # auto-detect iface + subnet, sniffer + dashboard
sudo python main.py -i en0 -s 192.168.1.0/24         # explicit interface + subnet
sudo python main.py --passive-only                   # no ARP scan, sniff only
sudo python main.py --no-dashboard                   # CLI only
sudo python main.py --filter 'tcp port 80'           # BPF capture filter
streamlit run dashboard.py                            # dashboard alone, no root (DB-only mode)
sudo python main.py -i en0 --mitm 192.168.1.50 --gateway 192.168.1.1   # ADVANCED / own devices only
```

Dashboard serves at http://localhost:8501. There is no build step, no linter config, and no test suite in the repo — verify changes by running the tool against a controlled interface (e.g. a host-only VM network or docker bridge; see README "Safe Testing").

Dependencies: `pip install -r requirements.txt`. The VS Code workspace is configured to use conda for Python env management (`.vscode/settings.json`).

## Architecture

Five modules, no framework glue — plain threads and a shared in-memory state object, plus SQLite for persistence.

- **`main.py`** — entry point and orchestrator. Parses args, enforces `check_root()`, then does *lazy imports* of `database`/`utils`/`sniffer` (imports happen only after the root check so non-root invocations fail fast with a clean message). Wires up the `on_new_device` callback, starts the `PacketSniffer` thread, runs the initial + periodic ARP scans, launches the dashboard as a `streamlit` subprocess, and installs SIGINT/SIGTERM handlers for graceful shutdown (which restores ARP tables if MITM was active). Blocks on `signal.pause()`.

- **`sniffer.py`** — the capture engine.
  - `SnifferState` (module-global singleton `STATE`) holds all live counters — packet/byte totals, per-protocol counts, per-MAC in/out bytes, recent new-device alerts. It is the **thread-safe hand-off point**: the sniffer thread writes, and both the CLI ticker and the dashboard read it via `STATE.snapshot()`. All access is guarded by an internal lock.
  - `_handle_packet()` is the Scapy `prn` callback run per packet. It dissects layers, upserts devices, records DNS queries, and updates `STATE`. It **must never raise** — it swallows all exceptions so one malformed packet can't kill the sniffer. Note the intentional I/O throttle: full packet rows are only persisted every 5th packet (`STATE.packet_count % 5 == 0`).
  - `PacketSniffer(threading.Thread)` wraps `scapy.sniff(store=False)` and owns a `_BandwidthFlusher` thread that periodically writes accumulated per-device byte counters to the DB.
  - `ARPSpoofer(threading.Thread)` — the gated MITM path. Enables OS IP forwarding, loops sending poisoned ARP replies, and restores real ARP mappings on `stop()`.

- **`database.py`** — SQLite persistence (`netspy.db`, WAL mode). Tables: `devices`, `traffic`, `dns_queries`, `bandwidth`. Every write goes through a module-level `_lock` and a fresh connection with `check_same_thread=False` (many threads share the file). `upsert_device()` returns `True` on first sighting — that boolean is the sole source of new-device alerts throughout the app. The dashboard reads exclusively through this module's `get_*` helpers.

- **`utils.py`** — device discovery and lookup helpers: `arp_scan()` (Scapy srp), `PeriodicScanner` thread, `mac_to_vendor()` (local JSON cache in `mac_vendor_cache.json` backed by the macvendors.com API), `resolve_hostname()`, interface/subnet auto-detection via `netifaces` with hard-coded fallbacks, and protocol/port name maps.

- **`dashboard.py`** — Streamlit UI. Reads persisted data through `database` and, **when run inside `main.py`'s process tree, also imports `sniffer.STATE`** for live counters; when launched standalone it wraps that import in try/except and degrades to DB-only ("STOPPED") mode. Auto-refreshes via `st.rerun()` on a timer.

### Data flow

`scapy.sniff` → `_handle_packet` → (`STATE` in-memory + `database` on disk) → `dashboard` reads both. `main.py`'s ARP scans and `utils.PeriodicScanner` feed the same `database.upsert_device` path. The new-device signal (`upsert_device` returning `True`) fans out to `STATE.add_alert`, the console, the log file, and the dashboard alert box.

## Conventions worth preserving

- Console output uses `colorama` throughout; keep the color scheme and the ⚠️ legal warnings when touching CLI or MITM code.
- Runtime artifacts written to CWD and gitignored: `netspy.db`, `netspy.log`, `mac_vendor_cache.json`.
- Threads are `daemon=True` and stopped via `threading.Event`; follow that pattern for any new background worker and wire its `.stop()` into `main.shutdown()`.
