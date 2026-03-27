#!/usr/bin/env python3
"""
main.py - LocalNetSpy entry point.

Usage:
    sudo python main.py                    # auto-detect interface, start sniffer + dashboard
    sudo python main.py -i en0 -s 192.168.1.0/24
    sudo python main.py --passive-only     # no ARP scan, just sniff
    sudo python main.py --no-dashboard     # CLI only
    sudo python main.py --mitm 192.168.1.50 --gateway 192.168.1.1   # ⚠️  ADVANCED

Run the dashboard separately (from same directory, no sudo needed):
    streamlit run dashboard.py
"""

import argparse
import os
import signal
import subprocess
import sys
import threading
import time

from colorama import Fore, Style, init as colorama_init

colorama_init(autoreset=True)

BANNER = f"""
{Fore.RED}
  _     ___   ____    _    _     _   _   _____ _____  ____  ____  ___ _
 | |   / _ \ / ___|  / \  | |   | \ | | | ____|_   _|/ ___||  _ \\ \_  _|
 | |  | | | | |     / _ \ | |   |  \| | |  _|   | |  \___ \| |_) |  | |
 | |__| |_| | |___ / ___ \| |___| |\  | | |___  | |   ___) |  __/   | |
 |_____\___/ \____/_/   \_\_____|_| \_| |_____| |_|  |____/|_|      |_|
{Style.RESET_ALL}
{Fore.CYAN}  LocalNetSpy v1.0  —  Passive Network Monitor & Packet Analyser{Style.RESET_ALL}
{Fore.YELLOW}  ⚠️  For authorised use only on networks you own or have permission to test.{Style.RESET_ALL}
"""


def parse_args():
    p = argparse.ArgumentParser(
        description="LocalNetSpy — Local network packet sniffer & monitor"
    )
    p.add_argument("-i", "--iface",   default="",   help="Network interface (e.g. en0, eth0)")
    p.add_argument("-s", "--subnet",  default="",   help="Subnet to scan (e.g. 192.168.1.0/24)")
    p.add_argument("--passive-only",  action="store_true", help="Skip active ARP scan")
    p.add_argument("--no-dashboard",  action="store_true", help="Disable Streamlit dashboard")
    p.add_argument("--no-arp-scan",   action="store_true", help="Disable periodic ARP scans")
    p.add_argument("--filter",        default="",   help="BPF filter for sniffing (e.g. 'tcp port 80')")
    p.add_argument("--log",           default="netspy.log", help="Log file path")

    # ── ADVANCED MITM ──────────────────────────────────────────────────────────
    mitm = p.add_argument_group(
        "⚠️  ADVANCED — ARP SPOOF / MITM (OWN DEVICES ONLY)"
    )
    mitm.add_argument("--mitm",    default="", metavar="TARGET_IP",
                      help="Target IP for ARP spoofing (ADVANCED — own devices only)")
    mitm.add_argument("--gateway", default="", metavar="GATEWAY_IP",
                      help="Gateway IP for ARP spoofing")

    return p.parse_args()


def check_root():
    if os.geteuid() != 0:
        print(Fore.RED + "[!] Packet sniffing requires root. Re-run with sudo:" + Style.RESET_ALL)
        print(f"    sudo python {sys.argv[0]} " + " ".join(sys.argv[1:]))
        sys.exit(1)


def setup_logging(log_path: str):
    import logging
    logging.basicConfig(
        filename=log_path,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    return logging.getLogger("netspy")


def launch_dashboard():
    """Start Streamlit in a subprocess (doesn't need root)."""
    print(Fore.CYAN + "[*] Launching Streamlit dashboard..." + Style.RESET_ALL)
    cmd = [sys.executable, "-m", "streamlit", "run", "dashboard.py",
           "--server.headless", "true",
           "--server.port", "8501",
           "--server.address", "0.0.0.0"]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    print(BANNER)

    args   = parse_args()
    logger = setup_logging(args.log)

    # ── Root check ────────────────────────────────────────────────────────────
    check_root()

    # ── Lazy imports (after root check) ──────────────────────────────────────
    import database as db
    import utils
    import sniffer as snf

    # ── Init DB ───────────────────────────────────────────────────────────────
    db.init_db()

    # ── Interface + subnet ────────────────────────────────────────────────────
    iface  = args.iface  or utils.get_default_iface()
    subnet = args.subnet or utils.get_local_subnet(iface)

    print(Fore.CYAN + f"[*] Interface : {iface}" + Style.RESET_ALL)
    print(Fore.CYAN + f"[*] Subnet    : {subnet}" + Style.RESET_ALL)
    print(Fore.CYAN + f"[*] Log file  : {args.log}" + Style.RESET_ALL)

    # ── New-device alert callback ─────────────────────────────────────────────
    def on_new_device(dev: dict):
        logger.warning(
            f"NEW DEVICE: {dev['ip']}  {dev['mac']}  {dev.get('vendor','')}  {dev.get('hostname','')}"
        )

    # ── Start passive sniffer ─────────────────────────────────────────────────
    pkt_sniffer = snf.PacketSniffer(
        iface      = iface,
        bpf_filter = args.filter,
        on_new_device = on_new_device,
    )
    pkt_sniffer.start()

    # ── Initial ARP scan ──────────────────────────────────────────────────────
    if not args.passive_only and not args.no_arp_scan:
        print(Fore.CYAN + "[*] Running initial ARP scan..." + Style.RESET_ALL)
        devices = utils.arp_scan(subnet, iface)
        for d in devices:
            is_new = db.upsert_device(d["mac"], d["ip"], d["hostname"], d["vendor"])
            if is_new:
                on_new_device(d)

        # Periodic re-scanner
        def _on_arp(dev, _):
            db.upsert_device(dev["mac"], dev["ip"], dev["hostname"], dev["vendor"])

        scanner = utils.PeriodicScanner(subnet, iface, interval=120, on_device=_on_arp)
        scanner.start()
    else:
        scanner = None

    # ── Dashboard ─────────────────────────────────────────────────────────────
    dash_proc = None
    if not args.no_dashboard:
        dash_proc = launch_dashboard()
        time.sleep(1.5)
        print(Fore.GREEN + "[*] Dashboard  → http://localhost:8501" + Style.RESET_ALL)

    # ── ADVANCED: ARP spoof ───────────────────────────────────────────────────
    spoofer = None
    if args.mitm:
        if not args.gateway:
            print(Fore.RED + "[!] --mitm requires --gateway <gateway_ip>" + Style.RESET_ALL)
        else:
            spoofer = snf.ARPSpoofer(args.mitm, args.gateway, iface)
            spoofer.start()

    # ── Stats ticker ─────────────────────────────────────────────────────────
    def _stats_ticker():
        while snf.STATE.running:
            snap = snf.STATE.snapshot()
            print(
                Fore.GREEN +
                f"\r[►] pkts={snap['packet_count']:,}  "
                f"bytes={snap['bytes_total']:,}  "
                f"devices={len(db.get_all_devices())}  "
                + Style.RESET_ALL,
                end="", flush=True
            )
            time.sleep(5)

    ticker = threading.Thread(target=_stats_ticker, daemon=True)
    ticker.start()

    # ── Graceful shutdown ─────────────────────────────────────────────────────
    def shutdown(sig, frame):
        print("\n" + Fore.YELLOW + "\n[*] Shutting down..." + Style.RESET_ALL)
        pkt_sniffer.stop()
        if scanner:
            scanner.stop()
        if spoofer:
            spoofer.stop()
        if dash_proc:
            dash_proc.terminate()
        logger.info("LocalNetSpy stopped cleanly.")
        sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    print(Fore.GREEN + "[*] Running — press Ctrl+C to stop.\n" + Style.RESET_ALL)
    signal.pause()   # wait for signal


if __name__ == "__main__":
    main()
