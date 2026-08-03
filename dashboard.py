"""
dashboard.py - Streamlit live dashboard for LocalNetSpy.

Run standalone:   streamlit run dashboard.py
Or launched by:   main.py --dashboard
"""

import os
import time
from datetime import datetime

import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

import database as db
import utils

# ── Theme colours (green-on-black terminal) ──────────────────────────────────
GREEN    = "#00ff41"   # bright matrix green
DIMGREEN = "#00b32d"
GRID     = "#0d3b12"
BG       = "#000000"
RED      = "#ff3b3b"
GREEN_SEQ = ["#00ff41", "#2bd44a", "#0aa63a", "#127c2f", "#1f6f2f", "#0d3b12", "#63ff8a"]

# A device counts as "online now" if it was seen within this many seconds
# (fallback used when the live ARP scan is off).
ONLINE_WINDOW_SECS = 180

# ARP scanning needs root; only offer it when we actually have privileges.
CAN_SCAN = hasattr(os, "geteuid") and os.geteuid() == 0


def is_online(last_seen: str) -> bool:
    try:
        return (datetime.utcnow() - datetime.fromisoformat(last_seen)).total_seconds() < ONLINE_WINDOW_SECS
    except Exception:
        return False


@st.cache_data(ttl=10, show_spinner=False)
def live_scan_macs(iface: str, subnet: str) -> set:
    """Active ARP sweep -> set of MACs online right now. Cached for a few
    seconds so we scan at most once per ttl even if the page refreshes faster.
    Any device that replies is added to the DB immediately, so a newly joined
    device shows up on the next sweep even if it never sent broadcast traffic."""
    found = utils.arp_scan(subnet, iface)
    for d in found:
        db.upsert_device(d["mac"], d["ip"], d["hostname"], d["vendor"])
    return {(d["mac"] or "").lower() for d in found}


def style_fig(fig, reversed_y=False, show_scale=False):
    """Apply the green-on-black terminal theme to a plotly figure."""
    fig.update_layout(
        paper_bgcolor=BG, plot_bgcolor=BG, font_color=GREEN,
        font_family="Courier New, monospace",
        xaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
        yaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
    )
    if reversed_y:
        fig.update_layout(yaxis=dict(autorange="reversed", gridcolor=GRID))
    if not show_scale:
        fig.update_layout(coloraxis_showscale=False)
    return fig


# ── Page config ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title  = "LocalNetSpy",
    layout      = "wide",
    initial_sidebar_state = "expanded",
)

# ── CSS: green-on-black hacker terminal ──────────────────────────────────────
st.markdown("""
<style>
    html, body, [class*="css"], .stApp, .block-container,
    input, textarea, select, button {
        font-family: 'Courier New', Menlo, Monaco, monospace !important;
    }
    .stApp { background-color: #000000; color: #33ff66; }
    .block-container { padding-top: 1rem; }

    h1, h2, h3, h4 {
        color: #00ff41 !important;
        text-shadow: 0 0 6px rgba(0,255,65,0.45);
        letter-spacing: 1px;
        text-transform: uppercase;
    }
    a, a:visited { color: #00ff41 !important; }
    hr { border-color: #0d3b12 !important; }
    p, span, label, li { color: #33ff66; }

    /* Alert box (danger stays red so it stands out on green) */
    .alert-box {
        background: #120000;
        border: 1px solid #ff3b3b;
        border-left: 4px solid #ff3b3b;
        padding: 0.5rem 1rem;
        margin-bottom: 0.5rem;
        font-family: monospace;
        color: #ff6b6b;
    }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background: #050a05;
        border: 1px solid #00ff41;
        border-radius: 0;
        padding: 1rem;
        box-shadow: 0 0 10px rgba(0,255,65,0.15);
    }
    div[data-testid="stMetric"] label { color: #00b32d !important; letter-spacing: 1px; }
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] { color: #00ff41 !important; }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background-color: #050a05;
        border-right: 1px solid #00ff41;
    }

    /* Tabs */
    button[data-baseweb="tab"] { color: #00b32d !important; }
    button[data-baseweb="tab"][aria-selected="true"] { color: #00ff41 !important; }
    [data-baseweb="tab-highlight"], [data-baseweb="tab-border"] { background-color: #00ff41 !important; }

    /* Buttons */
    .stButton button {
        background: #001a00; color: #00ff41;
        border: 1px solid #00ff41; border-radius: 0;
    }
    .stButton button:hover { background: #00ff41; color: #000000; }

    /* Data tables */
    [data-testid="stDataFrame"] { border: 1px solid #00ff41; }

    /* st.info / st.warning / st.success boxes */
    div[data-testid="stAlert"] {
        background: #050a05 !important;
        color: #33ff66 !important;
        border: 1px solid #00b32d;
    }

    /* Scrollbar */
    ::-webkit-scrollbar { width: 10px; height: 10px; }
    ::-webkit-scrollbar-track { background: #000; }
    ::-webkit-scrollbar-thumb { background: #0d3b12; border: 1px solid #00ff41; }
</style>
""", unsafe_allow_html=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("### LocalNetSpy")
    st.caption("// passive network monitor")
    st.markdown("---")
    refresh_rate = st.slider("Refresh (seconds)", 2, 30, 5)
    max_packets  = st.slider("Packets shown", 20, 500, 100)
    st.markdown("---")
    st.markdown("### [!] LEGAL NOTICE")
    st.warning(
        "Use ONLY on networks and devices **YOU OWN** or have "
        "**EXPLICIT WRITTEN permission** to monitor."
    )
    st.markdown("---")
    live_scan = st.checkbox(
        "Live ARP scan", value=CAN_SCAN,
        help="Actively sweep the network each cycle for accurate real-time online status. Requires running with sudo.",
    )
    if live_scan and not CAN_SCAN:
        st.caption("Run the app with sudo to enable live scanning.")
    auto_refresh = st.checkbox("Auto-refresh", value=True)


# ── Main layout ───────────────────────────────────────────────────────────────

st.markdown("# LocalNetSpy // NETWORK MONITOR")
st.markdown(f"`last updated: {time.strftime('%H:%M:%S')}`")

# ── Live stats import ─────────────────────────────────────────────────────────
# When running inside main.py, the sniffer.STATE is importable.
state_snap = {}
try:
    from sniffer import STATE
    state_snap = STATE.snapshot()
except Exception:
    pass  # running dashboard standalone - DB-only mode

# ── Live ARP sweep: authoritative "online now" set ───────────────────────────
online_macs = None   # None => fall back to the last-seen heuristic
if live_scan and CAN_SCAN:
    try:
        _iface  = utils.get_default_iface()
        _subnet = utils.get_local_subnet(_iface)
        online_macs = live_scan_macs(_iface, _subnet)   # also upserts new devices
    except Exception:
        online_macs = None


def device_is_online(d) -> bool:
    if online_macs is not None:
        return (d.get("mac") or "") in online_macs
    return is_online(d.get("last_seen") or "")


# ── Metric row ────────────────────────────────────────────────────────────────

devices   = db.get_all_devices()   # fetched AFTER the sweep so new devices appear
top_dns   = db.get_top_domains(20)
bw_totals = db.get_bandwidth_totals()
bw_series = db.get_bandwidth_timeseries(15)

monitor_live = bool(state_snap.get("running")) or (online_macs is not None)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Devices Seen",    len(devices))
col2.metric("Packets Sniffed", f"{state_snap.get('packet_count', 0):,}")
col3.metric("Data Captured",   fmt_bytes(state_snap.get("bytes_total", 0)))
col4.metric("Monitor", "ACTIVE" if monitor_live else "OFFLINE")

st.markdown("---")

# ── Alerts ────────────────────────────────────────────────────────────────────

alerts = state_snap.get("alerts", [])
if alerts:
    st.markdown("### [!] NEW DEVICE ALERTS")
    for a in reversed(alerts[-5:]):
        st.markdown(
            f'<div class="alert-box">[!] NEW DEVICE -> '
            f'<b>{a.get("ip","?")}</b> &nbsp;|&nbsp; '
            f'{a.get("mac","?")} &nbsp;|&nbsp; '
            f'{a.get("vendor","?")} &nbsp;|&nbsp; '
            f'{a.get("hostname","")}</div>',
            unsafe_allow_html=True,
        )

# ── Tabs ──────────────────────────────────────────────────────────────────────

tab_devices, tab_traffic, tab_dns, tab_packets = st.tabs(
    ["DEVICES", "TRAFFIC", "DNS / DOMAINS", "PACKETS"]
)

# ── Tab 1: Devices ────────────────────────────────────────────────────────────

with tab_devices:
    st.markdown("### Connected Devices")

    if not devices:
        st.info("No devices found yet. Make sure the sniffer is running with `sudo`.")
    else:
        bw_map = {r["mac"]: r for r in bw_totals}

        rows = []
        for d in devices:
            bw     = bw_map.get(d["mac"], {})
            online = device_is_online(d)
            rows.append({
                "Status":     "TRUSTED" if d["is_known"] else "UNKNOWN",
                "State":      "ONLINE" if online else "offline",
                "IP":         d.get("ip") or "-",
                "MAC":        d.get("mac") or "-",
                "Hostname":   d.get("hostname") or "-",
                "Vendor":     d.get("vendor") or "-",
                "Sent":       fmt_bytes(bw.get("total_out") or 0),
                "Received":   fmt_bytes(bw.get("total_in")  or 0),
                "First Seen": (d.get("first_seen") or "")[:19] or "-",
                "Last Seen":  (d.get("last_seen")  or "")[:19] or "-",
                # hidden sort keys: unknown first, then online, then most traffic
                "_r_status":  0 if not d["is_known"] else 1,
                "_r_state":   0 if online else 1,
                "_bytes":     (bw.get("total_out") or 0) + (bw.get("total_in") or 0),
            })
        df = pd.DataFrame(rows)

        # ── Summary counts ────────────────────────────────────────────────────
        n_total   = len(df)
        n_trusted = int((df["Status"] == "TRUSTED").sum())
        n_unknown = n_total - n_trusted
        n_online  = int((df["State"] == "ONLINE").sum())

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total devices", n_total)
        c2.metric("Trusted",       n_trusted)
        c3.metric("Unknown / new", n_unknown)
        c4.metric("Online now",    n_online)

        if n_unknown:
            st.markdown(
                f'<div class="alert-box">[!] {n_unknown} UNKNOWN device(s) on your network. '
                f'If you don\'t recognise one, change your Wi-Fi password at your router.</div>',
                unsafe_allow_html=True,
            )

        # ── Device table (sorted, colour-coded by trust) ──────────────────────
        df = df.sort_values(["_r_status", "_r_state", "_bytes"],
                            ascending=[True, True, False])
        disp = df.drop(columns=["_r_status", "_r_state", "_bytes"])

        def _highlight(row):
            css = ("background-color:#1a0000; color:#ff4d4d;" if row["Status"] == "UNKNOWN"
                   else "background-color:#001a00; color:#00ff41;")
            return [css] * len(row)

        st.dataframe(disp.style.apply(_highlight, axis=1),
                     use_container_width=True, hide_index=True)

        # ── Mark devices trusted / unknown right from here ────────────────────
        st.markdown("#### Manage trust")
        label = {d["mac"]: (d.get("hostname") or d.get("vendor") or "unknown device")
                 for d in devices}
        mc1, mc2, mc3 = st.columns([3, 1, 1])
        sel = mc1.selectbox("Select a device",
                            options=[d["mac"] for d in devices],
                            format_func=lambda m: f"{m}  -  {label.get(m, '')}")
        if mc2.button("Mark TRUSTED", use_container_width=True):
            db.mark_known(sel)
            st.rerun()
        if mc3.button("Mark UNKNOWN", use_container_width=True):
            db.mark_unknown(sel)
            st.rerun()

        # ── Vendor breakdown ──────────────────────────────────────────────────
        vendor_counts = disp["Vendor"].value_counts().reset_index()
        vendor_counts.columns = ["Vendor", "Count"]
        fig = px.pie(
            vendor_counts, names="Vendor", values="Count",
            title="Device Vendors",
            color_discrete_sequence=GREEN_SEQ,
        )
        fig.update_traces(marker=dict(line=dict(color=BG, width=1)))
        style_fig(fig)
        st.plotly_chart(fig, use_container_width=True)

# ── Tab 2: Traffic / bandwidth ────────────────────────────────────────────────

with tab_traffic:
    st.markdown("### Bandwidth Over Time")

    if bw_series:
        df_bw = pd.DataFrame(bw_series)
        df_bw.columns = ["Time", "Bytes"]
        fig = px.area(
            df_bw, x="Time", y="Bytes",
            title="Total Network Activity (last 15 min)",
            labels={"Bytes": "Bytes/min"},
            color_discrete_sequence=[GREEN],
        )
        style_fig(fig)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Bandwidth data will appear here once the sniffer is running.")

    st.markdown("### Protocol Breakdown")
    proto_data = state_snap.get("protocol_counts", {})
    if proto_data:
        df_proto = pd.DataFrame(
            list(proto_data.items()), columns=["Protocol", "Packets"]
        ).sort_values("Packets", ascending=False)
        fig2 = px.bar(
            df_proto, x="Protocol", y="Packets",
            title="Packets by Protocol",
            color="Protocol",
            color_discrete_sequence=GREEN_SEQ,
        )
        style_fig(fig2)
        fig2.update_layout(showlegend=False)
        st.plotly_chart(fig2, use_container_width=True)

    st.markdown("### Per-Device Bandwidth")
    if bw_totals:
        df_dev_bw = pd.DataFrame(bw_totals)
        df_dev_bw["Total"] = df_dev_bw["total_out"] + df_dev_bw["total_in"]
        df_dev_bw = df_dev_bw.sort_values("Total", ascending=False).head(10)
        df_dev_bw["Sent"]     = df_dev_bw["total_out"].apply(fmt_bytes)
        df_dev_bw["Received"] = df_dev_bw["total_in"].apply(fmt_bytes)
        st.dataframe(df_dev_bw[["mac","Sent","Received"]], use_container_width=True, hide_index=True)

# ── Tab 3: DNS / domains ─────────────────────────────────────────────────────

with tab_dns:
    st.markdown("### Top Queried Domains")
    if top_dns:
        df_dns = pd.DataFrame(top_dns)
        df_dns.columns = ["Domain", "Queries"]

        fig = px.bar(
            df_dns.head(20),
            x="Queries", y="Domain",
            orientation="h",
            title="Most Queried Domains",
            color="Queries",
            color_continuous_scale="Greens",
        )
        style_fig(fig, reversed_y=True)
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(df_dns, use_container_width=True, hide_index=True)
    else:
        st.info("DNS queries will appear here as devices browse the web.")

# ── Tab 4: Raw packets ────────────────────────────────────────────────────────

with tab_packets:
    st.markdown(f"### Recent Packets (last {max_packets})")
    pkts = db.get_recent_packets(max_packets)
    if pkts:
        df_pkts = pd.DataFrame(pkts)
        # Only show useful columns
        cols = ["ts","src_ip","dst_ip","protocol","src_port","dst_port","length","info"]
        cols = [c for c in cols if c in df_pkts.columns]
        st.dataframe(df_pkts[cols], use_container_width=True, hide_index=True)
    else:
        st.info("No packets captured yet.")

# ── Auto-refresh ──────────────────────────────────────────────────────────────

if auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()
