"""
dashboard.py - Streamlit live dashboard for LocalNetSpy.

Run standalone:   streamlit run dashboard.py
Or launched by:   main.py --dashboard
"""

import time
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

import database as db

# ── Page config ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title  = "🕵️ LocalNetSpy",
    page_icon   = "🕵️",
    layout      = "wide",
    initial_sidebar_state = "expanded",
)

# ── CSS overrides ─────────────────────────────────────────────────────────────
st.markdown("""
<style>
    /* Dark terminal feel */
    .stApp { background-color: #0d1117; color: #c9d1d9; }
    .block-container { padding-top: 1rem; }
    h1, h2, h3 { color: #58a6ff; font-family: 'Courier New', monospace; }

    /* Alert box */
    .alert-box {
        background: #2d1117;
        border-left: 4px solid #f85149;
        padding: 0.5rem 1rem;
        border-radius: 4px;
        margin-bottom: 0.5rem;
        font-family: monospace;
        color: #ffa198;
    }

    /* Device table */
    .device-row { font-family: monospace; font-size: 0.85rem; }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 1rem;
    }
    div[data-testid="stMetric"] label { color: #8b949e; }
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] { color: #58a6ff; }
</style>
""", unsafe_allow_html=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def proto_color(proto: str) -> str:
    return {
        "DNS":   "#58a6ff",
        "HTTP":  "#3fb950",
        "HTTPS": "#56d364",
        "TCP":   "#d2a8ff",
        "UDP":   "#ffa657",
        "ICMP":  "#79c0ff",
        "ARP":   "#f2cc60",
    }.get(proto, "#8b949e")


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🕵️ LocalNetSpy")
    st.markdown("---")
    refresh_rate = st.slider("Refresh (seconds)", 2, 30, 5)
    max_packets  = st.slider("Packets shown", 20, 500, 100)
    st.markdown("---")
    st.markdown("### ⚠️ Legal Notice")
    st.warning(
        "This tool must ONLY be used on networks and devices "
        "**YOU OWN** or have **EXPLICIT WRITTEN permission** to monitor."
    )
    st.markdown("---")
    auto_refresh = st.checkbox("Auto-refresh", value=True)


# ── Main layout ───────────────────────────────────────────────────────────────

st.markdown("# 🕵️ LocalNetSpy — Network Monitor")
st.markdown(f"*Last updated: {time.strftime('%H:%M:%S')}*")

# ── Live stats import ─────────────────────────────────────────────────────────
# When running inside main.py, the sniffer.STATE is importable.
state_snap = {}
try:
    from sniffer import STATE
    state_snap = STATE.snapshot()
except Exception:
    pass  # running dashboard standalone — DB-only mode

# ── Metric row ────────────────────────────────────────────────────────────────

devices   = db.get_all_devices()
top_dns   = db.get_top_domains(20)
bw_totals = db.get_bandwidth_totals()
bw_series = db.get_bandwidth_timeseries(15)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Devices Seen",    len(devices))
col2.metric("Packets Sniffed", f"{state_snap.get('packet_count', 0):,}")
col3.metric("Data Captured",   fmt_bytes(state_snap.get("bytes_total", 0)))
col4.metric("Sniffer",
    "🟢 RUNNING" if state_snap.get("running") else "🔴 STOPPED")

st.markdown("---")

# ── Alerts ────────────────────────────────────────────────────────────────────

alerts = state_snap.get("alerts", [])
if alerts:
    st.markdown("### 🚨 New Device Alerts")
    for a in reversed(alerts[-5:]):
        st.markdown(
            f'<div class="alert-box">🔴 NEW DEVICE — '
            f'<b>{a.get("ip","?")}</b> &nbsp;|&nbsp; '
            f'{a.get("mac","?")} &nbsp;|&nbsp; '
            f'{a.get("vendor","?")} &nbsp;|&nbsp; '
            f'{a.get("hostname","")}</div>',
            unsafe_allow_html=True,
        )

# ── Tabs ──────────────────────────────────────────────────────────────────────

tab_devices, tab_traffic, tab_dns, tab_packets = st.tabs(
    ["📡 Devices", "📊 Traffic", "🌐 DNS / Domains", "📦 Packets"]
)

# ── Tab 1: Devices ────────────────────────────────────────────────────────────

with tab_devices:
    st.markdown("### Connected Devices")

    if devices:
        # Merge with bandwidth totals
        bw_map = {r["mac"]: r for r in bw_totals}
        rows = []
        for d in devices:
            bw = bw_map.get(d["mac"], {"total_out": 0, "total_in": 0})
            rows.append({
                "IP":         d["ip"],
                "MAC":        d["mac"],
                "Hostname":   d["hostname"] or "—",
                "Vendor":     d["vendor"]   or "—",
                "Sent":       fmt_bytes(bw.get("total_out", 0)),
                "Received":   fmt_bytes(bw.get("total_in",  0)),
                "First Seen": d["first_seen"][:19] if d["first_seen"] else "—",
                "Last Seen":  d["last_seen"][:19]  if d["last_seen"]  else "—",
                "Known":      "✅" if d["is_known"] else "❓",
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True,
                     column_config={
                         "Known": st.column_config.TextColumn(width="small"),
                     })

        # Vendor pie chart
        vendor_counts = df["Vendor"].value_counts().reset_index()
        vendor_counts.columns = ["Vendor", "Count"]
        fig = px.pie(
            vendor_counts, names="Vendor", values="Count",
            title="Device Vendors",
            color_discrete_sequence=px.colors.sequential.Plasma_r,
        )
        fig.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
            font_color="#c9d1d9",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No devices found yet. Make sure the sniffer is running with `sudo`.")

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
            color_discrete_sequence=["#58a6ff"],
        )
        fig.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9", xaxis=dict(gridcolor="#30363d"),
            yaxis=dict(gridcolor="#30363d"),
        )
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
            color_discrete_sequence=px.colors.qualitative.Bold,
        )
        fig2.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9", showlegend=False,
            xaxis=dict(gridcolor="#30363d"),
            yaxis=dict(gridcolor="#30363d"),
        )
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
            color_continuous_scale="Blues",
        )
        fig.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9",
            yaxis=dict(autorange="reversed"),
            coloraxis_showscale=False,
        )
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
