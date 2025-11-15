import streamlit as st
import pandas as pd
import plotly.express as px
import os
from streamlit_autorefresh import st_autorefresh  

st.set_page_config(page_title="Network Traffic Analyzer", layout="wide")
st.title("Network Traffic Analyzer Dashboard")
st.markdown("### Real-time visualization of captured network packets")

CSV_FILE = r"d:\SLTC\projects\Network traffic analyzer\captured_packets.csv"

st.sidebar.header("Controls")
refresh_rate = st.sidebar.slider("Refresh every (seconds):", 2, 30, 5)
max_rows = st.sidebar.slider("Show last N packets:", 10, 500, 100)


if not os.path.exists(CSV_FILE):
    st.warning("⚠️ No captured_packets.csv file found. Run your sniffer first!")
    st.stop()

try:
    df = pd.read_csv(CSV_FILE)
except pd.errors.EmptyDataError:
    st.warning("No packet data yet — waiting for capture...")
    st.stop()

if df.empty:
    st.warning("No packet data yet — waiting for capture...")
    st.stop()

st.subheader(f"📦 Total packets captured: {len(df)}")
st.dataframe(df.tail(max_rows), use_container_width=True)

col1, col2 = st.columns(2)

with col1:
  PROTO_MAP = {
      1: "ICMP",
      6: "TCP",
      17: "UDP"
   }

df["proto_name"] = df["proto"].map(PROTO_MAP).fillna(df["proto"].astype(str))
proto_counts = df["proto_name"].value_counts().reset_index()
proto_counts.columns = ["Protocol", "Count"]  

proto_chart = px.bar(
    proto_counts,
    x="Protocol",
    y="Count",
    title="Protocol Distribution",
    color="Protocol"
)


st.plotly_chart(proto_chart, use_container_width=True)

with col2:
    time_chart = px.line(df.tail(200), x="timestamp", y="length", title="Packet Size Over Time", markers=True)
    st.plotly_chart(time_chart, use_container_width=True)

col3, col4 = st.columns(2)

with col3:
    src_counts = df['src'].value_counts().head(10)
    src_chart = px.bar(src_counts, title="Top Source IPs", labels={"index": "Source IP", "value": "Count"})
    st.plotly_chart(src_chart, use_container_width=True)

with col4:
    dst_counts = df['dst'].value_counts().head(10)
    dst_chart = px.bar(dst_counts, title="Top Destination IPs", labels={"index": "Destination IP", "value": "Count"})
    st.plotly_chart(dst_chart, use_container_width=True)
