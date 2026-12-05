"""Passive packet capture with separate live-model inference."""

from collections import OrderedDict
import threading
import time

import pandas as pd
import streamlit as st

from scapy.all import IP, IPv6, TCP, UDP, get_if_list, sniff
from scapy.interfaces import resolve_iface

from edunet.live_ui import render_live_detection

class Capture:
    def __init__(self):
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None
        self.flows = OrderedDict()

        self.packets = 0
        self.evicted = 0
        self.expired = 0
        self.error = None
        self.interface = None

    @property
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self, interface):
        if self.running:
            return

        with self.lock:
            self.flows.clear()
            self.packets = 0
            self.evicted = 0
            self.expired = 0
            self.error = None
            self.interface = interface

        self.stop_event.clear()

        self.thread = threading.Thread(
            target=self._run,
            daemon=True,
        )
        self.thread.start()

    def stop(self):
        self.stop_event.set()

        if self.thread:
            self.thread.join(timeout=3)

        if self.running:
            self.error = (
                "Backend has not stopped. Restart Streamlit "
                "before capturing again."
            )

    def _run(self):
        # Automatically stop after five minutes.
        deadline = time.monotonic() + 300

        try:
            while (
                not self.stop_event.is_set()
                and time.monotonic() < deadline
            ):
                sniff(
                    iface=self.interface,
                    filter="not tcp port 8501",
                    prn=self._packet,
                    store=False,
                    timeout=1,
            )

        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"

        finally:
            self.stop_event.set()

    def _packet(self, packet):
        ip = packet.getlayer(IP)

        if ip is None:
            ip = packet.getlayer(IPv6)

        # Ignore non-IP traffic.
        if ip is None:
            return

        transport = packet.getlayer(TCP)

        if transport is None:
            transport = packet.getlayer(UDP)

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        else:
            protocol = str(
                getattr(ip, "proto", getattr(ip, "nh", "other"))
            )

        source = (
            str(ip.src),
            int(transport.sport) if transport is not None else 0,
        )

        destination = (
            str(ip.dst),
            int(transport.dport) if transport is not None else 0,
        )

        # Both traffic directions share a flow key.
        key = (
            tuple(sorted((source, destination))),
            protocol,
        )

        timestamp = float(packet.time)
        length = len(bytes(ip))

        with self.lock:
            self.packets += 1

            # Expire idle flows when another packet arrives.
            for old_key in list(self.flows):
                if timestamp - self.flows[old_key]["last"] > 60:
                    del self.flows[old_key]
                    self.expired += 1

            if key not in self.flows:
                # Keep memory bounded.
                if len(self.flows) >= 1000:
                    self.flows.popitem(last=False)
                    self.evicted += 1

                self.flows[key] = {
                    "source": source,
                    "destination": destination,
                    "protocol": protocol,
                    "first": timestamp,
                    "last": timestamp,
                    "packets": [0, 0],
                    "bytes": [0, 0],
                    "flags": [0, 0],
                }

            flow = self.flows[key]
            direction = 0 if source == flow["source"] else 1

            flow["first"] = min(flow["first"], timestamp)
            flow["last"] = max(flow["last"], timestamp)

            flow["packets"][direction] += 1
            flow["bytes"][direction] += length

            if packet.haslayer(TCP):
                flow["flags"][direction] |= int(packet[TCP].flags)

            self.flows.move_to_end(key)

    def snapshot(self):
        with self.lock:
            rows = []

            for flow in self.flows.values():
                duration = flow["last"] - flow["first"]

                rows.append({
                    "source_ip": flow["source"][0],
                    "source_port": flow["source"][1],
                    "destination_ip": flow["destination"][0],
                    "destination_port": flow["destination"][1],
                    "protocol": flow["protocol"],
                    "duration_seconds": duration,
                    "source_packets": flow["packets"][0],
                    "destination_packets": flow["packets"][1],
                    "source_ip_bytes": flow["bytes"][0],
                    "destination_ip_bytes": flow["bytes"][1],
                    "packets_per_second": (
                        sum(flow["packets"]) / duration
                        if duration > 0
                        else None
                    ),
                    "source_tcp_flags": flow["flags"][0],
                    "destination_tcp_flags": flow["flags"][1],
                })

            return (
                pd.DataFrame(rows),
                self.packets,
                self.evicted,
                self.expired,
            )


def interface_label(identifier):
    """Show a readable name without changing the capture identifier."""
    try:
        interface = resolve_iface(identifier)

        name = (
            interface.description
            or interface.name
            or identifier
        )

        address = getattr(interface, "ip", None)

        return (
            f"{name} — {address}"
            if address
            else str(name)
        )

    except Exception:
        return identifier


def realtime_page():
    st.header("Real-Time Packet Capture")

    st.caption(
        "Passive metadata capture with separate live ML analysis. "
        "Capture automatically stops after five minutes."
    )

    st.warning(
        "Live ML uses a separately trained capture-feature model. "
        "Existing offline UNSW-NB15 models are not used here."
    )

    if "live_capture" not in st.session_state:
        st.session_state.live_capture = Capture()

    capture = st.session_state.live_capture

    try:
        available = get_if_list()

    except Exception as exc:
        st.error(
            f"Cannot list interfaces: {exc}. "
            "Check Npcap installation."
        )
        return

    if not available:
        st.info(
            "No interfaces found. Install/check Npcap "
            "and restart Streamlit."
        )
        return

    interface = st.selectbox(
        "Network interface",
        available,
        format_func=interface_label,
        disabled=capture.running,
    )

    st.caption(
        "Select the Wi-Fi or Ethernet adapter carrying your traffic."
    )

    authorized = st.checkbox(
        "I am authorized to capture traffic on this interface."
    )

    left, right = st.columns(2)

    if left.button(
        "Start capture",
        disabled=capture.running,
    ):
        if authorized:
            capture.start(interface)
            st.rerun()
        else:
            st.error("Confirm authorization before starting.")

    if right.button("Stop capture"):
        capture.stop()
        st.rerun()

    @st.fragment(run_every="2s")
    def monitor():
        frame, packets, evicted, expired = capture.snapshot()

        status = "Running" if capture.running else "Stopped"
        st.write(f"Status: {status}")

        active_label = (
            interface_label(capture.interface)
            if capture.interface
            else "None"
        )

        st.write(f"Active/last interface: {active_label}")

        first, second = st.columns(2)

        first.metric("IP packets processed", packets)
        second.metric("Retained flows", len(frame))

        st.caption(
            f"Evicted flows: {evicted}; "
            f"expired flows: {expired}. "
            "Kernel packet drops are not measured."
        )

        if capture.error:
            st.error(capture.error)

        if frame.empty:
            st.info("No captured IP flows yet.")

        else:
            st.subheader("Captured flow metadata")

            st.dataframe(
                frame,
                use_container_width=True,
            )

            st.download_button(
                "Download flow snapshot",
                frame.to_csv(index=False),
                "live_flows.csv",
                "text/csv",
                key="raw_flow_export",
            )

        st.caption(
            "Source means the first endpoint observed for a flow. "
            "Byte counts use observed IP packet lengths. "
            "Exports contain retained flows only. "
            "Stop capture before closing the browser."
        )

                # Run ML on this snapshot during every fragment refresh.
        # Missing models are handled by live_ui.py.
        with st.expander(
            "Live ML Detection · separate capture-flow models",
            expanded=st.session_state.get("edunet_live_focus", False),
        ):
            render_live_detection(frame)

    monitor()