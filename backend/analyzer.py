"""Packet capture analysis shared by the CLI and web application.

Scapy reads packets into protocol layers.  This module converts those layers
into a small set of reusable collections and a report organized by OSI layer.
"""

import re
import zlib
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from scapy.all import Ether, IP, IPv6, TCP, UDP, PcapReader, conf
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

from backend.arp import ARPAnalyzer


def decode_fields(value):
    """Recursively convert Scapy byte fields into JSON-friendly text."""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    if isinstance(value, dict):
        return {decode_fields(k): decode_fields(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [decode_fields(item) for item in value]
    return value


def mac_vendor(mac):
    """Look up a MAC address manufacturer using Scapy's local database."""
    try:
        return conf.manufdb._get_manuf(mac)
    except Exception:
        return "unknown"


def dechunk(body):
    """Decode HTTP chunked-transfer data and return any bytes after it."""
    out = b""
    while body:
        size_line, _, rest = body.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0], 16)
        except ValueError:
            return out, b""
        if size == 0:
            return out, rest[2:]
        out += rest[:size]
        body = rest[size + 2:]
    return out, b""


def reassemble(segments):
    """Place TCP payloads in sequence order while eliminating retransmits.

    Sequence numbers wrap at 32 bits, so relative offsets are masked before
    sorting.  Keeping the first payload for a sequence offset also ignores a
    retransmitted copy of the same bytes.
    """
    if not segments:
        return b""
    base = segments[0][0]
    unique = {}
    for seq, payload in segments:
        unique.setdefault((seq - base) & 0xFFFFFFFF, payload)
    return b"".join(payload for _, payload in sorted(unique.items()))


def split_messages(stream):
    """Split a reassembled HTTP stream into header/body message pairs."""
    while stream:
        head, sep, rest = stream.partition(b"\r\n\r\n")
        if not sep:
            break
        headers = head.lower()
        length = re.search(rb"content-length:\s*(\d+)", headers)
        if b"transfer-encoding: chunked" in headers:
            body, stream = dechunk(rest)
        elif length:
            n = int(length.group(1))
            body, stream = rest[:n], rest[n:]
        else:
            body, stream = rest, b""
        yield headers, body


class Capture:
    """Aggregated packet metadata and protocol payloads for one capture."""
    def __init__(self):
        # Sets keep unique addresses and ports; defaultdicts collect session data.
        self.link_types = set()
        self.pcapng_interfaces = []
        self.macs = {"src": set(), "dst": set()}
        self.ips = {"src": set(), "dst": set()}
        self.ports = {"TCP": {"src": set(), "dst": set()},
                      "UDP": {"src": set(), "dst": set()}}
        self.sessions = defaultdict(int)
        self.streams = defaultdict(list)
        self.http = defaultdict(list)
        self.tls = defaultdict(set)
        self.arp = ARPAnalyzer()


def _interface_dict(interface):
    """Normalize pcapng interface objects or dictionaries into report fields."""
    if isinstance(interface, dict):
        return decode_fields(interface)
    fields = {}
    for name in ("ifname", "name", "description", "descr", "linktype", "snaplen"):
        value = getattr(interface, name, None)
        if value is not None:
            fields[name] = decode_fields(value)
    return fields or {"interface": str(interface)}


def _tls_payload(tcp_payload):
    """Return a TLS record content type when the payload begins like TLS."""
    if len(tcp_payload) < 5:
        return None
    if tcp_payload[0] not in (20, 21, 22, 23) or tcp_payload[1] != 3:
        return None
    content_types = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
    return content_types.get(tcp_payload[0], "Unknown")


def analyze(path, include_security=True):
    """Stream a capture once and collect physical through application data."""
    cap = Capture()
    with PcapReader(str(path)) as reader:
        # Reader metadata describes capture format and pcapng interfaces.
        link_type = getattr(reader, "linktype", None)
        if link_type is not None:
            cap.link_types.add(int(link_type))

        interfaces = getattr(reader, "interfaces", None)
        if interfaces:
            cap.pcapng_interfaces = [_interface_dict(item) for item in interfaces]

        for frame_number, pkt in enumerate(reader, start=1):
            if include_security:
                cap.arp.process(frame_number, pkt)
            # L2: Ethernet source and destination MAC addresses.
            if Ether in pkt:
                cap.macs["src"].add(pkt[Ether].src)
                cap.macs["dst"].add(pkt[Ether].dst)

            # L3: Prefer IPv4 when present; otherwise inspect IPv6.
            ip = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
            if ip is not None:
                cap.ips["src"].add(ip.src)
                cap.ips["dst"].add(ip.dst)

            for name, layer in (("TCP", TCP), ("UDP", UDP)):
                # L4: Collect unique source and destination transport ports.
                if layer in pkt:
                    cap.ports[name]["src"].add(int(pkt[layer].sport))
                    cap.ports[name]["dst"].add(int(pkt[layer].dport))

            if TCP in pkt and ip is not None:
                tcp = pkt[TCP]
                # A directional source-to-destination tuple identifies a session.
                key = f"TCP {ip.src}:{tcp.sport} > {ip.dst}:{tcp.dport}"
                cap.sessions[key] += 1

                payload = bytes(tcp.payload)
                if payload:
                    # Retain sequence numbers so payload bytes can be reassembled.
                    cap.streams[key].append((int(tcp.seq), payload))
                    # The TLS record header is only inspected as a coarse detector.
                    tls_type = _tls_payload(payload)
                    if tls_type:
                        cap.tls[key].add(tls_type)

                if HTTP in pkt:
                    # Decode Scapy request/response fields, or retain a generic HTTP summary.
                    if pkt.haslayer(HTTPRequest):
                        cap.http[key].append(decode_fields(pkt[HTTPRequest].fields))
                    elif pkt.haslayer(HTTPResponse):
                        cap.http[key].append(decode_fields(pkt[HTTPResponse].fields))
                    else:
                        cap.http[key].append(pkt[HTTP].summary())
    return cap


def analyze_arp(path):
    """Run only the ARP security scan in its own streaming capture pass."""
    arp = ARPAnalyzer()
    with PcapReader(str(path)) as reader:
        for frame_number, packet in enumerate(reader, start=1):
            arp.process(frame_number, packet)
    return arp.report()


def link_type_name(link_type):
    """Combine Scapy's numeric link type with its human-readable layer name."""
    names = getattr(conf.l2types, "num2layer", {})
    layer = names.get(link_type)
    if layer is not None:
        return f"{link_type} ({layer.__name__})"
    return str(link_type)


def build_report(path, cap, include_security=True):
    """Convert collected capture data into the JSON shape used by both UIs."""
    gzip_results = []
    # Reassemble each TCP session before looking for gzip-encoded HTTP bodies.
    for key, segments in sorted(cap.streams.items()):
        for headers, body in split_messages(reassemble(segments)):
            if not re.search(rb"content-encoding:\s*gzip", headers):
                continue
            try:
                decompressed = zlib.decompressobj(15 + 32).decompress(body)
                gzip_results.append({
                    "session": key,
                    "status": "ok",
                    "data": decompressed.decode(errors="replace"),
                    "error": None,
                })
            except zlib.error as exc:
                gzip_results.append({
                    "session": key,
                    "status": "error",
                    "data": None,
                    "error": str(exc),
                })

    physical = {
        "capture_link_type": [link_type_name(value) for value in sorted(cap.link_types)]
                            if cap.link_types else ["N/A"],
        "pcapng_interface_info": cap.pcapng_interfaces or ["N/A"],
    }

    data_link = {
        "MACs": {
            side: [
                {"address": mac, "vendor": mac_vendor(mac)}
                for mac in sorted(cap.macs[side])
            ] if cap.macs[side] else ["N/A"]
            for side in ("src", "dst")
        }
    }

    network = {
        side: sorted(cap.ips[side]) if cap.ips[side] else ["N/A"]
        for side in ("src", "dst")
    }

    transport = {
        proto: {
            side: sorted(cap.ports[proto][side]) if cap.ports[proto][side] else ["N/A"]
            for side in ("src", "dst")
        }
        for proto in ("TCP", "UDP")
    }

    session = {
        "tcp_sessions": [
            {"session": key, "packet_count": count}
            for key, count in sorted(cap.sessions.items())
        ] if cap.sessions else ["N/A"]
    }

    presentation = {
        "gzip": gzip_results if gzip_results else ["N/A"],
        "tls": [
            {"session": key, "content_types": sorted(types)}
            for key, types in sorted(cap.tls.items())
        ] if cap.tls else ["N/A"],
    }

    application = {
        "http": [
            {"session": key, "messages": entries}
            for key, entries in sorted(cap.http.items())
        ] if cap.http else ["N/A"]
    }

    report = {
        "scanned_file": Path(path).name,
        "L1 Physical": physical,
        "L2 Data Link": data_link,
        "L3 Network": network,
        "L4 Transport": transport,
        "L5 Session": session,
        "L6 Presentation": presentation,
        "L7 Application": application,
    }
    if include_security:
        report["Security"] = {
            "Layer 2: Data Link": {
                "ARP Poisoning": cap.arp.report(),
            }
        }
    return report
