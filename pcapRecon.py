# Andrew
# pcapRecon_app.py
# Merged: Recon.py, extractSessions.py, extractHTTP.py, extractGZIP.py
"""Standalone command-line entry point for capture reconnaissance.

This script mirrors the web analyzer while writing a text report to disk.
"""

import argparse
import re
import zlib
from collections import defaultdict
from contextlib import redirect_stdout
from pathlib import Path
from pprint import pp

# Using the Scapy library
from scapy.all import Ether, IP, IPv6, TCP, UDP, PcapReader, bind_layers, conf
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

from backend.arp import ARPAnalyzer
from backend.report import format_value

DEFAULT_PCAP = 'http.pcapng'


# Helpers
# ==================================================
def decode_fields(value):
    """Recursively turn bytes in scapy HTTP fields into readable strings."""
    if isinstance(value, bytes):
        return value.decode(errors='replace')
    if isinstance(value, dict):
        return {decode_fields(k): decode_fields(v) for k, v in value.items()}
    return value


def mac_vendor(mac):
    """Vendor lookup from scapy's bundled manuf database."""
    try:
        return conf.manufdb._get_manuf(mac)
    except Exception:
        return 'unknown'


def dechunk(body):
    """Undo HTTP chunked transfer encoding. Returns (decoded body, leftover bytes)."""
    out = b''
    while body:
        size_line, _, rest = body.partition(b'\r\n')
        try:
            size = int(size_line.split(b';')[0], 16)
        except ValueError:
            return out, b''
        if size == 0:
            return out, rest[2:]  # skip final CRLF
        out += rest[:size]
        body = rest[size + 2:]
    return out, b''


def reassemble(segments):
    """Join a session's TCP payloads in sequence order, dropping retransmits.
    Offsets are relative to the first captured segment and masked to 32 bits,
    so sequence number wraparound sorts correctly."""
    base = segments[0][0]
    unique = {}
    for seq, payload in segments:
        unique.setdefault((seq - base) & 0xFFFFFFFF, payload)
    return b''.join(payload for _, payload in sorted(unique.items()))


def split_messages(stream):
    """Walk a reassembled stream and yield (lowercased headers, body) for each HTTP message."""
    while stream:
        head, sep, rest = stream.partition(b'\r\n\r\n')
        if not sep:
            break
        headers = head.lower()
        length = re.search(rb'content-length:\s*(\d+)', headers)
        if b'transfer-encoding: chunked' in headers:
            body, stream = dechunk(rest)
        elif length:
            n = int(length.group(1))
            body, stream = rest[:n], rest[n:]
        else:
            body, stream = rest, b''
        yield headers, body


# Single streaming pass over the capture
# ==================================================
class Capture:
    def __init__(self):
        # Unique sets store addresses and ports; other collections retain counts or payloads.
        self.macs = {'src': set(), 'dst': set()}                  # layer 1 & 2
        self.ips = {'src': set(), 'dst': set()}                   # layer 3
        self.ports = {'TCP': {'src': set(), 'dst': set()},        # layer 4
                      'UDP': {'src': set(), 'dst': set()}}
        self.sessions = defaultdict(int)                          # key -> packet count
        self.streams = defaultdict(list)                          # key -> [(seq, payload)]
        self.http = defaultdict(list)                             # key -> [decoded HTTP info]
        self.arp = ARPAnalyzer()


def analyze(path):
    """Stream the capture and collect metadata from each packet layer."""
    cap = Capture()
    with PcapReader(path) as reader:
        for frame_number, pkt in enumerate(reader, start=1):
            cap.arp.process(frame_number, pkt)
            # Layer 1 & 2 : Physical & Data Link
            if Ether in pkt:
                cap.macs['src'].add(pkt[Ether].src)
                cap.macs['dst'].add(pkt[Ether].dst)

            # Layer 3 : Network (IPv4 + IPv6)
            ip = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
            if ip is not None:
                cap.ips['src'].add(ip.src)
                cap.ips['dst'].add(ip.dst)

            # Layer 4 : Transport (TCP + UDP)
            # https://www.speedguide.net/port.php?port=80
            for name, layer in (('TCP', TCP), ('UDP', UDP)):
                if layer in pkt:
                    cap.ports[name]['src'].add(pkt[layer].sport)
                    cap.ports[name]['dst'].add(pkt[layer].dport)

            # Sessions, TCP streams, HTTP
            if TCP in pkt and ip is not None:
                tcp = pkt[TCP]
                # Session direction and address pair form the report key.
                key = f'TCP {ip.src}:{tcp.sport} > {ip.dst}:{tcp.dport}'
                cap.sessions[key] += 1

                payload = bytes(tcp.payload)
                if payload:
                    # Preserve TCP sequence numbers for later stream reassembly.
                    cap.streams[key].append((tcp.seq, payload))

                if HTTP in pkt:
                    if pkt.haslayer(HTTPRequest):
                        cap.http[key].append(decode_fields(pkt[HTTPRequest].fields))
                    elif pkt.haslayer(HTTPResponse):
                        cap.http[key].append(decode_fields(pkt[HTTPResponse].fields))
                    else:
                        cap.http[key].append(pkt[HTTP].summary())
    return cap


# Reports
# ==================================================
def report_recon(cap):
    """Print OSI layer 1-4 reconnaissance values."""
    print('Reconnaissance Report')
    print('---------------')
    # Layer 1 can't be read from a pcap (captures start at layer 2)
    for side in ('src', 'dst'):
        macs = [f'{m} ({mac_vendor(m)})' for m in sorted(cap.macs[side])]
        print(f'MACs  [{side}]: {macs}')
    for side in ('src', 'dst'):
        print(f'IPs   [{side}]: {sorted(cap.ips[side])}')
    for proto in ('TCP', 'UDP'):
        for side in ('src', 'dst'):
            print(f'Ports [{proto} {side}]: {sorted(cap.ports[proto][side])}')


def report_sessions(cap):
    """Print each discovered TCP session key."""
    for key in cap.sessions:
        print(key)


def report_http(cap):
    """Print decoded HTTP request or response fields by session."""
    for key, entries in cap.http.items():
        pp(key)
        for entry in entries:
            pp(entry)
        print()


def report_gzip(cap):
    """Reassemble each TCP stream and print any decompressed gzip HTTP body."""
    for key, segments in cap.streams.items():
        for headers, body in split_messages(reassemble(segments)):
            if not re.search(rb'content-encoding:\s*gzip', headers):
                continue
            print(key)
            try:
                print(zlib.decompressobj(15 + 32).decompress(body))
            except zlib.error as e:
                print(f'  decompress failed: {e}')


# Main
# ==================================================
def section(title):
    print(f'\n{"=" * 60}\n{title}\n{"=" * 60}')


def main():
    """Parse CLI options, analyze the capture, and write its text report."""
    parser = argparse.ArgumentParser(description='Inspect a pcap/pcapng file with Scapy.')
    parser.add_argument('pcap', nargs='?', default=DEFAULT_PCAP, help='capture file')
    parser.add_argument('--http-ports', type=int, nargs='+', default=[],
                        help='extra TCP ports to dissect as HTTP (80 and 8080 are built in)')
    args = parser.parse_args()

    for port in args.http_ports:
        # Bind additional ports in both directions so Scapy dissects HTTP there.
        bind_layers(TCP, HTTP, sport=port)
        bind_layers(TCP, HTTP, dport=port)

    cap = analyze(args.pcap)

    # Output file is named after the scanned file: http.pcapng -> pcapRecon_http.txt
    out_path = Path(f'pcapRecon_{Path(args.pcap).stem}.txt')

    with open(out_path, 'w', encoding='utf-8') as f, redirect_stdout(f):
        # Redirect only report printing; the final saved-message remains in the terminal.
        print(f'Scanned file: {args.pcap}')
        section('RECON')
        report_recon(cap)
        section('SESSIONS')
        report_sessions(cap)
        section('HTTP')
        report_http(cap)
        section('GZIP')
        report_gzip(cap)
        section('SECURITY')
        print(format_value({
            'Layer 2: Data Link': {
                'ARP Poisoning': cap.arp.report(),
            }
        }))

    print(f'Saved to {out_path}')


if __name__ == '__main__':
    main()
