import gzip
from scapy.all import Ether, IP, IPv6, UDP, TCP, Raw, wrpcap
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

from backend.analyzer import analyze, build_report, reassemble


def test_ipv6_udp_and_mac_report(tmp_path):
    """Verify that IPv6, UDP, and Ethernet fields reach the OSI-layer report."""
    packets = [
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") /
        IPv6(src="2001:db8::1", dst="2001:db8::2") /
        UDP(sport=53000, dport=53) /
        Raw(b"dns")
    ]
    path = tmp_path / "ipv6.pcap"
    wrpcap(str(path), packets)

    report = build_report(path, analyze(path))

    assert report["L3 Network"]["src"] == ["2001:db8::1"]
    assert report["L4 Transport"]["UDP"]["dst"] == [53]
    assert report["L2 Data Link"]["MACs"]["src"][0]["address"] == "00:11:22:33:44:55"


def test_reassembly_sequence_wraparound():
    """TCP sequence numbers near 2^32 must sort and reassemble correctly."""
    segments = [(0xFFFFFFFE, b"abc"), ((0xFFFFFFFE + 1) & 0xFFFFFFFF, b"def")]
    assert reassemble(segments) == b"abcdef"


def test_gzip_http_response(tmp_path):
    """A gzip response split across TCP packets should be reassembled and decoded."""
    encoded = gzip.compress(b"hello from gzip")
    headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Encoding: gzip\r\n"
        b"Content-Length: " + str(len(encoded)).encode() + b"\r\n\r\n"
    )
    stream = headers + encoded
    split_at = len(headers) + 5
    packets = [
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") /
        TCP(sport=8080, dport=12345, seq=100) /
        Raw(stream[:split_at]),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") /
        TCP(sport=8080, dport=12345, seq=100 + split_at) /
        Raw(stream[split_at:]),
    ]
    path = tmp_path / "gzip.pcap"
    wrpcap(str(path), packets)

    report = build_report(path, analyze(path))
    gzip_report = report["L6 Presentation"]["gzip"]

    assert gzip_report != ["N/A"]
    assert gzip_report[0]["status"] == "ok"
    assert gzip_report[0]["data"] == "hello from gzip"


def test_multiple_http_responses_do_not_crash(tmp_path):
    """Scapy HTTP response objects with payload data must not raise during analysis."""
    packet = (
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") /
        TCP(sport=80, dport=12345, seq=1) /
        HTTP() / HTTPResponse(Status_Code=b"200", Reason_Phrase=b"OK") /
        Raw(b"first")
    )
    path = tmp_path / "http.pcap"
    wrpcap(str(path), [packet])

    report = build_report(path, analyze(path))
    assert report["L7 Application"]["http"] != ["N/A"]


def test_non_gzip_payload_is_not_gzip_result(tmp_path):
    """Plain HTTP bodies must not be reported as presentation-layer gzip output."""
    packet = (
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") /
        TCP(sport=12345, dport=80, seq=1) /
        Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest")
    )
    path = tmp_path / "plain.pcap"
    wrpcap(str(path), [packet])

    report = build_report(path, analyze(path))
    assert report["L6 Presentation"]["gzip"] == ["N/A"]
