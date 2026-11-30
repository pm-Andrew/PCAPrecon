from pathlib import Path

from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from backend.app import app
from backend.report import build_text_report


def test_text_report_uses_scanned_filename():
    """Text reports should identify the original uploaded filename."""
    report = {"scanned_file": "capture.pcapng"}
    for title in (
        "L1 Physical", "L2 Data Link", "L3 Network", "L4 Transport",
        "L5 Session", "L6 Presentation", "L7 Application",
    ):
        report[title] = ["N/A"]

    text = build_text_report(report)

    assert text.startswith("Scanned file: capture.pcapng\n")
    assert "L7 Application" in text


def test_rejects_unsupported_extension():
    """The API should reject capture names that are neither pcap nor pcapng."""
    client = TestClient(app)
    response = client.post(
        "/analyze",
        files={"file": ("capture.txt", b"not a capture", "text/plain")},
    )
    assert response.status_code == 415


def test_api_accepts_synthetic_pcap(tmp_path):
    """A synthetic pcap should travel through upload, analysis, and JSON reporting."""
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80) / Raw(b"x")
    capture = tmp_path / "capture.pcap"
    wrpcap(str(capture), [packet])

    client = TestClient(app)
    with capture.open("rb") as file:
        response = client.post(
            "/analyze",
            files={"file": ("capture.pcap", file, "application/vnd.tcpdump.pcap")},
            data={"http_ports": "80,8080"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["scanned_file"] == "capture.pcap"
    assert "L7 Application" in body
