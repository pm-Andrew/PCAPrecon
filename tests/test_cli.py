from scapy.all import ARP, Ether, wrpcap

from pcapRecon import main


def test_cli_text_output_contains_layered_security_findings(tmp_path, monkeypatch):
    victim_mac = "00:00:00:00:00:02"
    gateway_mac = "00:00:00:00:00:01"
    attacker_mac = "00:00:00:00:00:03"
    capture = tmp_path / "arp.pcap"
    wrpcap(str(capture), [
        Ether(src=victim_mac) / ARP(
            op=1, hwsrc=victim_mac, psrc="10.0.0.2",
            hwdst="00:00:00:00:00:00", pdst="10.0.0.1",
        ),
        Ether(src=gateway_mac, dst=victim_mac) / ARP(
            op=2, hwsrc=gateway_mac, psrc="10.0.0.1",
            hwdst=victim_mac, pdst="10.0.0.2",
        ),
        Ether(src=attacker_mac, dst=victim_mac) / ARP(
            op=2, hwsrc=attacker_mac, psrc="10.0.0.1",
            hwdst=victim_mac, pdst="10.0.0.2",
        ),
        Ether(src=attacker_mac, dst=victim_mac) / ARP(
            op=2, hwsrc=attacker_mac, psrc="10.0.0.1",
            hwdst=victim_mac, pdst="10.0.0.99",
        ),
    ])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["pcapRecon.py", str(capture)])

    main()

    output = (tmp_path / "pcapRecon_arp.txt").read_text(encoding="utf-8")
    assert "SECURITY" in output
    assert "suspected_poisoning" in output
    assert attacker_mac in output
    assert gateway_mac in output
    assert "frame_numbers: 3" in output
