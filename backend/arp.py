"""Heuristic ARP poisoning analysis for packets in a capture."""

from collections import defaultdict

from scapy.all import ARP, Ether


ZERO = "00:00:00:00:00:00"
BROADCAST = "ff:ff:ff:ff:ff:ff"


class ARPAnalyzer:
    """Track ARP claims and findings during a single streaming capture pass."""

    def __init__(self):
        self.ip_to_macs = defaultdict(set)
        self.mac_to_ips = defaultdict(set)
        self.target_bindings = defaultdict(set)
        self.requests = set()
        self.unsolicited_count = defaultdict(int)
        self.sent_log = []
        self.alerts = []
        self.arp_frames = 0

    def process(self, frame_number, packet):
        """Record one packet, preserving the original script's alert rules."""
        if ARP not in packet:
            return

        self.arp_frames += 1
        arp = packet[ARP]
        if arp.psrc == "0.0.0.0":
            return

        sender_mac = arp.hwsrc.lower()
        receiver_mac = arp.hwdst.lower()
        if receiver_mac == ZERO and Ether in packet:
            receiver_mac = packet[Ether].dst.lower()

        self.sent_log.append((frame_number, sender_mac, arp.psrc, receiver_mac))

        if arp.op == 1:
            self.requests.add((arp.psrc, arp.pdst))

        if arp.op == 2 and arp.hwdst.lower() != ZERO and arp.pdst != "0.0.0.0":
            self.target_bindings[arp.pdst].add(arp.hwdst.lower())

        if Ether in packet and packet[Ether].src.lower() != sender_mac:
            self._alert(
                frame_number,
                f"Ethernet src {packet[Ether].src} != ARP sender {arp.hwsrc}",
                sender_mac,
                receiver_mac,
            )

        if arp.op == 2 and arp.psrc != arp.pdst and (arp.pdst, arp.psrc) not in self.requests:
            self.unsolicited_count[sender_mac] += 1
            self._alert(
                frame_number,
                f"Unsolicited reply, {arp.hwsrc} says {arp.psrc} is at it (target {arp.pdst})",
                sender_mac,
                receiver_mac,
            )

        if self.ip_to_macs[arp.psrc] and sender_mac not in self.ip_to_macs[arp.psrc]:
            existing = ", ".join(sorted(self.ip_to_macs[arp.psrc]))
            self._alert(
                frame_number,
                f"Duplicate IP {arp.psrc}: {sender_mac} vs {existing}",
                sender_mac,
                receiver_mac,
            )
        self.ip_to_macs[arp.psrc].add(sender_mac)

        if self.mac_to_ips[sender_mac] and arp.psrc not in self.mac_to_ips[sender_mac]:
            existing = ", ".join(sorted(self.mac_to_ips[sender_mac]))
            self._alert(
                frame_number,
                f"MAC {sender_mac} claims {arp.psrc}, also {existing}",
                sender_mac,
                receiver_mac,
            )
        self.mac_to_ips[sender_mac].add(arp.psrc)

    def _alert(self, frame_number, message, sender_mac, receiver_mac):
        self.alerts.append({
            "frame_number": frame_number,
            "message": f"Frame {frame_number}: {message}",
            "sender_mac": sender_mac,
            "receiver_mac": receiver_mac,
        })

    def report(self):
        """Return JSON-friendly findings, explicitly labeling heuristic outcomes."""
        if not self.arp_frames:
            return {
                "arp_frames": 0,
                "alerts": [],
                "verdict": {
                    "status": "no_arp_traffic",
                    "summary": "No ARP traffic was observed; no conclusion can be drawn.",
                },
                "suspected_attacker": None,
                "spoofed_ips": [],
                "targets": [],
                "conflicting_macs": [],
                "frame_numbers": [],
                "heuristic": True,
            }

        known_macs = defaultdict(set)
        for ip, macs in self.ip_to_macs.items():
            known_macs[ip] |= macs
        for ip, macs in self.target_bindings.items():
            known_macs[ip] |= macs

        spoofed = defaultdict(set)
        for ip, macs in known_macs.items():
            if len(macs) > 1:
                for mac in self.ip_to_macs[ip]:
                    spoofed[mac].add(ip)

        base = {
            "arp_frames": self.arp_frames,
            "alerts": self.alerts,
            "suspected_attacker": None,
            "spoofed_ips": [],
            "targets": [],
            "conflicting_macs": [],
            "frame_numbers": sorted({alert["frame_number"] for alert in self.alerts}),
            "heuristic": True,
        }
        if not spoofed:
            base["verdict"] = {
                "status": "no_conflict_observed",
                "summary": "No conflicting IP ownership was observed; no attacker was identified by this heuristic.",
            }
            return base

        scores = {
            mac: len(ips) + self.unsolicited_count[mac]
            for mac, ips in spoofed.items()
        }
        highest_score = max(scores.values())
        candidates = sorted(mac for mac, score in scores.items() if score == highest_score)

        if len(candidates) > 1:
            base["verdict"] = {
                "status": "inconclusive",
                "summary": "Could not decide which MAC is the attacker; multiple candidates have the same heuristic score.",
            }
            base["conflicting_macs"] = [
                {"mac": mac, "claimed_ips": sorted(spoofed[mac])}
                for mac in candidates
            ]
            return base

        attacker = candidates[0]
        base["suspected_attacker"] = attacker
        base["verdict"] = {
            "status": "suspected_poisoning",
            "summary": "ARP poisoning is suspected by this heuristic; confirm the findings against trusted network information.",
        }
        base["spoofed_ips"] = [
            {
                "ip": ip,
                "owner_macs": sorted(known_macs[ip] - {attacker}),
                "frame_numbers": sorted(
                    frame for frame, sender, claimed_ip, _ in self.sent_log
                    if sender == attacker and claimed_ip == ip
                ),
            }
            for ip in sorted(spoofed[attacker])
        ]

        ips_of = defaultdict(set)
        for ip, macs in known_macs.items():
            for mac in macs:
                ips_of[mac].add(ip)

        targets = defaultdict(list)
        for frame, sender_mac, sender_ip, receiver_mac in self.sent_log:
            if sender_mac == attacker and sender_ip in spoofed[attacker]:
                if receiver_mac not in (ZERO, BROADCAST, attacker):
                    targets[receiver_mac].append(frame)
        base["targets"] = [
            {
                "mac": mac,
                "ips": sorted(ips_of[mac]),
                "frame_numbers": sorted(frames),
            }
            for mac, frames in sorted(targets.items())
        ]
        return base
