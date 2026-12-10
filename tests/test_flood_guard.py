#!/usr/bin/env python3
"""Run with python3 tests/test_flood_guard.py. No firewall changes required."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpn_cli


class FloodGuardTests(unittest.TestCase):
    def test_iptables_check_output_does_not_enter_restore_transaction(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            commands = {
                "iptables-nft": """#!/bin/sh
case "$*" in
    *'-S FORWARD'*) echo '-A FORWARD -i ppp+ -j VPN-EGRESS-GUARD' ;;
    *' -C '*) echo 'Unexpected formatted rule from iptables -C' ;;
esac
""",
                "iptables-nft-restore": '#!/bin/sh\ncat > "$TRACE"\n',
                "nft": "#!/bin/sh\nexit 0\n",
            }
            for name, body in commands.items():
                path = work / name
                path.write_text(body)
                path.chmod(0o755)
            base = Path(__file__).resolve().parents[1]
            trace = work / "restore.txt"
            subprocess.run(["bash", str(base / "vpn-firewall.sh"), "apply",
                            str(base / "vpn_egress.conf"), str(work)], check=True,
                           env=dict(os.environ, PATH=f"{work}:{os.environ['PATH']}", TRACE=str(trace)))
            self.assertEqual(trace.read_text().splitlines(), [
                "*filter", "-D FORWARD -i ppp+ -j VPN-EGRESS-GUARD",
                "-I FORWARD 1 -i ppp+ -j VPN-EGRESS-GUARD", "COMMIT",
            ])

    def test_conntrack_uses_original_tuple_and_counts_unique_destinations(self):
        flows = "\n".join((
            "ipv4 2 tcp 6 28 SYN_SENT src=192.168.10.12 dst=203.0.113.1 [UNREPLIED] src=203.0.113.1 dst=198.51.100.1",
            "ipv4 2 udp 17 29 src=192.168.10.12 dst=203.0.113.1 src=203.0.113.1 dst=198.51.100.1",
            "ipv4 2 tcp 6 120 ESTABLISHED src=203.0.113.2 dst=198.51.100.1 src=192.168.10.12 dst=203.0.113.2",
        ))
        sessions = [{"ip": "192.168.10.12", "username": "klien"}]
        with patch.object(vpn_cli, "read_network_state", return_value=flows), \
                patch.object(vpn_cli, "get_active_sessions", return_value=sessions):
            summary = vpn_cli.get_conntrack_summary()["flows"]
        self.assertEqual((summary["total"], summary["unreplied"], summary["syn_sent"]), (3, 1, 1))
        self.assertEqual(set(summary["clients"]), {"192.168.10.12"})
        client = summary["clients"]["192.168.10.12"]
        self.assertEqual([client[key] for key in ("username", "total", "unreplied", "destinations", "pending_syn")],
                         ["klien", 2, 1, 1, 1])

    def test_swarm_requires_diverse_ips_and_ports_from_one_client_port(self):
        sessions = [
            {"ip": f"192.168.10.{i}", "username": name, "interface": f"ppp{i}"}
            for i, name in enumerate(("peer", "quic", "game", "internal", "beberapa-port"), start=2)
        ]
        lines = []
        for i in range(85):
            for client, sport, dst, dport in (
                (2, 11177, f"11.0.0.{i + 1}", 20000 + i % 83),
                (3, 11177, f"11.0.0.{i + 1}", 443),
                (4, 11177, "11.0.0.1", 20000 + i),
                (5, 11177, f"192.168.70.{i + 1}", 20000 + i),
                (6, 20000 + i, f"11.0.0.{i + 1}", 30000 + i),
            ):
                lines.append(f"ipv4 2 udp 17 25 src=192.168.10.{client} dst={dst} sport={sport} dport={dport} "
                             f"src={dst} dst=11.1.1.1 sport={dport} dport=55000")
        with patch.object(vpn_cli, "read_network_state", return_value="\n".join(lines)), \
                patch.object(vpn_cli, "get_active_sessions", return_value=sessions):
            findings = vpn_cli.get_flood_findings(vpn_cli.get_conntrack_summary())
        self.assertEqual(len(findings), 1)
        self.assertIn("port sumber 11177, 85 IP tujuan, 83 port tujuan", next(iter(findings.values())))
        self.assertIn("'peer' (192.168.10.2, ppp2)", next(iter(findings.values())))

    def test_pending_syn_and_unreplied_volume_are_separate_signals(self):
        sessions = [
            {"ip": "192.168.10.2", "username": "scan"},
            {"ip": "192.168.10.3", "username": "koneksi-macet"},
            {"ip": "192.168.10.4", "username": "trafik-terjawab"},
            {"ip": "192.168.10.5", "username": "koneksi-banyak"},
        ]
        lines = [f"tcp 6 23 SYN_SENT src=192.168.10.2 dst=192.168.70.{i} sport=11177 dport=139 [UNREPLIED]"
                 for i in range(1, 80)]
        lines.extend(f"tcp 6 23 SYN_SENT src=192.168.10.3 dst=11.0.0.1 sport={20000 + i} dport=443 [UNREPLIED]"
                     for i in range(320))
        lines.extend(f"tcp 6 23 ESTABLISHED src=192.168.10.4 dst=11.0.0.1 sport={20000 + i} dport=443"
                     for i in range(320))
        lines.extend(f"tcp 6 23 ESTABLISHED src=192.168.10.5 dst=11.0.0.1 sport={20000 + i} dport=443"
                     for i in range(1000))
        with patch.object(vpn_cli, "read_network_state", return_value="\n".join(lines)), \
                patch.object(vpn_cli, "get_active_sessions", return_value=sessions):
            findings = vpn_cli.get_flood_findings(vpn_cli.get_conntrack_summary())
        self.assertEqual(len(findings), 3)
        self.assertTrue(any("Indikasi scan TCP 'scan'" in line for line in findings.values()))
        self.assertTrue(any("Indikasi flood koneksi 'koneksi-macet'" in line for line in findings.values()))
        self.assertTrue(any("Beban koneksi tinggi 'koneksi-banyak'" in line for line in findings.values()))

    def test_client_alert_requires_consecutive_samples_and_uses_own_cooldown(self):
        key = ("192.168.10.2", "klien", "ppp2", "123", 42, "swarm", "11177")
        evidence = {key: "Indikasi swarm UDP/P2P"}
        with patch.object(vpn_cli, "log_watchdog_event") as log, patch.object(vpn_cli, "kick_session") as kick:
            alerts = vpn_cli.log_persistent_flood_findings(evidence, set(), {}, 10)
            log.assert_not_called()
            alerts = vpn_cli.log_persistent_flood_findings(evidence, {key}, alerts, 20)
            self.assertIn("dua sampel berturut-turut", log.call_args.args[0])
            alerts = vpn_cli.log_persistent_flood_findings(evidence, {key}, alerts, 70)
            self.assertEqual(log.call_count, 1)
            vpn_cli.log_persistent_flood_findings(evidence, {key}, alerts, 80)
            self.assertEqual(log.call_count, 2)
            kick.assert_not_called()

    def test_empty_conntrack_dump_is_available(self):
        with patch.object(vpn_cli, "read_network_state", return_value=""), \
                patch.object(vpn_cli, "get_active_sessions", return_value=[]):
            self.assertEqual(vpn_cli.get_conntrack_summary()["flows"]["total"], 0)

    def test_guard_reports_counters_and_checks_jump_order(self):
        jump = "[0:0] -A FORWARD -i ppp+ -j VPN-EGRESS-GUARD"
        accept = "[0:0] -A FORWARD -i ppp+ -j ACCEPT"
        base = "\n".join((
            jump, accept,
            "[2:80] -A VPN-EGRESS-GUARD -m comment --comment vpn-drop-private -j DROP",
            "[3:120] -A VPN-EGRESS-GUARD -m comment --comment vpn-drop-private -j DROP",
            "[4:160] -A VPN-EGRESS-GUARD -m comment --comment vpn-drop-smb -j DROP",
            "[23:920] -A VPN-EGRESS-GUARD -m comment --comment vpn-observe-new",
        ))
        signature = "\n[6:240] -A VPN-EGRESS-GUARD -m comment --comment vpn-drop-bt-signature -j DROP"
        port = "\n[7:280] -A VPN-EGRESS-GUARD -m comment --comment vpn-drop-bt-port -j DROP"
        marker = '\n[0:0] -A VPN-EGRESS-GUARD -m comment --comment "vpn-config-{}:observasi" -j RETURN'
        rules = base + signature + port + marker.format("v2:1")
        early = json.dumps({"nftables": [
            {"chain": {"hook": "prerouting", "prio": -300}},
            {"counter": {"name": "vpn_route_drop", "packets": 12}},
            {"rule": {"expr": [{"counter": "vpn_route_drop"}, {"drop": None}]}},
        ]})
        with patch.object(vpn_cli, "read_network_state", side_effect=(rules, early)):
            guard = vpn_cli.get_egress_guard_drops()
        self.assertTrue(guard["active"])
        self.assertTrue(guard["early"])
        self.assertTrue(guard["bittorrent"])
        self.assertEqual(guard["mode"], "observasi")
        self.assertEqual(guard["new_packets"], 23)
        self.assertEqual(guard["drops"], {
            "vpn-drop-private": 5, "vpn-drop-smb": 4, "vpn-route-drop": 12,
            "vpn-drop-bt-signature": 6, "vpn-drop-bt-port": 7,
        })
        with patch.object(vpn_cli, "read_network_state", side_effect=(base + signature + marker.format("v2:0"), early)):
            self.assertTrue(vpn_cli.get_egress_guard_drops()["bittorrent"])
        with patch.object(vpn_cli, "read_network_state", side_effect=(base + port + marker.format("v2:1"), early)):
            self.assertFalse(vpn_cli.get_egress_guard_drops()["active"])
        with patch.object(vpn_cli, "read_network_state", side_effect=(base + marker.format("v1"), early)):
            legacy = vpn_cli.get_egress_guard_drops()
        self.assertTrue(legacy["active"])
        self.assertFalse(legacy["bittorrent"])
        self.assertIn("Muat ulang", vpn_cli.egress_guard_status(legacy)[0])
        with patch.object(vpn_cli, "read_network_state", side_effect=(accept + "\n" + rules, early)):
            self.assertFalse(vpn_cli.get_egress_guard_drops()["active"])
        with patch.object(vpn_cli, "read_network_state", return_value=None):
            missing = vpn_cli.get_egress_guard_drops()
        self.assertIsNone(missing["active"])
        self.assertIsNone(missing["early"])

    def test_watchdog_alert_does_not_kick_and_limits_log_rate(self):
        totals = {"count": 820, "max": 1024}
        guard = {"drops": {"vpn-route-drop": 12}}
        with patch.object(vpn_cli, "get_conntrack_summary", return_value=totals) as summary, \
                patch.object(vpn_cli, "get_egress_guard_drops", return_value=guard), \
                patch.object(vpn_cli.time, "monotonic", side_effect=(100, 130, 160)), \
                patch.object(vpn_cli, "log_watchdog_event") as log, \
                patch.object(vpn_cli, "kick_session") as kick:
            drops, last_alert = vpn_cli.check_flood_alerts({"vpn-route-drop": 10})
            self.assertIn("[FLOOD-ALERT]", log.call_args.args[0])
            self.assertIn("+2 paket", log.call_args.args[0])
            drops, last_alert = vpn_cli.check_flood_alerts(drops, last_alert)
            self.assertEqual(log.call_count, 1)
            vpn_cli.check_flood_alerts(drops, last_alert)
            self.assertEqual(log.call_count, 2)
            kick.assert_not_called()
            summary.assert_called_with(include_flows=False)

    def test_watchdog_once_runs_flood_check(self):
        with patch.object(vpn_cli, "get_active_sessions", return_value=[]), \
                patch.object(vpn_cli.time, "sleep"), \
                patch.object(vpn_cli, "check_and_kick_stuck_duplicates", return_value=({}, 0)), \
                patch.object(vpn_cli, "check_flood_alerts") as flood, \
                patch.object(vpn_cli, "log_watchdog_event"), patch.object(vpn_cli, "console"):
            vpn_cli.run_watchdog(once=True)
        flood.assert_called_once_with()

    def test_running_watchdog_reports_client_pattern_after_second_sample(self):
        finding = {("192.168.10.2", "klien", "ppp2", "123", 42, "scan"): "Indikasi scan TCP klien"}
        with patch.object(vpn_cli, "check_and_kick_stuck_duplicates", return_value=({"ppp2": {}}, 0)), \
                patch.object(vpn_cli, "check_flood_alerts", return_value=({}, None)), \
                patch.object(vpn_cli, "get_conntrack_summary") as summary, \
                patch.object(vpn_cli, "get_flood_findings", return_value=finding), \
                patch.object(vpn_cli.time, "sleep", side_effect=(None, None, KeyboardInterrupt())), \
                patch.object(vpn_cli.time, "monotonic", side_effect=(0, 10, 20)), \
                patch.object(vpn_cli, "log_watchdog_event") as log, patch.object(vpn_cli, "console"):
            vpn_cli.run_watchdog()
        alerts = [call.args[0] for call in log.call_args_list if call.args[0].startswith("[FLOOD-ALERT]")]
        self.assertEqual(summary.call_count, 3)
        self.assertEqual(len(alerts), 1)
        self.assertIn("Indikasi scan TCP klien", alerts[0])

    def test_flood_cli_dispatches_report(self):
        with patch.object(sys, "argv", ["vpn-cli", "flood"]), \
                patch.object(vpn_cli, "print_flood_report") as report:
            vpn_cli.main()
        report.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
