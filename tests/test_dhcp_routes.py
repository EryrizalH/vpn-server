#!/usr/bin/env python3
"""Unit tests for DHCPINFORM Option 121/249 static route push responder."""

import ipaddress
import os
import socket
import struct
import sys
import unittest
from unittest.mock import patch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import vpn_cli  # noqa: E402


def build_dhcp_request(
    *,
    op: int = 1,
    htype: int = 8,
    hlen: int = 6,
    xid: bytes = b"\x12\x34\x56\x78",
    ciaddr: str = "192.168.129.7",
    msg_type: int = 8,
    prl: bytes = b"\x01\x03\x06\x79\xf9",
) -> bytes:
    pkt = bytearray(236)
    pkt[0] = op
    pkt[1] = htype
    pkt[2] = hlen
    pkt[4:8] = xid
    pkt[12:16] = socket.inet_aton(ciaddr)
    pkt[28:34] = b"\x00\x11\x22\x33\x44\x55"

    opts = bytearray(vpn_cli.DHCP_MAGIC_COOKIE)
    opts.extend(bytes([53, 1, msg_type]))
    if prl:
        opts.extend(bytes([55, len(prl)]) + prl)
    opts.append(255)
    return bytes(pkt) + bytes(opts)


class DhcpRoutePushTests(unittest.TestCase):
    def test_parse_push_routes_defaults_and_dedup(self):
        self.assertEqual(
            vpn_cli.parse_push_routes(None),
            [ipaddress.IPv4Network("192.168.0.0/16")],
        )
        self.assertEqual(
            vpn_cli.parse_push_routes("192.168.0.0/16, 10.10.0.0/16, 192.168.0.0/16"),
            [
                ipaddress.IPv4Network("192.168.0.0/16"),
                ipaddress.IPv4Network("10.10.0.0/16"),
            ],
        )
        with self.assertRaises(ValueError):
            vpn_cli.parse_push_routes("192.168.1.5/24")
        with self.assertRaises(ValueError):
            vpn_cli.parse_push_routes("   ")

    def test_encode_classless_static_routes_rfc3442(self):
        routes = [
            ipaddress.IPv4Network("192.168.0.0/16"),
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv4Network("172.16.5.128/25"),
        ]
        encoded = vpn_cli.encode_classless_static_routes(routes, gateway="0.0.0.0")
        expected = (
            bytes([16, 192, 168, 0, 0, 0, 0])
            + bytes([8, 10, 0, 0, 0, 0])
            + bytes([25, 172, 16, 5, 128, 0, 0, 0, 0])
        )
        self.assertEqual(encoded, expected)

    def test_parse_dhcp_packet_rejects_invalid_and_extracts_fields(self):
        self.assertIsNone(vpn_cli.parse_dhcp_packet(b"short"))
        self.assertIsNone(vpn_cli.parse_dhcp_packet(build_dhcp_request(op=2)))

        raw = build_dhcp_request(htype=8, xid=b"\xde\xad\xbe\xef", ciaddr="192.168.130.1", msg_type=8)
        parsed = vpn_cli.parse_dhcp_packet(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["htype"], 8)
        self.assertEqual(parsed["xid"], b"\xde\xad\xbe\xef")
        self.assertEqual(parsed["ciaddr"], "192.168.130.1")
        self.assertEqual(parsed["msg_type"], 8)
        self.assertEqual(parsed["param_req_list"], [1, 3, 6, 121, 249])

    def test_handle_dhcp_inform_ignores_non_ppp_and_non_inform(self):
        routes = vpn_cli.parse_push_routes("192.168.0.0/16")
        inform = build_dhcp_request(msg_type=8)
        discover = build_dhcp_request(msg_type=1)

        with patch.object(vpn_cli, "get_interface_ipv4", return_value="192.168.20.1"):
            self.assertIsNone(vpn_cli.handle_dhcp_inform_packet(inform, ("192.168.129.7", 68), "eth0", routes))
            self.assertIsNone(vpn_cli.handle_dhcp_inform_packet(inform, ("192.168.129.7", 68), "tailscale0", routes))
            self.assertIsNone(vpn_cli.handle_dhcp_inform_packet(discover, ("192.168.129.7", 68), "ppp4", routes))

    def test_handle_dhcp_inform_builds_valid_ack_with_opt121_and_opt249(self):
        routes = vpn_cli.parse_push_routes("192.168.0.0/16")
        inform = build_dhcp_request(htype=8, xid=b"\x01\x02\x03\x04", ciaddr="192.168.129.7", msg_type=8)

        with patch.object(vpn_cli, "get_interface_ipv4", return_value="192.168.20.1"):
            result = vpn_cli.handle_dhcp_inform_packet(inform, ("192.168.129.7", 68), "ppp4", routes)

        self.assertIsNotNone(result)
        ack, target_addr, server_ip = result
        self.assertEqual(target_addr, ("192.168.129.7", 68))
        self.assertEqual(server_ip, "192.168.20.1")
        self.assertGreaterEqual(len(ack), 300)
        self.assertEqual(ack[0], 2)  # BOOTREPLY
        self.assertEqual(ack[1], 8)  # htype preserved
        self.assertEqual(ack[4:8], b"\x01\x02\x03\x04")
        self.assertEqual(socket.inet_ntoa(ack[12:16]), "192.168.129.7")
        self.assertEqual(socket.inet_ntoa(ack[16:20]), "0.0.0.0")  # yiaddr MUST stay 0.0.0.0
        self.assertEqual(ack[236:240], vpn_cli.DHCP_MAGIC_COOKIE)

        # Parse ACK options using a temporary request-style check
        opts = {}
        idx = 240
        while idx < len(ack):
            code = ack[idx]
            idx += 1
            if code == 0:
                continue
            if code == 255:
                break
            length = ack[idx]
            idx += 1
            opts[code] = ack[idx : idx + length]
            idx += length

        self.assertEqual(opts[53], b"\x05")  # DHCPACK
        self.assertEqual(opts[54], socket.inet_aton("192.168.20.1"))
        expected_route_bytes = bytes([16, 192, 168, 0, 0, 0, 0])
        self.assertEqual(opts[121], expected_route_bytes)
        self.assertEqual(opts[249], expected_route_bytes)

    def test_handle_dhcp_inform_falls_back_to_src_ip_when_ciaddr_zero(self):
        routes = vpn_cli.parse_push_routes("192.168.0.0/16")
        inform = build_dhcp_request(ciaddr="0.0.0.0", msg_type=8)

        with patch.object(vpn_cli, "get_interface_ipv4", return_value="192.168.10.1"):
            result = vpn_cli.handle_dhcp_inform_packet(inform, ("192.168.133.2", 68), "ppp7", routes)
            self.assertIsNotNone(result)
            _, target_addr, server_ip = result
            self.assertEqual(target_addr, ("192.168.133.2", 68))
            self.assertEqual(server_ip, "192.168.10.1")

            self.assertIsNone(vpn_cli.handle_dhcp_inform_packet(inform, ("0.0.0.0", 68), "ppp7", routes))

    def test_extract_pktinfo_ifindex(self):
        cdata = struct.pack("=i4s4s", 42, socket.inet_aton("192.168.20.1"), socket.inet_aton("255.255.255.255"))
        self.assertEqual(
            vpn_cli.extract_pktinfo_ifindex([(socket.IPPROTO_IP, socket.IP_PKTINFO, cdata)]),
            42,
        )
        self.assertIsNone(vpn_cli.extract_pktinfo_ifindex([]))

    def test_install_script_contains_dhcp_service_and_ufw(self):
        with open(os.path.join(BASE_DIR, "install.sh"), encoding="utf-8") as f:
            install_text = f.read()
        self.assertIn('ufw allow in on ppp+ to any port 67 proto udp comment "VPN DHCPInform"', install_text)
        self.assertIn("vpn-dhcp.service", install_text)
        self.assertIn("dhcp-service.log", install_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
