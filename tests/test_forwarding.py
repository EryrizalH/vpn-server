#!/usr/bin/env python3
"""
Self-check test suite for VPN NAT, Forwarding & UFW Configuration.
Verifies entrypoint scripts, install script, and CLI diagnostics without requiring root privileges.
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)


def test_entrypoint_scripts():
    print("[*] Testing entrypoint.sh scripts (PPTP & L2TP)...")
    with open(os.path.join(BASE_DIR, "docker-compose.yml")) as f:
        compose = f.read()
    assert compose.count("./vpn-firewall.sh:/usr/local/lib/vpn-firewall.sh:ro") == 2

    for proto in ["pptp", "l2tp"]:
        entrypoint_path = os.path.join(BASE_DIR, proto, "entrypoint.sh")
        assert os.path.isfile(entrypoint_path), f"File {entrypoint_path} does not exist"

        with open(entrypoint_path, "r") as f:
            content = f.read()

        assert "bash /usr/local/lib/vpn-firewall.sh apply /etc/ppp/vpn_egress.conf /var/run/vpn" in content

    with open(os.path.join(BASE_DIR, "vpn-firewall.sh")) as f:
        firewall = f.read()
    assert "-o eth0 -j MASQUERADE" not in firewall
    assert "! -o ppp+ -j MASQUERADE" in firewall
    assert "write_missing_forward_rule -i ppp+ -j ACCEPT" in firewall
    assert "write_missing_forward_rule -o ppp+ -j ACCEPT" in firewall
    assert "conntrack --ctstate RELATED,ESTABLISHED" in firewall
    assert "-I FORWARD 1 -i ppp+ -j $chain" in firewall

    print("  ✔ Both entrypoints use the shared VPN NAT, forwarding, and egress rules.")


def test_install_script_ufw_config():
    print("[*] Testing install.sh UFW forward configuration...")
    install_path = os.path.join(BASE_DIR, "install.sh")
    assert os.path.isfile(install_path), "install.sh does not exist"

    with open(install_path, "r") as f:
        content = f.read()

    assert 'DEFAULT_FORWARD_POLICY="ACCEPT"' in content, (
        "DEFAULT_FORWARD_POLICY='ACCEPT' configuration missing in install.sh"
    )
    assert "ufw route allow in on ppp+" in content, (
        "ufw route allow in on ppp+ missing in install.sh"
    )
    assert "ufw route allow out on ppp+" in content, (
        "ufw route allow out on ppp+ missing in install.sh"
    )

    print("  ✔ install.sh correctly configures UFW DEFAULT_FORWARD_POLICY and route rules.")


def test_cli_diagnostics_coverage():
    print("[*] Testing vpn_cli.py diagnostics coverage...")
    cli_path = os.path.join(BASE_DIR, "vpn_cli.py")
    assert os.path.isfile(cli_path), "vpn_cli.py does not exist"

    with open(cli_path, "r") as f:
        content = f.read()

    assert "IPv4 Forwarding" in content, "IPv4 Forwarding check missing in vpn_cli.py"
    assert "IPTables NAT Masquerade" in content, "IPTables NAT Masquerade check missing in vpn_cli.py"
    assert "UFW Forward Policy" in content, "UFW Forward Policy check missing in vpn_cli.py"

    print("  ✔ vpn_cli.py includes checks for IPv4 Forwarding, NAT Masquerade, and UFW Policy.")


if __name__ == "__main__":
    test_entrypoint_scripts()
    test_install_script_ufw_config()
    test_cli_diagnostics_coverage()
    print("\n[✔] ALL ROUTING & FORWARDING UNIT CHECKS PASSED SUCCESSFULLY!\n")
