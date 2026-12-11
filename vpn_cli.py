#!/usr/bin/env python3
"""
VPN Server Management & Monitoring CLI
For Docker-based PPTP & Plain L2TP VPN Servers with FreeRADIUS Authentication.
Location: /home/eryrizal/vpn-server/vpn_cli.py
Symlink: /usr/local/bin/vpn-cli
"""

import os
import sys
import time
import subprocess
import re
import argparse
import select
import tty
import termios
import fcntl
import json
import socket
import struct
import shlex
import urllib.parse
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from typing import List, Dict, Any, Optional, Set, Tuple

import ipaddress

# Ensure rich is installed
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich.text import Text
    from rich.align import Align
    from rich.live import Live
    from rich.rule import Rule
except ImportError:
    print("[*] Package 'rich' belum terinstall. Menginstall 'python3-rich'...")
    subprocess.run(["sudo", "apt-get", "install", "-y", "python3-rich"], check=False)
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich.text import Text
    from rich.align import Align
    from rich.live import Live
    from rich.rule import Rule

console = Console()

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))

def load_env_file(filepath: str):
    """Simple parser to load key=value from .env file into os.environ if present."""
    if os.path.exists(filepath):
        try:
            with open(filepath, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ[k.strip()] = v.strip().strip('"').strip("'")
        except Exception:
            pass

load_env_file(os.path.join(SCRIPT_DIR, ".env"))

VPN_DIR = os.environ.get("VPN_DIR", SCRIPT_DIR)
if VPN_DIR != SCRIPT_DIR:
    load_env_file(os.path.join(VPN_DIR, ".env"))

RADIUS_SERVER = os.environ.get("RADIUS_SERVER", "127.0.0.1")
RADIUS_SECRET = os.environ.get("RADIUS_SECRET", "testing123")
API_PORT = int(os.environ.get("API_PORT", 6155))
API_KEY = os.environ.get("API_KEY", "")

WATCHDOG_LOG_FILE = "/var/log/vpn-watchdog.log"
LOCAL_RUN_DIR = os.path.join(VPN_DIR, "run")
LOCAL_ACTIVE_FILE = os.path.join(LOCAL_RUN_DIR, "active_ppp_users.txt")
LOCAL_WATCHDOG_LOG = os.path.join(LOCAL_RUN_DIR, "vpn-watchdog.log")
DEFAULT_PUSH_ROUTES = ("192.168.0.0/16",)
DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
SIOCGIFADDR = 0x8915

def get_ip_sort_key(session: Dict[str, Any]):
    """Return ipaddress object for numerical IP sorting."""
    try:
        return ipaddress.ip_address(session["ip"])
    except ValueError:
        return ipaddress.ip_address("0.0.0.0")

def run_cmd(cmd: str, shell: bool = True) -> str:
    """Helper to run a shell command and return stdout string."""
    try:
        res = subprocess.run(cmd, shell=shell, capture_output=True, text=True)
        return res.stdout.strip()
    except Exception as e:
        return f"Error: {e}"

def run_docker_cmd(cmd: str) -> str:
    """Helper to run command inside docker context using sg docker if needed."""
    full_cmd = f'cd {VPN_DIR} && sg docker -c "{cmd}"'
    return run_cmd(full_cmd)

BANDWIDTH_CONF_PATH = os.path.join(VPN_DIR, "bandwidth_limits.conf")

def get_bandwidth_limits() -> Dict[str, Any]:
    """Read bandwidth limits configuration file."""
    limits = {"DEFAULT_LIMIT": "20mbit/20mbit", "rules": {}}
    if os.path.exists(BANDWIDTH_CONF_PATH):
        try:
            with open(BANDWIDTH_CONF_PATH, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        k, v = k.strip(), v.strip()
                        if k == "DEFAULT_LIMIT":
                            limits["DEFAULT_LIMIT"] = v
                        else:
                            limits["rules"][k] = v
        except Exception:
            pass
    return limits

def save_bandwidth_limits(limits: Dict[str, Any]):
    """Save bandwidth limits configuration file."""
    lines = [
        "# VPN Client Bandwidth Limit Configuration\n",
        "# Format:\n",
        "# DEFAULT_LIMIT=20mbit/20mbit\n",
        "# username_atau_ip=download_rate/upload_rate (atau 50mbit, atau unlimited)\n",
        "\n",
        f"DEFAULT_LIMIT={limits.get('DEFAULT_LIMIT', '20mbit/20mbit')}\n",
        "\n"
    ]
    for k, v in limits.get("rules", {}).items():
        lines.append(f"{k}={v}\n")
    with open(BANDWIDTH_CONF_PATH, "w") as f:
        f.writelines(lines)

def apply_rate_limit_to_interface(iface: str, rate_str: str):
    """Apply tc rate limit to a specific interface live."""
    if rate_str in ["unlimited", "0", "off"]:
        run_cmd(f"tc qdisc del dev {iface} root 2>/dev/null || true")
        run_cmd(f"tc qdisc del dev {iface} ingress 2>/dev/null || true")
        return

    if "/" in rate_str:
        down, up = rate_str.split("/", 1)
    else:
        down, up = rate_str, rate_str

    run_cmd(f"tc qdisc del dev {iface} root 2>/dev/null || true")
    run_cmd(f"tc qdisc del dev {iface} ingress 2>/dev/null || true")

    if down and down != "unlimited":
        run_cmd(f"tc qdisc add dev {iface} root tbf rate {down} burst 256k latency 50ms 2>/dev/null || true")
    if up and up != "unlimited":
        run_cmd(f"tc qdisc add dev {iface} handle ffff: ingress 2>/dev/null || true")
        run_cmd(f"tc filter add dev {iface} parent ffff: protocol ip u32 match u32 0 0 action police rate {up} burst 256k drop 2>/dev/null || true")

def apply_all_rate_limits_live() -> int:
    """Apply rate limits to all active sessions live."""
    limits = get_bandwidth_limits()
    default_rate = limits.get("DEFAULT_LIMIT", "20mbit/20mbit")
    rules = limits.get("rules", {})

    sessions = get_active_sessions()
    count = 0
    for s in sessions:
        iface = s["interface"]
        user = s["username"]
        ip = s["ip"]

        rate = rules.get(user) or rules.get(ip) or default_rate
        apply_rate_limit_to_interface(iface, rate)
        count += 1
    return count

def get_active_sessions() -> List[Dict[str, Any]]:
    """Parse active PPP sessions from shared run file or docker containers."""
    sessions = []
    seen_interfaces = set()

    # Map current active ppp interfaces directly from host or containers
    ip_out = run_cmd("ip addr 2>/dev/null")
    if not ip_out or "ppp" not in ip_out:
        ip_out = run_docker_cmd("docker exec l2tp-server ip addr 2>/dev/null") or ""

    ip_map = {}  # interface -> ip
    for line in ip_out.splitlines():
        if "peer" in line:
            dev_m = re.search(r"scope global (ppp\d+)", line)
            peer_m = re.search(r"peer ([\d\.]+)", line)
            if dev_m and peer_m:
                ip_map[dev_m.group(1)] = peer_m.group(1)

    ps_out = run_cmd("ps aux 2>/dev/null")

    # Collect active users text from shared local file or containers
    active_sources = []
    if os.path.exists(LOCAL_ACTIVE_FILE):
        try:
            with open(LOCAL_ACTIVE_FILE, "r") as f:
                content = f.read().strip()
                if content:
                    active_sources.append(("LOCAL", content))
        except Exception:
            pass

    if not active_sources:
        for proto, cname in [("L2TP", "l2tp-server"), ("PPTP", "pptp-server")]:
            txt = run_docker_cmd(f"docker exec {cname} cat /var/run/active_ppp_users.txt 2>/dev/null")
            if txt:
                active_sources.append((proto, txt))

    for src_proto, active_txt in active_sources:
        for line in active_txt.splitlines():
            # Format: INTERFACE|USERNAME|REMOTE_IP|TIMESTAMP|PID|PROTO
            parts = line.strip().split("|")
            if len(parts) >= 3:
                interface, username, ip = parts[0], parts[1], parts[2]
                if interface in seen_interfaces:
                    continue

                if interface in ip_map:
                    actual_ip = ip_map[interface]
                    timestamp = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
                    recorded_pid = parts[4].strip() if len(parts) > 4 and parts[4].strip() else "-"
                    detected_proto = parts[5].strip() if len(parts) > 5 and parts[5].strip() else (src_proto if src_proto != "LOCAL" else "L2TP")

                    pid = recorded_pid if recorded_pid != "-" else "-"
                    if pid == "-":
                        for ps_line in ps_out.splitlines():
                            if interface in ps_line:
                                ps_parts = ps_line.split()
                                if len(ps_parts) > 1:
                                    pid = ps_parts[1]
                                    break

                    container_name = "l2tp-server" if detected_proto.upper() == "L2TP" else "pptp-server"

                    sessions.append({
                        "protocol": detected_proto.upper(),
                        "container": container_name,
                        "username": username,
                        "ip": actual_ip,
                        "interface": interface,
                        "pid": pid,
                        "timestamp": timestamp,
                        "status": "Active"
                    })
                    seen_interfaces.add(interface)

    # Fallback if active text didn't catch an active interface
    for interface, ip in ip_map.items():
        if interface not in seen_interfaces:
            for proto, cname in [("L2TP", "l2tp-server"), ("PPTP", "pptp-server")]:
                log_out = run_docker_cmd(f"docker exec {cname} cat /var/log/ppp.log 2>/dev/null")
                if log_out and interface in log_out:
                    matches = re.findall(rf"Connect: {interface} <-->.*?\n.*?rcvd \[CHAP Response [^\]]+, name = \"([^\"]+)\"\]", log_out, re.DOTALL)
                    username = matches[-1] if matches else "Unknown"
                    sessions.append({
                        "protocol": proto,
                        "container": cname,
                        "username": username,
                        "ip": ip,
                        "interface": interface,
                        "pid": "-",
                        "timestamp": 0,
                        "status": "Active"
                    })
                    seen_interfaces.add(interface)
                    break

    return sessions


def print_status_dashboard():
    """Display overall VPN server health & connection status."""
    console.print(Rule("[bold cyan]VPN Server Status Dashboard[/bold cyan]"))
    
    ps_out = run_docker_cmd("docker compose ps")
    sessions = get_active_sessions()

    l2tp_count = sum(1 for s in sessions if s["protocol"] == "L2TP")
    pptp_count = sum(1 for s in sessions if s["protocol"] == "PPTP")
    total_count = len(sessions)

    grid = Table.grid(expand=True)
    grid.add_column()
    grid.add_column(justify="right")

    stat_table = Table(title="Services & Active Connections", box=None)
    stat_table.add_column("Metrik", style="bold yellow")
    stat_table.add_column("Nilai", style="bold green")

    stat_table.add_row("Server Host", run_cmd("hostname"))
    stat_table.add_row("FreeRADIUS IP", RADIUS_SERVER)
    
    watchdog_check = run_cmd("systemctl is-active vpn-watchdog.service 2>/dev/null")
    if watchdog_check == "active":
        watchdog_status = "[bold green]Active (Running)[/bold green]"
    elif watchdog_check == "inactive":
        watchdog_status = "[yellow]Inactive[/yellow]"
    else:
        watchdog_status = "[dim]Not installed / Standalone[/dim]"
    stat_table.add_row("Auto-Kick Watchdog", watchdog_status)

    dhcp_check = run_cmd("systemctl is-active vpn-dhcp.service 2>/dev/null")
    if dhcp_check == "active":
        dhcp_status = "[bold green]Active (Running)[/bold green]"
    elif dhcp_check == "inactive":
        dhcp_status = "[yellow]Inactive[/yellow]"
    else:
        dhcp_status = "[dim]Not installed / Standalone[/dim]"
    stat_table.add_row("DHCP Route Push (Opt 249)", dhcp_status)

    stat_table.add_row("Total Active VPN Users", f"[bold green]{total_count}[/bold green]")
    stat_table.add_row("  - Active L2TP Users", str(l2tp_count))
    stat_table.add_row("  - Active PPTP Users", str(pptp_count))

    console.print(Panel(stat_table, title="[bold white]Overview Status[/bold white]", border_style="cyan"))

    docker_panel = Panel(
        Text(ps_out if ps_out else "Docker containers not running", style="dim white"),
        title="[bold white]Docker Containers State[/bold white]",
        border_style="blue"
    )
    console.print(docker_panel)

def get_keypress(timeout: float = 0.1) -> Optional[str]:
    """Read a keypress non-blockingly. Returns key name or None if no key pressed within timeout."""
    if not sys.stdin.isatty():
        time.sleep(timeout)
        return None

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        rlist, _, _ = select.select([sys.stdin], [], [], timeout)
        if rlist:
            ch = sys.stdin.read(1)
            if ch == '\x1b':
                rlist_seq, _, _ = select.select([sys.stdin], [], [], 0.05)
                if rlist_seq:
                    seq = sys.stdin.read(2)
                    if seq == '[A':
                        return 'UP'
                    elif seq == '[B':
                        return 'DOWN'
                    elif seq == '[5':
                        select.select([sys.stdin], [], [], 0.01)
                        sys.stdin.read(1)
                        return 'PAGE_UP'
                    elif seq == '[6':
                        select.select([sys.stdin], [], [], 0.01)
                        sys.stdin.read(1)
                        return 'PAGE_DOWN'
                return 'QUIT'
            elif ch.lower() == 'q' or ch == '\x03':
                return 'QUIT'
            return ch
    except Exception:
        time.sleep(timeout)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
    return None

def get_interface_net_stats() -> Dict[str, Dict[str, int]]:
    """Parse /proc/net/dev to get rx_bytes and tx_bytes per interface."""
    stats = {}
    try:
        with open("/proc/net/dev", "r") as f:
            for line in f:
                if ":" in line:
                    iface, data = line.split(":", 1)
                    iface = iface.strip()
                    parts = data.split()
                    if len(parts) >= 10:
                        rx_bytes = int(parts[0])
                        tx_bytes = int(parts[8])
                        stats[iface] = {"rx_bytes": rx_bytes, "tx_bytes": tx_bytes}
    except Exception:
        pass
    return stats

def format_rate(bytes_per_sec: float) -> str:
    """Format bytes per second into human readable rate string."""
    if bytes_per_sec < 1024:
        return f"{bytes_per_sec:.0f} B/s"
    elif bytes_per_sec < 1024 * 1024:
        return f"{bytes_per_sec / 1024:.1f} KB/s"
    elif bytes_per_sec < 1024 * 1024 * 1024:
        return f"{bytes_per_sec / (1024 * 1024):.2f} MB/s"
    else:
        return f"{bytes_per_sec / (1024 * 1024 * 1024):.2f} GB/s"

def build_users_table(
    sessions: List[Dict[str, Any]], 
    filter_keyword: Optional[str] = None,
    net_rates: Optional[Dict[str, Dict[str, float]]] = None,
    interval: float = 5.0,
    live_mode: bool = True,
    scroll_offset: int = 0,
    page_size: Optional[int] = None
) -> Table:
    """Build a Rich Table object containing active users and optional network rates."""
    if filter_keyword:
        kw = filter_keyword.lower()
        sessions = [
            s for s in sessions 
            if kw in s["username"].lower() or kw in s["ip"] or kw in s["protocol"].lower() or kw in s["interface"]
        ]

    sessions.sort(key=get_ip_sort_key)
    total_users = len(sessions)

    if page_size and live_mode:
        visible_sessions = sessions[scroll_offset : scroll_offset + page_size]
        showing_start = scroll_offset + 1 if total_users > 0 else 0
        showing_end = min(total_users, scroll_offset + page_size)
        showing_info = f" (Baris {showing_start}-{showing_end} dari {total_users})"
    else:
        visible_sessions = sessions
        showing_info = ""

    title = f"Daftar User VPN Terhubung ({total_users} Active){showing_info}"
    if live_mode:
        title += f" — Auto Refresh {interval:g}s\n[dim][Navigasi: ⬆️/⬇️ Panah, PgUp/PgDn | Q/Ctrl+C untuk Keluar][/dim]"

    table = Table(title=title, show_lines=True)
    table.add_column("No", justify="center", style="dim")
    table.add_column("Username", style="bold cyan")
    table.add_column("Protokol", justify="center", style="bold magenta")
    table.add_column("IP Statis (FreeRADIUS)", justify="center", style="bold green")
    table.add_column("Interface", justify="center", style="yellow")
    table.add_column("Max Limit", justify="center", style="bold cyan")
    table.add_column("TX Out (Speed)", justify="right", style="bold blue")
    table.add_column("RX In (Speed)", justify="right", style="bold yellow")
    table.add_column("PID", justify="center", style="dim white")
    table.add_column("Status", justify="center", style="bold green")

    rates = net_rates or {}
    limits = get_bandwidth_limits()
    default_rate = limits.get("DEFAULT_LIMIT", "20mbit/20mbit")
    rules = limits.get("rules", {})

    for idx, s in enumerate(visible_sessions, scroll_offset + 1):
        proto_badge = f"[bold green]{s['protocol']}[/bold green]" if s['protocol'] == "L2TP" else f"[bold blue]{s['protocol']}[/bold blue]"
        iface = s["interface"]
        
        tx_str = format_rate(rates.get(iface, {}).get("tx_rate", 0.0))
        rx_str = format_rate(rates.get(iface, {}).get("rx_rate", 0.0))

        user_limit = rules.get(s["username"]) or rules.get(s["ip"])
        if user_limit:
            limit_str = f"[bold yellow]{user_limit}[/bold yellow]"
        else:
            limit_str = f"[dim white]{default_rate}[/dim white]"

        table.add_row(
            str(idx),
            s["username"],
            proto_badge,
            s["ip"],
            iface,
            limit_str,
            tx_str,
            rx_str,
            s["pid"],
            "🟢 Active"
        )

    return table

def print_active_users_table(filter_keyword: Optional[str] = None, interval: float = 5.0, live_mode: bool = True):
    """Display formatted table of active VPN clients sorted by IP address with realtime TX/RX rate monitoring."""
    if not live_mode:
        sessions = get_active_sessions()
        table = build_users_table(sessions, filter_keyword, live_mode=False)
        console.print(table)
        return

    # Live mode loop with non-blocking arrow key scrolling
    scroll_offset = 0
    prev_net_stats = get_interface_net_stats()
    prev_time = time.time()
    last_refresh_time = 0.0
    rates = {}

    try:
        with Live(console=console, refresh_per_second=4) as live:
            while True:
                current_time = time.time()

                # Refresh network rates and active sessions every interval seconds
                if current_time - last_refresh_time >= interval or last_refresh_time == 0.0:
                    sessions = get_active_sessions()
                    current_net_stats = get_interface_net_stats()
                    delta_t = current_time - prev_time if prev_time > 0 else 0

                    if delta_t > 0:
                        rates = {}
                        for s in sessions:
                            iface = s["interface"]
                            if iface in current_net_stats and iface in prev_net_stats:
                                tx_diff = max(0, current_net_stats[iface]["tx_bytes"] - prev_net_stats[iface]["tx_bytes"])
                                rx_diff = max(0, current_net_stats[iface]["rx_bytes"] - prev_net_stats[iface]["rx_bytes"])
                                rates[iface] = {
                                    "tx_rate": tx_diff / delta_t,
                                    "rx_rate": rx_diff / delta_t
                                }

                    prev_net_stats = current_net_stats
                    prev_time = current_time
                    last_refresh_time = current_time
                else:
                    # Keep existing sessions for intermediate key rendering
                    pass

                # Filter and calculate page limits based on terminal height
                if filter_keyword:
                    kw = filter_keyword.lower()
                    filtered_sessions = [
                        s for s in sessions 
                        if kw in s["username"].lower() or kw in s["ip"] or kw in s["protocol"].lower() or kw in s["interface"]
                    ]
                else:
                    filtered_sessions = list(sessions)

                term_height = console.height or 24
                page_size = max(5, term_height - 9)
                max_offset = max(0, len(filtered_sessions) - page_size)
                if scroll_offset > max_offset:
                    scroll_offset = max_offset

                table = build_users_table(
                    sessions, 
                    filter_keyword=filter_keyword, 
                    net_rates=rates, 
                    interval=interval, 
                    live_mode=True,
                    scroll_offset=scroll_offset,
                    page_size=page_size
                )
                live.update(table)

                # Listen for arrow keys with 0.1s non-blocking timeout
                key = get_keypress(timeout=0.1)
                if key == 'UP':
                    scroll_offset = max(0, scroll_offset - 1)
                elif key == 'DOWN':
                    scroll_offset = min(max_offset, scroll_offset + 1)
                elif key == 'PAGE_UP':
                    scroll_offset = max(0, scroll_offset - page_size)
                elif key == 'PAGE_DOWN':
                    scroll_offset = min(max_offset, scroll_offset + page_size)
                elif key == 'QUIT':
                    break
    except KeyboardInterrupt:
        pass
    finally:
        console.print("\n[yellow]Monitoring realtime dihentikan.[/yellow]")

def log_watchdog_event(message: str):
    """Write timestamped entry to watchdog log."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    for path in [WATCHDOG_LOG_FILE, LOCAL_WATCHDOG_LOG]:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "a") as f:
                f.write(entry + "\n")
            break
        except Exception:
            continue
    return entry

def kick_session(s: Dict[str, Any], reason: str = ""):
    """Disconnect a specific session and clean up its records."""
    iface = s.get("interface", "")
    pid = s.get("pid", "-")
    container = s.get("container", "l2tp-server")
    user = s.get("username", "")
    ip = s.get("ip", "")
    proto = s.get("protocol", "VPN")

    # Send SIGTERM then SIGKILL to pppd
    if pid != "-" and str(pid).isdigit():
        run_docker_cmd(f"docker exec {container} kill -TERM {pid} 2>/dev/null")
        run_cmd(f"kill -TERM {pid} 2>/dev/null || true")
        time.sleep(0.3)
        run_docker_cmd(f"docker exec {container} kill -KILL {pid} 2>/dev/null")
        run_cmd(f"kill -KILL {pid} 2>/dev/null || true")

    if iface:
        run_docker_cmd(f"docker exec {container} pkill -f {iface} 2>/dev/null")
        run_cmd(f"pkill -f {iface} 2>/dev/null || true")

    # Clean active files
    for p in [LOCAL_ACTIVE_FILE, "/var/run/active_ppp_users.txt"]:
        if os.path.exists(p):
            run_cmd(f"sed -i '/^{iface}|/d' {p} 2>/dev/null || true")

    # Log kick event
    msg = f"[KICK] User '{user}' on {iface} ({ip}, PID: {pid}, Proto: {proto})"
    if reason:
        msg += f" - Alasan: {reason}"
    log_watchdog_event(msg)

def kick_user(target: str) -> List[Dict[str, Any]]:
    """Disconnect a client by username, IP, or interface. Returns list of kicked sessions."""
    sessions = get_active_sessions()
    targets = [s for s in sessions if s["username"].lower() == target.lower() or s["ip"] == target or s["interface"].lower() == target.lower()]

    if not targets:
        console.print(f"[bold red]❌ User, IP, atau Interface '{target}' tidak ditemukan di sesi aktif![/bold red]")
        return []

    for t in targets:
        console.print(f"Disconnecting [bold cyan]{t['username']}[/bold cyan] ({t['protocol']} - {t['interface']} - {t['ip']})...")
        kick_session(t, reason="Manual kick by admin")
        console.print(f"[bold green]✔ Sesi {t['interface']} ({t['username']}) berhasil diputuskan![/bold green]")

    return targets

def get_interface_traffic(iface: str) -> Dict[str, Any]:
    """Read interface rx/tx packets and bytes directly from /sys/class/net."""
    stats = {"rx_packets": 0, "tx_packets": 0, "rx_bytes": 0, "tx_bytes": 0, "exists": False}
    sys_path = f"/sys/class/net/{iface}/statistics"
    if os.path.exists(sys_path):
        stats["exists"] = True
        for metric in ["rx_packets", "tx_packets", "rx_bytes", "tx_bytes"]:
            try:
                with open(os.path.join(sys_path, metric), "r") as f:
                    stats[metric] = int(f.read().strip())
            except Exception:
                pass
    return stats

def check_and_kick_stuck_duplicates(prev_traffic: Dict[str, Dict[str, Any]]) -> Tuple[Dict[str, Dict[str, Any]], int]:
    """Inspect active sessions. For duplicate usernames, kick the stuck or older session."""
    # ponytail: Linear O(N) scan per interval. Sufficient for VPN servers up to thousands of concurrent users. Upgrade path: event-driven netlink/proc monitoring.
    sessions = get_active_sessions()
    current_traffic: Dict[str, Dict[str, Any]] = {}
    kicked_count = 0

    for s in sessions:
        iface = s["interface"]
        current_traffic[iface] = get_interface_traffic(iface)

    user_sessions_map: Dict[str, List[Dict[str, Any]]] = {}
    for s in sessions:
        u = s["username"].lower()
        if u and u != "unknown":
            user_sessions_map.setdefault(u, []).append(s)

    for username, s_list in user_sessions_map.items():
        if len(s_list) <= 1:
            # Single session: untouched
            continue

        # Duplicate detected!
        scored_sessions = []
        for s in s_list:
            iface = s["interface"]
            curr = current_traffic.get(iface, {})
            prev = prev_traffic.get(iface)

            if prev is not None and curr.get("exists", False):
                delta_pkts = (curr.get("rx_packets", 0) - prev.get("rx_packets", 0)) + \
                             (curr.get("tx_packets", 0) - prev.get("tx_packets", 0))
            else:
                delta_pkts = None

            ts = s.get("timestamp", 0)
            scored_sessions.append({
                "session": s,
                "delta_pkts": delta_pkts,
                "timestamp": ts,
                "exists": curr.get("exists", False)
            })

        # Sort: healthy/active session first
        def sort_key(item):
            exists_score = 1 if item["exists"] else 0
            if item["delta_pkts"] is not None:
                traffic_score = 1 if item["delta_pkts"] > 0 else 0
            else:
                traffic_score = 0.5
            return (exists_score, traffic_score, item["timestamp"])

        scored_sessions.sort(key=sort_key, reverse=True)

        healthy = scored_sessions[0]
        stuck_candidates = scored_sessions[1:]

        for cand in stuck_candidates:
            s_cand = cand["session"]
            delta_str = f"{cand['delta_pkts']} pkts" if cand['delta_pkts'] is not None else "no baseline"
            reason = f"Duplikat stuck (traffic delta: {delta_str}, connect time: {cand['timestamp']}, dipertahankan: {healthy['session']['interface']})"
            kick_session(s_cand, reason=reason)
            kicked_count += 1

    return current_traffic, kicked_count

def read_network_state(*args: str) -> Optional[str]:
    commands = [args]
    if os.geteuid() != 0:
        commands.append(("sudo", "-n", *args))
    for container in ("pptp-server", "l2tp-server"):
        commands.append(("sg", "docker", "-c", shlex.join(("docker", "exec", container, *args))))
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=4,
                                    cwd=VPN_DIR if command[0] == "sg" else None)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0:
            return result.stdout.strip()
    return None


CONNTRACK_ORIGINAL_TUPLE = re.compile(r"\bsrc=(\S+) dst=(\S+)(?: sport=(\d+) dport=(\d+))?")
FLOOD_SCAN_MIN_TARGETS = 64
FLOOD_SCAN_PENDING_RATIO = 0.8
FLOOD_CONNECTION_MIN = 300
FLOOD_CONNECTION_UNREPLIED_RATIO = 0.7
FLOOD_CONNECTION_HIGH_VOLUME = 1000
FLOOD_SWARM_MIN_IPS = 48
FLOOD_SWARM_MIN_PORTS = 32


def get_conntrack_summary(include_flows: bool = True) -> Dict[str, Any]:
    summary: Dict[str, Any] = {"count": None, "max": None, "flows": None}
    for key in ("count", "max"):
        try:
            with open(f"/proc/sys/net/netfilter/nf_conntrack_{key}") as f:
                summary[key] = int(f.read().strip())
        except (OSError, ValueError):
            pass

    if not include_flows:
        return summary

    output = read_network_state("conntrack", "-L", "-o", "extended")
    if output is None:
        return summary

    sessions = {session["ip"]: session for session in get_active_sessions()}
    flows: Dict[str, Any] = {"total": 0, "unreplied": 0, "syn_sent": 0, "clients": {}}
    for line in output.splitlines():
        endpoints = CONNTRACK_ORIGINAL_TUPLE.search(line)
        if not endpoints:
            continue
        source, destination, source_port, destination_port = endpoints.groups()
        unreplied = "[UNREPLIED]" in line
        syn_sent = " SYN_SENT " in line
        flows["total"] += 1
        flows["unreplied"] += unreplied
        flows["syn_sent"] += syn_sent
        if source not in sessions:
            continue

        client = flows["clients"].get(source)
        if client is None:
            session = sessions[source]
            client = {
                "username": session["username"], "interface": session.get("interface", ""),
                "session": (session.get("pid"), session.get("timestamp")),
                "total": 0, "unreplied": 0, "destinations": set(), "tcp": 0,
                "pending_syn": 0, "syn_ips": set(), "syn_ports": set(), "udp_sources": {},
            }
            flows["clients"][source] = client
        client["total"] += 1
        client["unreplied"] += unreplied
        client["destinations"].add(destination)

        # Use the original tuple, before masquerading merges clients into one public IP.
        fields = line.split(maxsplit=3)
        protocol = fields[2] if fields[0] in ("ipv4", "ipv6") else fields[0]
        if protocol == "tcp":
            client["tcp"] += 1
            if syn_sent and unreplied:
                client["pending_syn"] += 1
                client["syn_ips"].add(destination)
                if destination_port:
                    client["syn_ports"].add(destination_port)
        elif protocol == "udp" and source_port and destination_port and destination not in sessions:
            client["udp_sources"].setdefault(source_port, []).append((destination, destination_port))

    for client in flows["clients"].values():
        for key in ("destinations", "syn_ips", "syn_ports"):
            client[key] = len(client[key])
        udp_sources = {}
        for port, endpoints in client["udp_sources"].items():
            if len(endpoints) < FLOOD_SWARM_MIN_IPS:
                continue
            ips, ports = set(), set()
            for ip, dst_port in endpoints:
                try:
                    address = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if address.is_global and not address.is_multicast:
                    ips.add(ip)
                    ports.add(dst_port)
            udp_sources[port] = (len(ips), len(ports))
        client["udp_sources"] = udp_sources
    summary["flows"] = flows
    return summary


def get_flood_findings(summary: Dict[str, Any]) -> Dict[Tuple[Any, ...], str]:
    findings = {}
    flows = summary["flows"]
    if flows is None:
        return findings

    for source, client in flows["clients"].items():
        username, iface = client["username"], client["interface"]
        session = (source, username, iface, *client["session"])
        identity = f"{username!r} ({source}{', ' + iface if iface else ''})"

        if (max(client["syn_ips"], client["syn_ports"]) >= FLOOD_SCAN_MIN_TARGETS
                and client["pending_syn"] >= client["tcp"] * FLOOD_SCAN_PENDING_RATIO):
            findings[(*session, "scan")] = (
                f"Indikasi scan TCP {identity} | {client['pending_syn']} SYN_SENT tanpa balasan, "
                f"{client['syn_ips']} IP tujuan, {client['syn_ports']} port tujuan"
            )
        if (client["total"] >= FLOOD_CONNECTION_MIN
                and client["unreplied"] >= client["total"] * FLOOD_CONNECTION_UNREPLIED_RATIO):
            findings[(*session, "flood")] = (
                f"Indikasi flood koneksi {identity} | {client['total']} koneksi tercatat, "
                f"{client['unreplied']} tanpa balasan"
            )
        elif client["total"] >= FLOOD_CONNECTION_HIGH_VOLUME:
            findings[(*session, "volume")] = (
                f"Beban koneksi tinggi {identity} | {client['total']} koneksi tercatat, "
                f"{client['unreplied']} tanpa balasan"
            )

        for port, (ips, ports) in client["udp_sources"].items():
            if ips >= FLOOD_SWARM_MIN_IPS and ports >= FLOOD_SWARM_MIN_PORTS:
                findings[(*session, "swarm", port)] = (
                    f"Indikasi swarm UDP/P2P {identity} | port sumber {port}, "
                    f"{ips} IP tujuan, {ports} port tujuan"
                )
    return findings


def get_egress_guard_drops() -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "active": None, "early": None, "mode": None, "bittorrent": None,
        "new_packets": None, "drops": {},
    }
    rules = read_network_state("iptables-nft-save", "-c", "-t", "filter")
    if rules is not None:
        first_forward = None
        jumps = 0
        torrent_ports = None
        for line in rules.splitlines():
            rule = re.match(r"^\[(\d+):\d+\] (-A .+)$", line)
            if not rule:
                continue
            packets, spec = rule.groups()
            if spec.startswith("-A FORWARD "):
                if first_forward is None:
                    first_forward = spec
                if spec == "-A FORWARD -i ppp+ -j VPN-EGRESS-GUARD":
                    jumps += 1
            if not spec.startswith("-A VPN-EGRESS-GUARD "):
                continue
            label = re.search(r'--comment "?(vpn-[\w:-]+)', spec)
            if not label:
                continue
            name = label.group(1)
            if name == "vpn-observe-new":
                result["new_packets"] = int(packets)
            elif name in FLOOD_DROP_LABELS and spec.endswith("-j DROP"):
                result["drops"][name] = result["drops"].get(name, 0) + int(packets)
            elif name.startswith("vpn-config-v1:"):
                result["mode"] = "observasi" if name == "vpn-config-v1:observasi" else "limit aktif"
            elif name.startswith("vpn-config-v2:"):
                ports, _, profile = name.split(":", 1)[1].partition(":")
                if ports in ("0", "1") and profile:
                    torrent_ports = ports == "1"
                    result["mode"] = "observasi" if profile == "observasi" else "limit aktif"

        required = {"vpn-drop-private", "vpn-drop-smb"}
        if result["mode"] == "limit aktif":
            required.update(("vpn-drop-rate", "vpn-drop-per-ip", "vpn-drop-total"))
        if torrent_ports is not None:
            required.add("vpn-drop-bt-signature")
            if torrent_ports:
                required.add("vpn-drop-bt-port")
        result["active"] = (
            first_forward == "-A FORWARD -i ppp+ -j VPN-EGRESS-GUARD"
            and jumps == 1 and result["mode"] is not None
            and result["new_packets"] is not None and required <= result["drops"].keys()
        )
        result["bittorrent"] = result["active"] and torrent_ports is not None

    early_rules = read_network_state("nft", "-j", "list", "table", "ip", "vpn_egress_early")
    if early_rules is not None:
        try:
            items = json.loads(early_rules)["nftables"]
            early_hook = any(item.get("chain", {}).get("hook") == "prerouting"
                             and item["chain"].get("prio") == -300 for item in items)
            early_drop = any({"counter": "vpn_route_drop"} in item.get("rule", {}).get("expr", [])
                             and {"drop": None} in item["rule"]["expr"] for item in items)
            for item in items:
                counter = item.get("counter", {})
                if counter.get("name") == "vpn_route_drop":
                    result["drops"]["vpn-route-drop"] = counter["packets"]
            result["early"] = early_hook and early_drop and "vpn-route-drop" in result["drops"]
        except (ValueError, KeyError, TypeError):
            pass
    return result


FLOOD_DROP_LABELS = {
    "vpn-route-drop": "Rute VPN jatuh ke internet",
    "vpn-drop-private": "Tujuan privat non-PPP",
    "vpn-drop-smb": "NetBIOS/SMB non-PPP",
    "vpn-drop-bt-port": "BitTorrent berdasarkan port tujuan",
    "vpn-drop-bt-signature": "BitTorrent berdasarkan penanda protokol",
    "vpn-drop-rate": "Batas laju per IP",
    "vpn-drop-per-ip": "Batas koneksi per IP",
    "vpn-drop-total": "Batas koneksi gabungan",
}
FLOOD_CONNTRACK_WARNING = 0.8
FLOOD_ALERT_INTERVAL = 60
FLOOD_FLOW_SAMPLE_INTERVAL = 10


def conntrack_status(summary: Dict[str, Any]) -> Tuple[str, str]:
    count, maximum = summary["count"], summary["max"]
    if count is None or not maximum:
        return "Data conntrack tidak dapat dibaca", "⚠️ CEK"
    return f"{count:,} / {maximum:,} entri ({count / maximum:.1%})", (
        "⚠️ TINGGI" if count >= maximum * FLOOD_CONNTRACK_WARNING else "🟢 OK"
    )


def egress_guard_status(guard: Dict[str, Any]) -> Tuple[str, str]:
    if guard["active"] is True and guard["early"] is True:
        if guard["bittorrent"]:
            return f"Guard, filter BitTorrent, dan penyaringan sebelum conntrack aktif. Mode {guard['mode']}.", "🟢 OK"
        return "Guard aktif. Muat ulang aturan untuk mengaktifkan filter BitTorrent.", "⚠️ CEK"
    if guard["active"] is False or guard["early"] is False:
        return "Guard atau penyaringan sebelum conntrack tidak aktif dengan benar", "🔴 CEK"
    return "Status guard atau penyaringan sebelum conntrack tidak dapat dibaca", "⚠️ CEK"


def print_flood_report():
    summary = get_conntrack_summary()
    guard = get_egress_guard_drops()
    console.print(Rule("[bold magenta]Pemantauan Flood VPN[/bold magenta]"))
    console.print(*conntrack_status(summary))
    console.print(*egress_guard_status(guard))
    if guard["new_packets"] is not None:
        console.print(f"Paket NEW dari VPN yang diperiksa: {guard['new_packets']:,}")
    for reason, packets in guard["drops"].items():
        console.print(f"{FLOOD_DROP_LABELS[reason]}: {packets:,} paket dibuang")

    flows = summary["flows"]
    if flows is None:
        console.print("Rincian koneksi tidak dapat dibaca.")
        return
    console.print(f"{flows['total']:,} entri diperiksa, {flows['unreplied']:,} tanpa balasan, "
                  f"{flows['syn_sent']:,} SYN_SENT.")
    if flows["clients"]:
        table = Table(title="Koneksi menurut klien VPN")
        for heading in ("IP VPN", "Pengguna", "Koneksi", "Tanpa balasan", "IP tujuan unik"):
            table.add_column(heading)
        for source, client in sorted(flows["clients"].items(), key=lambda row: -row[1]["total"]):
            table.add_row(source, Text(client["username"]), str(client["total"]),
                          str(client["unreplied"]), str(client["destinations"]))
        console.print(table)

    findings = get_flood_findings(summary)
    if findings:
        console.print(Rule("Indikasi dari sampel conntrack"))
        for evidence in findings.values():
            console.print(Text(evidence))
    else:
        console.print("Sampel ini tidak menunjukkan pola scan, flood koneksi, atau swarm UDP.")


def check_flood_alerts(previous_drops: Optional[Dict[str, int]] = None,
                       last_alert: Optional[float] = None) -> Tuple[Dict[str, int], Optional[float]]:
    summary = get_conntrack_summary(include_flows=False)
    drops = get_egress_guard_drops()["drops"]
    reasons = []
    count, maximum = summary["count"], summary["max"]
    if count is not None and maximum and count >= maximum * FLOOD_CONNTRACK_WARNING:
        reasons.append(f"conntrack {count}/{maximum} ({count / maximum:.1%})")
    for reason, packets in drops.items():
        if previous_drops is not None and reason in previous_drops and packets > previous_drops[reason]:
            reasons.append(f"{FLOOD_DROP_LABELS[reason]}: +{packets - previous_drops[reason]} paket")
    now = time.monotonic()
    if reasons and (last_alert is None or now - last_alert >= FLOOD_ALERT_INTERVAL):
        log_watchdog_event("[FLOOD-ALERT] " + ", ".join(reasons))
        last_alert = now
    return drops, last_alert


def log_persistent_flood_findings(findings: Dict[Tuple[Any, ...], str], previous: Set[Tuple[Any, ...]],
                                  recent_alerts: Dict[Tuple[Any, ...], float], now: float
                                  ) -> Dict[Tuple[Any, ...], float]:
    recent_alerts = {key: logged for key, logged in recent_alerts.items() if now - logged < FLOOD_ALERT_INTERVAL}
    for key, evidence in findings.items():
        if key in previous and key not in recent_alerts:
            log_watchdog_event(f"[FLOOD-ALERT] {evidence} | terlihat pada dua sampel berturut-turut")
            recent_alerts[key] = now
    return recent_alerts


def run_watchdog(interval: int = 10, once: bool = False):
    """Run VPN watchdog daemon to monitor and auto-kick stuck duplicate sessions."""
    console.print(Rule("[bold magenta]VPN Auto-Kick Watchdog Daemon[/bold magenta]"))
    console.print(f"[*] Watchdog dimulai (Interval: [bold green]{interval} detik[/bold green], Mode: {'1x Check' if once else 'Continuous Daemon'})...")
    console.print(f"[*] Log tersimpan di [cyan]{WATCHDOG_LOG_FILE}[/cyan]")
    log_watchdog_event(f"[WATCHDOG-START] Watchdog daemon started (interval: {interval}s, once: {once})")

    prev_traffic: Dict[str, Dict[str, Any]] = {}

    if once:
        sessions = get_active_sessions()
        for s in sessions:
            iface = s["interface"]
            prev_traffic[iface] = get_interface_traffic(iface)

        time.sleep(2)
        _, kicked = check_and_kick_stuck_duplicates(prev_traffic)
        check_flood_alerts()
        console.print(f"[bold green]✔ Pemeriksaan selesai. Sesi stuck di-kick: {kicked}[/bold green]")
        return

    try:
        previous_drops, last_alert = None, None
        previous_findings: Set[Tuple[Any, ...]] = set()
        recent_client_alerts: Dict[Tuple[Any, ...], float] = {}
        next_flow_sample = 0.0
        while True:
            prev_traffic, kicked = check_and_kick_stuck_duplicates(prev_traffic)
            previous_drops, last_alert = check_flood_alerts(previous_drops, last_alert)
            now = time.monotonic()
            if now >= next_flow_sample:
                findings = get_flood_findings(get_conntrack_summary()) if prev_traffic else {}
                recent_client_alerts = log_persistent_flood_findings(
                    findings, previous_findings, recent_client_alerts, now)
                previous_findings = set(findings)
                next_flow_sample = now + FLOOD_FLOW_SAMPLE_INTERVAL
            if kicked > 0:
                console.print(f"[{time.strftime('%H:%M:%S')}] [bold red]Auto-kicked {kicked} stuck duplicate session(s)[/bold red]")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Watchdog dihentikan oleh pengguna.[/yellow]")
        log_watchdog_event("[WATCHDOG-STOP] Watchdog stopped by user")
    except Exception as e:
        console.print(f"\n[bold red]Error pada watchdog: {e}[/bold red]")
        log_watchdog_event(f"[WATCHDOG-ERROR] Exception: {e}")

# ==============================================================================
# REST API Server for CRM Integration
# ==============================================================================

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP Server so concurrent CRM requests don't block."""
    daemon_threads = True
    allow_reuse_address = True


class VPNAPIHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler providing REST API endpoints for CRM."""
    server_api_key: str = ""

    def send_json(self, status_code: int, data: Any):
        """Send JSON response with proper headers and CORS support."""
        try:
            payload = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_OPTIONS(self):
        """Handle CORS preflight requests."""
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
        self.end_headers()

    def check_auth(self, query: Dict[str, List[str]]) -> bool:
        """Verify Bearer token, X-API-Key header, or token query param."""
        if not self.server_api_key or not self.server_api_key.strip():
            return False

        # 1. Check Authorization: Bearer <TOKEN>
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer ") and auth[7:].strip() == self.server_api_key:
            return True

        # 2. Check X-API-Key: <TOKEN>
        x_key = self.headers.get("X-API-Key", "")
        if x_key and x_key.strip() == self.server_api_key:
            return True

        # 3. Check query param ?token=... or ?api_key=...
        token_q = query.get("token", [None])[0] or query.get("api_key", [None])[0]
        if token_q and token_q.strip() == self.server_api_key:
            return True

        return False

    def do_GET(self):
        """Handle GET requests for health and active users."""
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = urllib.parse.parse_qs(parsed.query)

        # Healthcheck endpoint (no auth required)
        if path in ("/api/health", "/api/status", "/health"):
            sessions = get_active_sessions()
            self.send_json(200, {
                "status": "ok",
                "service": "vpn-rest-api",
                "timestamp": int(time.time()),
                "active_users_count": len(sessions)
            })
            return

        # Security check: Bearer Token / API Key
        if not self.check_auth(query):
            self.send_json(401, {
                "status": "error",
                "message": "Unauthorized: Missing or invalid API Key. Include 'Authorization: Bearer <TOKEN>' or 'X-API-Key'."
            })
            return

        # Endpoint: GET /api/users
        if path == "/api/users":
            sessions = get_active_sessions()
            now_ts = int(time.time())
            username_q = query.get("username", [None])[0]
            ip_q = query.get("ip", [None])[0]
            filter_q = query.get("filter", [None])[0]

            user_list = []
            for s in sessions:
                ts = s.get("timestamp", 0)
                uptime = max(0, now_ts - ts) if ts > 0 else 0
                conn_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts > 0 else None

                user_entry = {
                    "username": s.get("username"),
                    "ip": s.get("ip"),
                    "protocol": s.get("protocol"),
                    "interface": s.get("interface"),
                    "connected_at": conn_iso,
                    "timestamp": ts,
                    "uptime_seconds": uptime
                }

                if username_q and s.get("username", "").lower() != username_q.lower():
                    continue
                if ip_q and s.get("ip", "") != ip_q:
                    continue
                if filter_q:
                    fq = filter_q.lower()
                    if fq not in s.get("username", "").lower() and fq not in s.get("ip", "") and fq not in s.get("interface", "").lower():
                        continue

                user_list.append(user_entry)

            self.send_json(200, {
                "status": "success",
                "total": len(user_list),
                "data": user_list
            })
            return

        # Endpoint: GET /api/users/<username>
        if path.startswith("/api/users/"):
            parts = path.split("/")
            if len(parts) == 4:
                target_user = parts[3].strip()
                sessions = get_active_sessions()
                matched = [s for s in sessions if s.get("username", "").lower() == target_user.lower()]
                if matched:
                    s = matched[0]
                    ts = s.get("timestamp", 0)
                    now_ts = int(time.time())
                    uptime = max(0, now_ts - ts) if ts > 0 else 0
                    conn_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts > 0 else None
                    self.send_json(200, {
                        "status": "success",
                        "data": {
                            "username": s.get("username"),
                            "ip": s.get("ip"),
                            "protocol": s.get("protocol"),
                            "interface": s.get("interface"),
                            "connected_at": conn_iso,
                            "timestamp": ts,
                            "uptime_seconds": uptime
                        }
                    })
                    return
                else:
                    self.send_json(404, {
                        "status": "error",
                        "message": f"User '{target_user}' is not currently active"
                    })
                    return

        self.send_json(404, {"status": "error", "message": f"Endpoint '{path}' not found"})

    def do_POST(self):
        """Handle POST requests for action execution (e.g. kick user)."""
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = urllib.parse.parse_qs(parsed.query)

        if not self.check_auth(query):
            self.send_json(401, {
                "status": "error",
                "message": "Unauthorized: Missing or invalid API Key."
            })
            return

        target = None

        # Route 1: POST /api/users/<username>/kick
        parts = path.split("/")
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "users" and parts[4] == "kick":
            target = parts[3]

        # Route 2: POST /api/kick (target via query or JSON body)
        if path == "/api/kick":
            target = query.get("target", [None])[0] or query.get("username", [None])[0]
            if not target:
                try:
                    content_length = int(self.headers.get("Content-Length", 0))
                    if content_length > 0:
                        body_bytes = self.rfile.read(content_length)
                        body = json.loads(body_bytes.decode("utf-8"))
                        target = body.get("target") or body.get("username")
                except Exception:
                    pass

        if target:
            kicked = kick_user(target)
            if kicked:
                self.send_json(200, {
                    "status": "success",
                    "message": f"User '{target}' successfully disconnected",
                    "kicked": True,
                    "total_kicked": len(kicked)
                })
            else:
                self.send_json(404, {
                    "status": "error",
                    "message": f"User or target '{target}' not found in active sessions",
                    "kicked": False
                })
            return

        self.send_json(404, {"status": "error", "message": f"Endpoint '{path}' not found"})

    def log_message(self, format, *args):
        """Format clean access logs to stdout."""
        sys.stdout.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [REST-API] {self.address_string()} - {format % args}\n")
        sys.stdout.flush()


def run_api_server(host: str = "0.0.0.0", port: Optional[int] = None, api_key: Optional[str] = None):
    """Run lightweight HTTP REST API server for CRM integration."""
    final_port = port if port is not None else API_PORT
    final_key = api_key if api_key is not None else API_KEY

    if not final_key or not str(final_key).strip():
        console.print("[bold red]❌ Error: API_KEY belum diset di file .env atau parameter --key.[/bold red]")
        console.print("[yellow]Silakan tambahkan 'API_KEY=<token_rahasia>' pada file .env atau jalankan dengan opsi: vpn-cli api --key <token>[/yellow]")
        sys.exit(1)

    VPNAPIHandler.server_api_key = str(final_key).strip()

    server_address = (host, final_port)
    try:
        httpd = ThreadedHTTPServer(server_address, VPNAPIHandler)
    except Exception as e:
        console.print(f"[bold red]❌ Gagal memulai REST API Server di {host}:{final_port}: {e}[/bold red]")
        sys.exit(1)

    console.print(Panel.fit(
        f"[bold green]🚀 VPN REST API Server Berjalan[/bold green]\n\n"
        f"• Host/Port : [bold cyan]http://{host}:{final_port}[/bold cyan]\n"
        f"• API Key   : [bold yellow]{final_key}[/bold yellow]\n"
        f"• Endpoints :\n"
        f"    - GET  [cyan]/api/health[/cyan] (Healthcheck)\n"
        f"    - GET  [cyan]/api/users[/cyan] (List user & IP aktif; filter: ?username=... | ?ip=...)\n"
        f"    - GET  [cyan]/api/users/<username>[/cyan] (Detail user aktif)\n"
        f"    - POST [cyan]/api/users/<username>/kick[/cyan] (Kick/disconnect user)\n\n"
        f"[dim]Tekan Ctrl+C untuk menghentikan server.[/dim]",
        title="[bold blue]VPN CRM REST API Gateway[/bold blue]",
        border_style="blue"
    ))

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow][*] Menghentikan REST API server...[/yellow]")
    finally:
        httpd.server_close()
        console.print("[green][✔] REST API server berhasil dihentikan.[/green]")

def parse_push_routes(raw_routes: Optional[str] = None) -> List[ipaddress.IPv4Network]:
    """Parse daftar CIDR IPv4 yang di-push lewat DHCP Option 121/249."""
    source = raw_routes if raw_routes is not None else os.environ.get("VPN_PUSH_ROUTES", ",".join(DEFAULT_PUSH_ROUTES))
    tokens = [tok.strip() for tok in re.split(r"[,\s]+", source.strip()) if tok.strip()]
    if not tokens:
        raise ValueError("Daftar VPN_PUSH_ROUTES tidak boleh kosong.")
    routes: List[ipaddress.IPv4Network] = []
    seen: Set[str] = set()
    for token in tokens:
        net = ipaddress.IPv4Network(token, strict=True)
        key = str(net)
        if key not in seen:
            seen.add(key)
            routes.append(net)
    return routes


def encode_classless_static_routes(
    routes: List[ipaddress.IPv4Network],
    gateway: str = "0.0.0.0",
) -> bytes:
    """Encode daftar IPv4Network ke payload DHCP Option 121/249 (RFC 3442)."""
    gw_bytes = ipaddress.IPv4Address(gateway).packed
    payload = bytearray()
    for net in routes:
        prefixlen = net.prefixlen
        sig_octets = (prefixlen + 7) // 8
        payload.append(prefixlen)
        payload.extend(net.network_address.packed[:sig_octets])
        payload.extend(gw_bytes)
    encoded = bytes(payload)
    if len(encoded) > 255:
        raise ValueError("Payload DHCP Option 121/249 melebihi batas 255 byte.")
    return encoded


def parse_dhcp_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Parse paket BOOTP/DHCP request; mengembalikan None jika bukan DHCP valid."""
    if len(packet) < 240:
        return None
    if packet[0] != 1 or packet[236:240] != DHCP_MAGIC_COOKIE:
        return None

    options: Dict[int, bytes] = {}
    idx = 240
    total_len = len(packet)
    while idx < total_len:
        code = packet[idx]
        idx += 1
        if code == 0:
            continue
        if code == 255:
            break
        if idx >= total_len:
            return None
        opt_len = packet[idx]
        idx += 1
        if idx + opt_len > total_len:
            return None
        options[code] = packet[idx : idx + opt_len]
        idx += opt_len

    msg_type_bytes = options.get(53)
    msg_type = msg_type_bytes[0] if msg_type_bytes and len(msg_type_bytes) == 1 else None
    prl = list(options.get(55, b""))

    return {
        "htype": packet[1],
        "hlen": packet[2],
        "xid": packet[4:8],
        "flags": struct.unpack("!H", packet[10:12])[0],
        "ciaddr": socket.inet_ntoa(packet[12:16]),
        "giaddr": packet[24:28],
        "chaddr": packet[28:44],
        "msg_type": msg_type,
        "param_req_list": prl,
        "options": options,
    }


def build_dhcp_inform_ack(
    request: Dict[str, Any],
    server_ip: str,
    routes: List[ipaddress.IPv4Network],
    gateway: str = "0.0.0.0",
) -> bytes:
    """Bangun paket DHCPACK untuk membalas DHCPINFORM dengan Option 121 & 249."""
    encoded_routes = encode_classless_static_routes(routes, gateway=gateway)
    server_bytes = ipaddress.IPv4Address(server_ip).packed
    ciaddr_bytes = ipaddress.IPv4Address(request["ciaddr"]).packed

    header = bytearray(236)
    header[0] = 2  # BOOTREPLY
    header[1] = request["htype"] & 0xFF
    header[2] = request["hlen"] & 0xFF
    header[3] = 0
    header[4:8] = request["xid"]
    header[12:16] = ciaddr_bytes
    header[24:28] = request["giaddr"]
    header[28:44] = request["chaddr"]

    options = bytearray()
    options.extend(DHCP_MAGIC_COOKIE)
    options.extend(bytes([53, 1, 5]))  # DHCPACK
    options.extend(bytes([54, 4]) + server_bytes)  # Server Identifier
    options.extend(bytes([121, len(encoded_routes)]) + encoded_routes)
    options.extend(bytes([249, len(encoded_routes)]) + encoded_routes)
    options.append(255)  # End

    packet = bytes(header) + bytes(options)
    if len(packet) < 300:
        packet += b"\x00" * (300 - len(packet))
    return packet


def get_interface_ipv4(ifname: str) -> Optional[str]:
    """Ambil alamat IPv4 lokal dari interface Linux (mis. ppp0) lewat ioctl SIOCGIFADDR."""
    if not ifname:
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        ifreq = struct.pack("256s", ifname.encode("ascii", errors="ignore")[:15])
        try:
            res = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, ifreq)
        except OSError:
            return None
    return socket.inet_ntoa(res[20:24])


def handle_dhcp_inform_packet(
    data: bytes,
    src_addr: Tuple[str, int],
    ifname: str,
    routes: List[ipaddress.IPv4Network],
    gateway: str = "0.0.0.0",
) -> Optional[Tuple[bytes, Tuple[str, int], str]]:
    """Proses paket DHCPINFORM masuk dari interface ppp+; abaikan interface lain."""
    if not ifname or not ifname.startswith("ppp"):
        return None

    req = parse_dhcp_packet(data)
    if not req or req["msg_type"] != 8:  # DHCPINFORM
        return None

    target_ip = req["ciaddr"] if req["ciaddr"] != "0.0.0.0" else src_addr[0]
    if target_ip in ("0.0.0.0", "255.255.255.255"):
        return None
    try:
        ipaddress.IPv4Address(target_ip)
    except ValueError:
        return None

    server_ip = get_interface_ipv4(ifname)
    if not server_ip:
        return None

    ack = build_dhcp_inform_ack(req, server_ip, routes, gateway=gateway)
    target_port = src_addr[1] if src_addr[1] else 68
    return ack, (target_ip, target_port), server_ip


def extract_pktinfo_ifindex(ancdata: List[Tuple[int, int, bytes]]) -> Optional[int]:
    """Ekstrak ipi_ifindex dari ancillary data IP_PKTINFO."""
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.IPPROTO_IP and cmsg_type == socket.IP_PKTINFO and len(cmsg_data) >= 4:
            return struct.unpack("=i", cmsg_data[:4])[0]
    return None


def run_dhcp_responder(
    host: str = "0.0.0.0",
    port: int = 67,
    routes_spec: Optional[str] = None,
    gateway: Optional[str] = None,
):
    """Jalankan responder DHCPINFORM khusus interface ppp+ untuk push static route Option 121/249."""
    try:
        routes = parse_push_routes(routes_spec)
        gw = gateway if gateway is not None else os.environ.get("VPN_PUSH_GATEWAY", "0.0.0.0")
        ipaddress.IPv4Address(gw)
    except ValueError as e:
        console.print(f"[bold red]❌ Konfigurasi route DHCP tidak valid: {e}[/bold red]")
        sys.exit(1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
    try:
        sock.bind((host, port))
    except Exception as e:
        sock.close()
        console.print(f"[bold red]❌ Gagal bind DHCP responder di {host}:{port}: {e}[/bold red]")
        sys.exit(1)

    routes_label = ", ".join(str(r) for r in routes)
    sys.stdout.write(
        f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [DHCP-PUSH] "
        f"Listening on {host}:{port} (ppp+ only) -> routes=[{routes_label}], gw={gw}\n"
    )
    sys.stdout.flush()

    try:
        while True:
            data, ancdata, _flags, src_addr = sock.recvmsg(4096, socket.CMSG_SPACE(128))
            ifindex = extract_pktinfo_ifindex(ancdata)
            if ifindex is None:
                continue
            try:
                ifname = socket.if_indextoname(ifindex)
            except OSError:
                continue

            result = handle_dhcp_inform_packet(data, src_addr, ifname, routes, gateway=gw)
            if not result:
                continue

            ack_packet, target_addr, server_ip = result
            pktinfo = struct.pack("=i4s4s", ifindex, socket.inet_aton(server_ip), b"\x00\x00\x00\x00")
            try:
                sock.sendmsg([ack_packet], [(socket.IPPROTO_IP, socket.IP_PKTINFO, pktinfo)], 0, target_addr)
                sys.stdout.write(
                    f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [DHCP-PUSH] "
                    f"DHCPINFORM {ifname} ({target_addr[0]}:{target_addr[1]}) <- DHCPACK Opt 121/249 [{routes_label}] via {server_ip}\n"
                )
                sys.stdout.flush()
            except OSError as e:
                sys.stdout.write(
                    f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [DHCP-PUSH] "
                    f"Gagal kirim DHCPACK ke {ifname} ({target_addr[0]}): {e}\n"
                )
                sys.stdout.flush()
    except KeyboardInterrupt:
        console.print("\n[yellow][*] Menghentikan DHCP Route Push responder...[/yellow]")
    finally:
        sock.close()



def manage_containers(action: str, service: str = "all"):
    """Handle docker compose start, stop, restart, rebuild."""
    svc_arg = "" if service == "all" else ("l2tp-vpn" if service == "l2tp" else "pptp-vpn")
    
    if action == "restart":
        cmd = f"docker compose restart {svc_arg}"
    elif action == "start":
        cmd = f"docker compose up -d {svc_arg}"
    elif action == "stop":
        cmd = f"docker compose stop {svc_arg}"
    elif action == "rebuild":
        cmd = f"docker compose up -d --build {svc_arg}"
    else:
        console.print("[bold red]Aksi kontainer tidak valid![/bold red]")
        return

    console.print(f"[bold yellow]Menjalankan {action} kontainer...[/bold yellow]")
    out = run_docker_cmd(cmd)
    console.print(out)
    console.print("[bold green]✔ Selesai![/bold green]")

def view_logs(service: str = "l2tp", follow: bool = True, lines: int = 40):
    """View or tail container or watchdog logs."""
    if service == "watchdog":
        log_path = WATCHDOG_LOG_FILE if os.path.exists(WATCHDOG_LOG_FILE) else LOCAL_WATCHDOG_LOG
        if not os.path.exists(log_path):
            console.print(f"[yellow]File log watchdog belum ditemukan di {log_path}. Membuat file log baru...[/yellow]")
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, "w") as f:
                f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Watchdog log initialized.\n")

        console.print(f"[bold cyan]Menampilkan log Watchdog ({log_path}, {lines} baris terakhir)...[/bold cyan]")
        if follow:
            console.print("[dim]Tekan Ctrl+C untuk keluar dari log tailing.[/dim]\n")
            try:
                os.system(f"tail -f -n {lines} {log_path}")
            except KeyboardInterrupt:
                console.print("\n[yellow]Log tailing dihentikan.[/yellow]")
        else:
            out = run_cmd(f"tail -n {lines} {log_path}")
            console.print(out)
        return

    container = "l2tp-server" if service == "l2tp" else "pptp-server"
    follow_flag = "-f" if follow else ""
    
    console.print(f"[bold cyan]Menampilkan log PPP {container} ({lines} baris terakhir)...[/bold cyan]")
    if follow:
        console.print("[dim]Tekan Ctrl+C untuk keluar dari log tailing.[/dim]\n")
        try:
            os.system(f'cd {VPN_DIR} && sg docker -c "docker exec -it {container} tail -f -n {lines} /var/log/ppp.log"')
        except KeyboardInterrupt:
            console.print("\n[yellow]Log tailing dihentikan.[/yellow]")
    else:
        out = run_docker_cmd(f"docker exec {container} tail -n {lines} /var/log/ppp.log")
        console.print(out)


def run_diagnostics():
    """Run diagnostic checks on RADIUS, containers, UFW firewall, and PPP devices."""
    console.print(Rule("[bold magenta]VPN System Diagnostics[/bold magenta]"))

    table = Table(title="Hasil Pengujian Diagnostic System", show_lines=True)
    table.add_column("Komponen", style="bold yellow")
    table.add_column("Hasil Pengujian", style="bold white")
    table.add_column("Status", justify="center", style="bold")

    # 1. Check Docker Daemon
    docker_status = run_cmd("systemctl is-active docker")
    table.add_row("Docker Daemon", f"Status: {docker_status}", "🟢 OK" if docker_status == "active" else "🔴 ERROR")

    # 2. Check Containers Running
    ps_out = run_docker_cmd("docker compose ps --services --filter 'status=running'")
    services_running = ps_out.splitlines() if ps_out else []
    is_containers_ok = "l2tp-vpn" in services_running and "pptp-vpn" in services_running
    table.add_row("Containers Health", f"Running: {', '.join(services_running)}", "🟢 OK" if is_containers_ok else "⚠️ WARNING")

    # 3. Check FreeRADIUS Reachability
    rad_out = run_docker_cmd(f"docker exec pptp-server radtest test_diag_user testpass {RADIUS_SERVER} 0 {RADIUS_SECRET} 2>&1")
    rad_ok = "Access-Accept" in rad_out or "Access-Reject" in rad_out # Access-Reject means RADIUS reached and answered
    table.add_row("FreeRADIUS Connection", f"Server {RADIUS_SERVER}:1812 respond", "🟢 OK" if rad_ok else "🔴 TIMEOUT")

    # 4. Check PPP Device
    ppp_dev = run_cmd("ls -la /dev/ppp 2>/dev/null")
    table.add_row("Host /dev/ppp Device", ppp_dev if ppp_dev else "Missing", "🟢 OK" if ppp_dev else "🔴 MISSING")

    # 5. Check UFW Ports
    ufw_out = run_cmd("sudo ufw status 2>/dev/null")
    is_l2tp_port = "1701/udp" in ufw_out or "ALLOW" in ufw_out
    is_pptp_port = "1723/tcp" in ufw_out or "ALLOW" in ufw_out
    table.add_row("UFW Firewall Ports", "1701/udp (L2TP) & 1723/tcp (PPTP)", "🟢 OK" if (is_l2tp_port and is_pptp_port) else "⚠️ CHECK")

    # ponytail: Check kernel routing & NAT for client internet breakout (Full Tunnel)
    # 6. Check IPv4 Forwarding
    ip_fwd = run_cmd("cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || sysctl -n net.ipv4.ip_forward 2>/dev/null")
    table.add_row("IPv4 Forwarding", "net.ipv4.ip_forward = 1" if ip_fwd == "1" else f"net.ipv4.ip_forward = {ip_fwd}", "🟢 OK" if ip_fwd == "1" else "🔴 DISABLED")

    # 7. Check IPTables NAT MASQUERADE
    nat_out = run_cmd("sudo iptables -t nat -S POSTROUTING 2>/dev/null || iptables -t nat -S POSTROUTING 2>/dev/null")
    if not nat_out or "Permission denied" in nat_out:
        nat_out = run_docker_cmd("docker exec pptp-server iptables -t nat -S POSTROUTING 2>/dev/null") or ""
    has_masq = "MASQUERADE" in nat_out
    table.add_row("IPTables NAT Masquerade", "Rule MASQUERADE active" if has_masq else "Rule MASQUERADE missing", "🟢 OK" if has_masq else "⚠️ MISSING")

    # 8. Check UFW Forward Policy
    ufw_policy = run_cmd("grep -E '^DEFAULT_FORWARD_POLICY=' /etc/default/ufw 2>/dev/null | cut -d'=' -f2 | tr -d '\"' || true")
    if ufw_policy:
        is_accept = ufw_policy.strip().upper() == "ACCEPT"
        table.add_row("UFW Forward Policy", f"DEFAULT_FORWARD_POLICY={ufw_policy}", "🟢 ACCEPT" if is_accept else f"⚠️ {ufw_policy}")

    # 9. Check REST API Service (CRM)
    api_status = run_cmd("systemctl is-active vpn-api.service 2>/dev/null").strip()
    table.add_row("REST API Service (CRM)", f"vpn-api.service (Port {API_PORT})", "🟢 ACTIVE" if api_status == "active" else f"⚪ {api_status.upper() or 'INACTIVE'}")

    # 10. Check DHCPInform Route Push Service
    dhcp_status = run_cmd("systemctl is-active vpn-dhcp.service 2>/dev/null").strip()
    table.add_row("DHCP Route Push (Opt 249)", "vpn-dhcp.service (UDP 67 on ppp+)", "🟢 ACTIVE" if dhcp_status == "active" else f"⚪ {dhcp_status.upper() or 'INACTIVE'}")
    has_dhcp_ufw = "67/udp" in ufw_out and "ppp+" in ufw_out
    table.add_row("UFW DHCPInform Rule", "allow in on ppp+ 67/udp", "🟢 OK" if has_dhcp_ufw else "⚠️ MISSING")

    table.add_row("Conntrack Table", *conntrack_status(get_conntrack_summary(include_flows=False)))
    table.add_row("Egress Flood Guard", *egress_guard_status(get_egress_guard_drops()))

    console.print(table)

def print_rate_limits_table():
    limits = get_bandwidth_limits()
    def_limit = limits.get("DEFAULT_LIMIT", "20mbit/20mbit")
    rules = limits.get("rules", {})

    table = Table(title="Konfigurasi Limit Bandwidth (Rate Limiting)", show_lines=True)
    table.add_column("Target (Username / IP)", style="bold cyan")
    table.add_column("Rate Limit (Down/Up)", style="bold yellow")
    table.add_column("Tipe Rule", style="bold magenta")

    table.add_row("[DEFAULT ALL USERS]", def_limit, "Global Default")
    for target, rate in rules.items():
        table.add_row(target, rate, "Custom User/IP")

    console.print(table)

def manage_rate_menu():
    print_rate_limits_table()
    console.print("\nPilihan Aksi:")
    console.print("[1] Ubah Default Limit Global (sekarang: %s)" % get_bandwidth_limits().get("DEFAULT_LIMIT", "20mbit/20mbit"))
    console.print("[2] Tambah / Ubah Custom Limit User / IP")
    console.print("[3] Hapus Custom Limit User / IP")
    console.print("[4] ⚡ Terapkan Rate Limit Seketika ke Seluruh Session Aktif (Live Apply)")
    console.print("[0] Kembali")
    
    c = Prompt.ask("Pilih menu", choices=["1", "2", "3", "4", "0"], default="4")
    limits = get_bandwidth_limits()
    if c == "1":
        new_def = Prompt.ask("Masukkan Default Rate Baru (misal: 20mbit, 20mbit/10mbit, atau unlimited)", default="20mbit/20mbit")
        limits["DEFAULT_LIMIT"] = new_def
        save_bandwidth_limits(limits)
        console.print("[bold green]✔ Default Limit berhasil diperbarui menjadi '%s'![/bold green]" % new_def)
        apply_all_rate_limits_live()
    elif c == "2":
        target = Prompt.ask("Masukkan Username atau IP Target (misal: puncakjaya4 atau 192.168.218.4)")
        if target:
            rate = Prompt.ask("Masukkan Rate Limit (misal: 50mbit, 50mbit/20mbit, atau unlimited)", default="50mbit/50mbit")
            limits["rules"][target] = rate
            save_bandwidth_limits(limits)
            console.print("[bold green]✔ Custom Limit '%s' = '%s' berhasil disimpan![/bold green]" % (target, rate))
            apply_all_rate_limits_live()
    elif c == "3":
        target = Prompt.ask("Masukkan Username atau IP yang ingin dihapus custom limitnya")
        if target in limits["rules"]:
            del limits["rules"][target]
            save_bandwidth_limits(limits)
            console.print("[bold green]✔ Custom Limit untuk '%s' berhasil dihapus![/bold green]" % target)
            apply_all_rate_limits_live()
        else:
            console.print("[bold red]❌ Target '%s' tidak ditemukan di daftar custom limit![/bold red]" % target)
    elif c == "4":
        cnt = apply_all_rate_limits_live()
        console.print("[bold green]✔ Rate limit berhasil diterapkan ke %d session aktif![/bold green]" % cnt)

def interactive_menu():
    """Interactive TUI Menu."""
    while True:
        console.clear()
        console.print(Panel.fit(
            "[bold cyan]VPN SERVER MANAGEMENT & MONITORING CLI[/bold cyan]\n"
            "[dim]MikroTik & Windows Pure Plain L2TP / PPTP with FreeRADIUS[/dim]",
            border_style="cyan"
        ))

        console.print("[1] 📊 Overview Status & Dashboard")
        console.print("[2] 👥 Lihat Daftar User Active Terhubung")
        console.print("[3] 🔍 Cari User Active Berdasarkan Keyword")
        console.print("[4] ❌ Disconnect / Kick User Active")
        console.print("[5] ⚡ Kelola Limit Bandwidth (Rate Limiting)")
        console.print("[6] 🔄 Restart Service VPN (L2TP / PPTP / All)")
        console.print("[7] 📜 View & Tail Log PPP / Watchdog")
        console.print("[8] 🩺 Jalankan System & RADIUS Diagnostics")
        console.print("[9] 🛡️ Auto-Kick Watchdog (Cek Stuck / Log / Service)")
        console.print("[10] 🌐 REST API Gateway CRM (Status / Restart / Foreground)")
        console.print("[11] 📈 Pantau Flood dan Conntrack VPN")
        console.print("[0] 🚪 Keluar")
        console.print()

        choice = Prompt.ask("Pilih menu", choices=["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "0"], default="1")

        if choice == "1":
            console.clear()
            print_status_dashboard()
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "2":
            console.clear()
            print_active_users_table(interval=5.0, live_mode=True)
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "3":
            kw = Prompt.ask("Masukkan username, IP, atau interface yang dicari")
            console.clear()
            print_active_users_table(filter_keyword=kw, interval=5.0, live_mode=True)
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "4":
            console.clear()
            print_active_users_table(live_mode=False)
            target = Prompt.ask("Masukkan Username, IP, atau Interface yang ingin di-disconnect")
            if target:
                if Confirm.ask(f"Yakin ingin memutuskan koneksi '{target}'?"):
                    kick_user(target)
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "5":
            console.clear()
            manage_rate_menu()
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "6":
            svc = Prompt.ask("Pilih service yang di-restart", choices=["all", "l2tp", "pptp"], default="all")
            act = Prompt.ask("Pilih aksi", choices=["restart", "rebuild", "stop", "start"], default="restart")
            if Confirm.ask(f"Jalankan {act} pada {svc}?"):
                manage_containers(act, svc)
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "7":
            svc = Prompt.ask("Pilih log service", choices=["l2tp", "pptp", "watchdog"], default="l2tp")
            lines = Prompt.ask("Jumlah baris log", default="40")
            view_logs(service=svc, follow=True, lines=int(lines))
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "8":
            console.clear()
            run_diagnostics()
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "9":
            console.clear()
            console.print(Rule("[bold magenta]VPN Auto-Kick Watchdog Menu[/bold magenta]"))
            console.print("[1] 🔍 Jalankan Pemeriksaan Stuck Duplikat Sekarang (1x Check)")
            console.print("[2] 📜 Tail Log Watchdog (/var/log/vpn-watchdog.log)")
            console.print("[3] ⚙️ Cek Status Service Systemd (vpn-watchdog.service)")
            console.print("[4] 🔄 Restart Service Systemd Watchdog")
            console.print("[5] 🚀 Jalankan Daemon di Terminal (Foreground)")
            console.print("[0] Kembali ke Menu Utama")
            sub_c = Prompt.ask("Pilih opsi", choices=["1", "2", "3", "4", "5", "0"], default="1")
            if sub_c == "1":
                run_watchdog(once=True)
            elif sub_c == "2":
                view_logs(service="watchdog", follow=True, lines=30)
            elif sub_c == "3":
                console.print(run_cmd("systemctl status vpn-watchdog.service 2>/dev/null || true"))
            elif sub_c == "4":
                console.print(run_cmd("sudo systemctl restart vpn-watchdog.service && systemctl status vpn-watchdog.service --no-pager 2>/dev/null || true"))
            elif sub_c == "5":
                run_watchdog(interval=10, once=False)
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "10":
            console.clear()
            console.print(Rule("[bold cyan]VPN REST API CRM Menu[/bold cyan]"))
            key_display = f"{API_KEY[:4]}***" if len(API_KEY) > 4 else (API_KEY if API_KEY else "[bold red]Belum diatur di .env[/bold red]")
            console.print(f"[dim]Port: {API_PORT} | API Key: {key_display}[/dim]\n")
            console.print("[1] ⚙️ Cek Status Service Systemd (vpn-api.service)")
            console.print("[2] 🔄 Restart Service Systemd (vpn-api.service)")
            console.print("[3] 🚀 Jalankan REST API Server di Terminal (Foreground)")
            console.print("[4] 🧪 Test Local Request GET /api/users")
            console.print("[0] Kembali ke Menu Utama")
            sub_api = Prompt.ask("Pilih opsi", choices=["1", "2", "3", "4", "0"], default="1")
            if sub_api == "1":
                console.print(run_cmd("systemctl status vpn-api.service 2>/dev/null || true"))
            elif sub_api == "2":
                console.print(run_cmd("sudo systemctl restart vpn-api.service && systemctl status vpn-api.service --no-pager 2>/dev/null || true"))
            elif sub_api == "3":
                run_api_server(port=API_PORT, api_key=API_KEY)
            elif sub_api == "4":
                console.print(run_cmd(f"curl -s -H 'Authorization: Bearer {API_KEY}' http://127.0.0.1:{API_PORT}/api/users | json_pp 2>/dev/null || curl -s -H 'Authorization: Bearer {API_KEY}' http://127.0.0.1:{API_PORT}/api/users"))
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "11":
            console.clear()
            print_flood_report()
            Prompt.ask("\nTekan Enter untuk kembali ke menu utama")

        elif choice == "0":
            console.print("[bold green]Terima kasih! Keluar dari VPN CLI.[/bold green]")
            sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="VPN Server Management & Monitoring CLI Tool")
    subparsers = parser.add_subparsers(dest="command", help="Perintah CLI Subcommand")

    # Subcommand: status
    subparsers.add_parser("status", help="Tampilkan status dashboard & overview VPN server")

    # Subcommand: users
    users_p = subparsers.add_parser("users", help="Tampilkan tabel user VPN yang sedang terhubung (realtime live mode)")
    users_p.add_argument("-f", "--filter", help="Filter berdasarkan username atau IP", default=None)
    users_p.add_argument("-i", "--interval", type=float, default=5.0, help="Interval auto-refresh dalam detik (default: 5.0)")
    users_p.add_argument("-s", "--static", action="store_true", help="Cetak tabel statis 1x (non-realtime, bisa di-scroll dengan scrollbar terminal biasa)")

    # Subcommand: kick
    kick_p = subparsers.add_parser("kick", help="Putuskan koneksi user aktif berdasarkan Username, IP, atau Interface")
    kick_p.add_argument("target", help="Username, IP, atau Interface target")

    # Subcommand: watchdog
    watchdog_p = subparsers.add_parser("watchdog", help="Jalankan daemon / check auto-kick user duplikat stuck")
    watchdog_p.add_argument("-i", "--interval", type=int, default=10, help="Interval loop watchdog dalam detik (default: 10)")
    watchdog_p.add_argument("--once", action="store_true", help="Jalankan pemeriksaan 1x lalu keluar")

    # Subcommand: api
    api_p = subparsers.add_parser("api", help="Jalankan REST API server untuk integrasi CRM")
    api_p.add_argument("-p", "--port", type=int, default=API_PORT, help=f"Port REST API (default: {API_PORT})")
    api_p.add_argument("--host", default="0.0.0.0", help="Host binding (default: 0.0.0.0)")
    api_p.add_argument("--key", default=None, help="API Key (default: dari file .env)")

    # Subcommand: dhcp
    dhcp_p = subparsers.add_parser("dhcp", help="Jalankan responder DHCPINFORM (Option 121/249) pada interface ppp+")
    dhcp_p.add_argument("-p", "--port", type=int, default=67, help="Port UDP DHCP (default: 67)")
    dhcp_p.add_argument("--host", default="0.0.0.0", help="Host binding (default: 0.0.0.0)")
    dhcp_p.add_argument("--routes", default=None, help="Daftar CIDR route dipisah koma (default: 192.168.0.0/16)")
    dhcp_p.add_argument("--gateway", default=None, help="Gateway next-hop Option 121/249 (default: 0.0.0.0 On-link)")

    # Subcommand: rate
    rate_p = subparsers.add_parser("rate", help="Kelola limitasi bandwidth (rate limits)")
    rate_sub = rate_p.add_subparsers(dest="rate_action", help="Aksi rate limit")
    rate_sub.add_parser("list", help="Tampilkan daftar konfigurasi rate limit saat ini")
    rate_sub.add_parser("apply", help="Terapkan rate limit secara live ke seluruh koneksi aktif")
    
    set_p = rate_sub.add_parser("set", help="Atur rate limit untuk username atau IP")
    set_p.add_argument("target", help="Username atau IP target")
    set_p.add_argument("rate", help="Rate limit (misal: 20mbit, 50mbit/20mbit, atau unlimited)")
    
    def_p = rate_sub.add_parser("default", help="Atur default rate limit global")
    def_p.add_argument("rate", help="Default rate limit (misal: 20mbit atau 20mbit/20mbit)")

    # Subcommand: restart / rebuild
    manage_p = subparsers.add_parser("manage", help="Kelola kontainer (restart, start, stop, rebuild)")
    manage_p.add_argument("action", choices=["restart", "start", "stop", "rebuild"], help="Aksi kontainer")
    manage_p.add_argument("-s", "--service", choices=["all", "l2tp", "pptp"], default="all", help="Service target")

    # Subcommand: logs
    logs_p = subparsers.add_parser("logs", help="Tampilkan / tail log PPP kontainer atau Watchdog")
    logs_p.add_argument("-s", "--service", choices=["l2tp", "pptp", "watchdog"], default="l2tp", help="Service log target")
    logs_p.add_argument("-n", "--lines", type=int, default=40, help="Jumlah baris log")
    logs_p.add_argument("--no-follow", action="store_true", help="Jangan tail (-f) log")

    # Subcommand: diag
    subparsers.add_parser("diag", help="Jalankan uji diagnostic RADIUS & modul system")
    subparsers.add_parser("flood", help="Tampilkan status conntrack, klien VPN, dan egress guard")

    args = parser.parse_args()

    if not args.command:
        interactive_menu()
    elif args.command == "status":
        print_status_dashboard()
    elif args.command == "users":
        print_active_users_table(filter_keyword=args.filter, interval=args.interval, live_mode=not args.static)
    elif args.command == "kick":
        kick_user(args.target)
    elif args.command == "watchdog":
        run_watchdog(interval=args.interval, once=args.once)
    elif args.command == "api":
        run_api_server(host=args.host, port=args.port, api_key=args.key)
    elif args.command == "dhcp":
        run_dhcp_responder(host=args.host, port=args.port, routes_spec=args.routes, gateway=args.gateway)
    elif args.command == "rate":
        limits = get_bandwidth_limits()
        if not args.rate_action or args.rate_action == "list":
            print_rate_limits_table()
        elif args.rate_action == "apply":
            cnt = apply_all_rate_limits_live()
            console.print("[bold green]✔ Rate limit diterapkan ke %d session aktif![/bold green]" % cnt)
        elif args.rate_action == "set":
            limits["rules"][args.target] = args.rate
            save_bandwidth_limits(limits)
            console.print("[bold green]✔ Custom limit '%s' = '%s' disimpan![/bold green]" % (args.target, args.rate))
            apply_all_rate_limits_live()
        elif args.rate_action == "default":
            limits["DEFAULT_LIMIT"] = args.rate
            save_bandwidth_limits(limits)
            console.print("[bold green]✔ Default limit global diubah ke '%s'![/bold green]" % args.rate)
            apply_all_rate_limits_live()
    elif args.command == "manage":
        manage_containers(args.action, args.service)
    elif args.command == "logs":
        view_logs(service=args.service, follow=not args.no_follow, lines=args.lines)
    elif args.command == "diag":
        run_diagnostics()
    elif args.command == "flood":
        print_flood_report()


if __name__ == "__main__":
    main()
