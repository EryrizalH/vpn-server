#!/usr/bin/env python3
"""Exercise real logrotate and isolated installer functions on Linux.

Run with sudo to include host rotation and installer lifecycle checks:
    sudo python3 tests/test_logging.py
Systemctl and Docker are stubbed; all files stay in temporary directories.
"""

import gzip
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


BASE_DIR = Path(__file__).resolve().parents[1]
LIMIT = 10 * 1024 * 1024
ROOT_REQUIRED = unittest.skipUnless(os.geteuid() == 0, "host policy uses su root root")


@unittest.skipUnless(shutil.which("logrotate"), "logrotate must be installed")
class LoggingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vpn-logging-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = self.root / "vpn project"
        self.target.mkdir()
        (self.target / "vpn_cli.py").write_text("#!/usr/bin/env python3\n")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.units = self.root / "units"
        self.units.mkdir()
        self.trace = self.root / "commands.txt"
        self.trace.touch()
        self.log_dir = self.root / "logs"
        self.config_dir = self.root / "config"
        self.state_dir = self.root / "state"
        self.watchdog_link = self.root / "watchdog.log"
        self.cli_link = self.bin / "vpn-cli"
        self.write_command("systemctl", """
printf '%s\\n' "systemctl $*" >> "$TEST_TRACE"
if [ "$1" = cat ]; then
    test -f "$TEST_UNITS/$2"
fi
""")
        self.write_command("docker", """
printf '%s\\n' "docker $*" >> "$TEST_TRACE"
if [ "$*" = 'compose build' ] && [ "${FAIL_BUILD:-0}" = 1 ]; then
    exit 42
fi
""")
        self.write_command("apt-get", "exit 99\n")
        for command in ("nft", "conntrack", "iptables-nft"):
            self.write_command(command, "exit 99\n")
        for command in ("modprobe", "sysctl"):
            self.write_command(command, f'printf "%s\\n" "{command} $*" >> "$TEST_TRACE"\n')
        self.env = dict(os.environ, TEST_TRACE=str(self.trace), TEST_UNITS=str(self.units))
        self.env["PATH"] = f"{self.bin}:/usr/sbin:/usr/bin:/sbin:/bin"
        variables = {
            "VPN_LOG_DIR": self.log_dir,
            "VPN_LOGROTATE_CONFIG_DIR": self.config_dir,
            "VPN_LOGROTATE_STATE_DIR": self.state_dir,
            "VPN_SYSCTL_CONFIG": self.root / "99-vpn.conf",
            "VPN_MODULES_CONFIG": self.root / "vpn-conntrack.conf",
            "SYSTEMD_UNIT_DIR": self.units,
            "WATCHDOG_LOG_LINK": self.watchdog_link,
            "CLI_LINK": self.cli_link,
        }
        self.prelude = f"source {shlex.quote(str(BASE_DIR / 'install.sh'))}\n"
        self.prelude += "\n".join(f"{key}={shlex.quote(str(value))}" for key, value in variables.items())
        self.prelude += "\n"

    def write_command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    def shell(self, script, *, check=True, input=None, extra_env=None):
        return subprocess.run(
            ["bash", "-c", self.prelude + script],
            env=dict(self.env, **(extra_env or {})),
            cwd=self.root, input=input, capture_output=True, text=True, check=check,
        )

    def rotate(self, config, state):
        result = subprocess.run(
            ["logrotate", "--state", str(state), str(config)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def exercise_rotation(self, config, log, state):
        # No --force: multiple size-triggered rotations must work on the same day.
        self.rotate(config, state)
        self.assertFalse(Path(str(log) + ".1").exists())
        with log.open("ab", buffering=0) as writer:
            inode = log.stat().st_ino
            for generation in range(4):
                writer.write(b"x" * LIMIT + f"generation-{generation}\n".encode())
                self.rotate(config, state)
                self.assertEqual(log.stat().st_ino, inode)
                self.assertEqual(log.stat().st_size, 0)
            writer.write(b"new event after rotation\n")
        self.assertEqual(log.read_bytes(), b"new event after rotation\n")
        self.assertTrue(Path(str(log) + ".1").read_bytes().endswith(b"generation-3\n"))
        with gzip.open(str(log) + ".2.gz", "rb") as archive:
            self.assertTrue(archive.read().endswith(b"generation-2\n"))
        self.assertEqual(
            sorted(path.name for path in log.parent.glob(log.name + ".*")),
            [log.name + ".1", log.name + ".2.gz"],
        )

    def test_ppp_rotation_retention_and_open_writer(self):
        for proto in ("pptp", "l2tp"):
            with self.subTest(proto=proto):
                directory = self.root / proto
                directory.mkdir()
                log = directory / "ppp.log"
                config = directory / "logrotate.conf"
                config.write_text((BASE_DIR / proto / "logrotate-ppp").read_text().replace(
                    "/var/log/ppp.log", f'"{log}"',
                ).replace("/var/log/wtmp", f'"{directory / "wtmp"}"'))
                state = directory / "state"
                self.rotate(config, state)  # Missing logs must not break startup.
                log.touch()
                self.exercise_rotation(config, log, state)
                if proto == "pptp":
                    wtmp = directory / "wtmp"
                    wtmp.touch()
                    self.exercise_rotation(config, wtmp, state)

    @ROOT_REQUIRED
    def test_host_rotation_handles_shared_permissions_and_preserves_alias(self):
        self.shell(f"setup_log_rotation {shlex.quote(str(self.target))}")
        self.assertEqual((self.target / "run").stat().st_mode & 0o777, 0o777)
        config = self.config_dir / "logrotate.conf"
        self.assertNotIn(str(self.watchdog_link), config.read_text())
        for log in (self.target / "run/vpn-watchdog.log", self.log_dir / "api.log",
                    self.log_dir / "watchdog-service.log"):
            with self.subTest(log=log.name):
                self.exercise_rotation(config, log, self.state_dir / "logrotate.status")
        self.assertEqual(self.watchdog_link.resolve(), self.target / "run/vpn-watchdog.log")
        self.assertEqual(self.watchdog_link.read_bytes(), b"new event after rotation\n")
        self.assertEqual((self.target / "run/vpn-watchdog.log").stat().st_mode & 0o777, 0o666)
        self.assertEqual((self.log_dir / "api.log").stat().st_mode & 0o777, 0o640)

    def test_migration_keeps_only_recent_bytes_in_place(self):
        run = self.target / "run"
        run.mkdir()
        log = run / "vpn-watchdog.log"
        recent = b"recent\n" * (LIMIT // 7) + b"!" * (LIMIT % 7)
        log.write_bytes(b"old\n" * (LIMIT // 4) + recent)
        inode = log.stat().st_ino
        self.shell(f"trim_legacy_watchdog_log {shlex.quote(str(self.target))}")
        self.assertEqual(log.read_bytes(), recent)
        self.assertEqual(log.stat().st_ino, inode)
        self.shell(f"trim_legacy_watchdog_log {shlex.quote(str(self.target))}")
        self.assertEqual(log.read_bytes(), recent)

    def test_migration_rejects_symlink(self):
        run = self.target / "run"
        run.mkdir()
        unrelated = self.root / "unrelated.log"
        unrelated.write_bytes(b"keep me")
        (run / "vpn-watchdog.log").symlink_to(unrelated)
        result = self.shell(f"trim_legacy_watchdog_log {shlex.quote(str(self.target))}", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(unrelated.read_bytes(), b"keep me")

    def test_failed_build_does_not_stop_writers(self):
        result = self.shell(f"start_containers {shlex.quote(str(self.target))}",
                            check=False, extra_env={"FAIL_BUILD": "1"})
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), ["docker compose build"])
        self.assertFalse(self.config_dir.exists())

    @ROOT_REQUIRED
    def test_install_update_and_uninstall_lifecycle(self):
        # Isolate OS/firewall/deployment actions; exercise the actual install flow.
        self.shell("""
show_banner() { :; }
check_root() { :; }
check_os() { :; }
install_dependencies() { :; }
configure_host() { :; }
deploy_files() { :; }
run_installation
""", input="\n".join(["127.0.0.1", "test-secret", "test-key", "6155", str(self.target), "y"]) + "\n")
        for service, filename in (("vpn-api", "api.log"), ("vpn-watchdog", "watchdog-service.log")):
            unit = (self.units / (service + ".service")).read_text()
            self.assertIn(f"StandardOutput=append:{self.log_dir}/{filename}", unit)
            self.assertIn("StandardError=inherit", unit)
            self.assertIn(f"systemctl restart {service}.service", self.trace.read_text())
        self.assertIn("systemctl restart vpn-logrotate.timer", self.trace.read_text())
        self.assertTrue(self.cli_link.is_symlink())
        self.assertIn("net.netfilter.nf_conntrack_max = 65536", (self.root / "99-vpn.conf").read_text())
        self.assertIn("xt_hashlimit", (self.root / "vpn-conntrack.conf").read_text().splitlines())

        # Verify all generated units with systemd's parser without starting them.
        if shutil.which("systemd-analyze"):
            (self.units / "docker.service").write_text("[Service]\nExecStart=/bin/true\n")
            verified = subprocess.run(
                ["systemd-analyze", "verify", "--man=no", *map(str, self.units.glob("*.service")),
                 str(self.units / "vpn-logrotate.timer")], capture_output=True, text=True,
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)

        log = self.target / "run/vpn-watchdog.log"
        log.write_bytes(b"old" * LIMIT + b"last event\n")
        for _ in range(2):
            self.trace.write_text("")
            self.shell(f"rebuild_containers {shlex.quote(str(self.target))}")
            commands = self.trace.read_text().splitlines()
            self.assertEqual(commands[0], "docker compose build")
            self.assertLess(commands.index("modprobe xt_hashlimit"),
                            commands.index(f"sysctl -p {self.root / '99-vpn.conf'}"))
            self.assertLess(commands.index("systemctl stop vpn-watchdog.service"),
                            commands.index("docker compose stop pptp-vpn l2tp-vpn"))
            self.assertIn("docker compose up -d --no-build --force-recreate --remove-orphans", commands)
            self.assertIn("systemctl restart vpn-api.service", commands)
            self.assertIn("systemctl restart vpn-watchdog.service", commands)
            self.assertIn("systemctl start vpn-logrotate.service", commands)
        retained = log if log.stat().st_size else Path(str(log) + ".1")
        self.assertEqual(retained.stat().st_size, LIMIT)
        self.assertTrue(retained.read_bytes().endswith(b"last event\n"))

        unrelated = self.log_dir / "unrelated.log"
        unrelated.write_text("keep me")
        self.shell(f"uninstall_vpn {shlex.quote(str(self.target))}", input="y\n")
        self.assertFalse(self.target.exists())
        self.assertFalse(self.cli_link.is_symlink())
        self.assertFalse(self.watchdog_link.is_symlink())
        self.assertFalse(self.config_dir.exists())
        self.assertFalse(self.state_dir.exists())
        self.assertFalse((self.units / "vpn-logrotate.timer").exists())
        self.assertFalse((self.units / "vpn-logrotate.service").exists())
        self.assertFalse((self.root / "99-vpn.conf").exists())
        self.assertFalse((self.root / "vpn-conntrack.conf").exists())
        self.assertEqual(unrelated.read_text(), "keep me")

    def test_ppp_scheduler_retries_rotation_errors(self):
        # Run each actual scheduler block with a shorter interval and a failing
        # logrotate. The foreground daemon and periodic checks must survive.
        self.write_command("logrotate", 'echo tick >> "$TEST_TRACE"\nexit 1\n')
        for proto in ("pptp", "l2tp"):
            with self.subTest(proto=proto):
                self.trace.write_text("")
                source = (BASE_DIR / proto / "entrypoint.sh").read_text()
                block = source.split("# Containers do not run cron/systemd,", 1)[1]
                block = block[:block.index('echo "Starting')]
                block = "# Containers do not run cron/systemd," + block
                block = block.replace("/var/lib/logrotate", str(self.root / "ppp-state"))
                block = block.replace("sleep 60", "sleep 0.05")
                process = subprocess.Popen(
                    ["bash", "-c", "set -e\n" + block + "exec /usr/bin/sleep 30\n"],
                    env=self.env, start_new_session=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    deadline = time.monotonic() + 3
                    while len(self.trace.read_text().splitlines()) < 3 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertIsNone(process.poll())
                    self.assertGreaterEqual(len(self.trace.read_text().splitlines()), 3)
                finally:
                    os.killpg(process.pid, signal.SIGTERM)
                    _, errors = process.communicate(timeout=3)
                self.assertIn("Failed to rotate PPP log", errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
