# AGENTS.md

## Runtime and scope

- Linux-only stack (Ubuntu 20.04/22.04/24.04 or Debian 11/12). `install.sh` rejects other OSes, and `vpn_cli.py` imports `tty`/`termios`, so neither runs natively on Windows. Use WSL/Linux for all commands below.
- Host side: `install.sh` (install/update/uninstall) and `vpn_cli.py` (single-file CLI/TUI, watchdog, REST API, rate limits). Containers: `pptp/` and `l2tp/`, both authenticating against an external FreeRADIUS server.
- User-facing prompts, CLI strings, and `README.md` are Indonesian. Keep new user-facing text in Indonesian.

## Commands

- Fresh install: `sudo ./install.sh`.
- Update an existing install: `cd /opt/vpn-server && git pull && sudo bash install.sh`, then choose `[2] Update & Rebuild Docker Containers`. The build finishes before sessions stop, but all VPN sessions still drop.
- Run the CLI from a checkout: `python3 vpn_cli.py ...`; installed command: `vpn-cli ...`. Requires root or membership in the `docker` group (`vpn_cli.py` runs commands through `sg docker -c`).
- Tests are standalone scripts, not pytest and not wired to CI:
  - `python3 tests/test_api.py`
  - `python3 tests/test_autokick.py`
  - `python3 tests/test_forwarding.py`
  - `sudo python3 tests/test_logging.py` (needs `logrotate`; root-only cases skip otherwise)
- Tests import `vpn_cli.py`, which imports `rich` and falls back to `sudo apt-get install python3-rich`. Preinstall `python3-rich` in offline/sandboxed environments.
- After editing `vpn_cli.py`, restart the host services that keep running it: `sudo systemctl restart vpn-api.service vpn-watchdog.service`. The `vpn-cli` symlink itself picks up changes immediately.
- After editing anything copied by a `pptp/Dockerfile` or `l2tp/Dockerfile`, rebuild with installer option `[2]`. `bandwidth_limits.conf` is bind-mounted read-only, so changes apply without a rebuild (and `vpn-cli rate apply` updates existing sessions).
- No lint, typecheck, formatter, or build step is configured.
- Do not use `sudo ./install.sh` as a local validation step: it installs packages, changes sysctl/UFW/systemd, and rewrites `/opt/vpn-server`. The tests use temp dirs and stubbed commands instead.

## Architecture and invariants

- `vpn_cli.py` is the only host Python module. Tests monkeypatch its module-level functions, so keep behavior callable at module scope rather than burying it in the CLI parser.
- Compose services are `pptp-vpn`/`l2tp-vpn`, but container names `pptp-server`/`l2tp-server` are hardcoded throughout `vpn_cli.py`. Keep both naming layers consistent.
- Both containers run `network_mode: host` and `pid: host` and share `./run` at `/var/run/vpn`. Killing pppd PIDs and reading interface stats from the host depend on this; do not switch to bridge networking.
- Session state is a flat file, not a database: `run/active_ppp_users.txt` with lines `interface|username|remote_ip|timestamp|pid|protocol`. `ip-up-active` registers sessions (and kicks duplicates), `ip-down-active` removes them, and `vpn_cli.py` parses the file. A format change must update both protocol directories and the CLI together.
- The `pptp/` and `l2tp/` trees are near-duplicates (`entrypoint.sh`, `ip-up-*`, `ip-down-*`, `logrotate-ppp`, RADIUS config). Apply shared fixes to both. PPTP uses Ubuntu 22.04 + `pptpd`; L2TP uses Ubuntu 24.04 + `xl2tpd`.
- Duplicate/stuck handling has two tiers: immediate kick-on-connect in `ip-up-active` (logs `[KICK-ON-CONNECT]`), and `vpn_cli.py watchdog` every 10 seconds under `vpn-watchdog.service`. Preserve both paths.
- `install.sh` regenerates `.env`, `pptp/radiusclient.conf`, `l2tp/radiusclient.conf`, `pptp/servers`, and `l2tp/servers` from the wizard. Edit the generator, not the generated values. `.env.example` is not used to build `.env`; the wizard writes `.env` directly.
- Log rotation is 10 MiB with two archives, configured twice: `{pptp,l2tp}/logrotate-ppp` for container PPP/wtmp logs, and installer-generated `vpn-logrotate.timer` for host watchdog/API logs. Containers have no cron/systemd; each entrypoint starts a 60-second logrotate loop. New log files need explicit rotation config.
- REST API routes live in `VPNAPIHandler.do_GET/do_POST` in `vpn_cli.py` and are served by `vpn-api.service` on `0.0.0.0:6155`. Auth accepts `Authorization: Bearer`, `X-API-Key`, or a query token; `/api/health` is unauthenticated; an empty `API_KEY` aborts startup.

## Environment gotchas

- `vpn_cli.py` loads `.env` from its symlink-resolved script directory, then from `VPN_DIR/.env`, overwriting existing environment variables each time. To test alternate settings, edit the file or patch `os.environ` after import, not just `export` in the shell.
- On Windows, this repo has `core.autocrlf=true`, but container scripts must stay LF. `.gitattributes` only pins LF for `*.sh` and `logrotate-ppp`; `ip-up-active`, `ip-down-active`, `ip-up-shaping`, `ip-down-shaping`, and `Dockerfile` are not covered. Check `git ls-files --eol` before committing.
- `install.sh` is safe to `source` (it returns before the main menu), and `tests/test_logging.py` relies on sourcing its functions. Keep that guard.