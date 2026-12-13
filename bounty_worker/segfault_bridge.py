#!/usr/bin/env python3
"""
Segfault Bridge (`segfault_bridge.py`) — Isolated, Opt-In Ephemeral SSH Rootbox & SOCKS5 Engine.

Runs STRICTLY inside the isolated Fedora 44 `bounty-builder-sandbox` worker container
(as unprivileged `builder` uid=1000 under container-netns `nftables` egress firewall).
NEVER imported or executed on the host or inside the `nanobot` agent core.

Three-Layer Architecture:
  1. Layer 1 — `SegfaultSessionManager` (OpenSSH `ControlMaster`):
     - Maintains a single warmed master connection per session over Unix control socket
       (`/tmp/sf_%r@%h_%p.sock` for default session, `/tmp/sf_<sid>_%r@%h_%p.sock` for named).
     - Non-interactive bootstrap auth via `sshpass -e` (`SSHPASS` env, never CLI `-p`) with
       automatic fallback to ephemeral `0700` `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`).
     - Optional `SECRET` forwarding for `/sec` persistence via `-o SendEnv=SECRET` (never in
       CLI argv, never logged, redacted from all outputs). Default: clean disposable instance.
     - Hardened per-invocation SSH flags (`-F /dev/null`, `ForwardAgent=no`, `ForwardX11=no`,
       `IdentitiesOnly=yes`, `PubkeyAuthentication=no`, `UserKnownHostsFile=/dev/null`,
       `StrictHostKeyChecking=no`, `ServerAliveInterval=20`, `ServerAliveCountMax=3`,
       `ConnectTimeout=15`, `ExitOnForwardFailure=yes`, `ControlPersist=120`).
     - Separates master bootstrap (capturing `ephemeral_host_id` cleanly between sentinels and
       absorbing any initial segfault.net colored ASCII MOTD banner) from all `remote_exec` calls.
     - Healthcheck (`ssh -O check`), auto-reconnect on drop, idle-TTL reaper, guaranteed `teardown()`.
  2. Layer 2 — Mode A: Loopback-Only Dynamic SOCKS5 Tunnel (`start_tunnel` / `stop_tunnel` / `tunnel_status`):
     - Spawns `ssh -N -D 127.0.0.1:<free_ephemeral_port>` strictly bound to loopback (NEVER `0.0.0.0`).
     - Returns `socks5h://127.0.0.1:<port>` plus safe `proxy_fetch` / `proxy_exec` helpers with
       structured WAF/403/CAPTCHA detection (`waf_blocked: true, retryable: false`) to prevent
       infinite Tor-exit retry loops.
  3. Layer 3 — Mode B: Ephemeral Remote Exec (`remote_exec`):
     - Runs commands or bash/python scripts over the warmed ControlMaster socket with
       `-T -q -o LogLevel=ERROR -o BatchMode=yes` via stdin streaming (`bash -s`, `python3 -`)
       or auto-cleaned remote `/tmp` staging.
     - Hard timeout (`default=60s`, `cap=300s`) with `killpg`, head+tail truncation (`16–32 KB`),
       secret redaction, and structured JSON result.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

SEGFAULT_HOST = os.environ.get("SEGFAULT_SSH_HOST", "segfault.net").strip() or "segfault.net"
SEGFAULT_USER = os.environ.get("SEGFAULT_SSH_USER", "root").strip() or "root"
SEGFAULT_PORT = int(os.environ.get("SEGFAULT_SSH_PORT", "22"))
DEFAULT_PASSWORD = "segfault"

SOCKS_LOOPBACK_HOST = "127.0.0.1"
WORKERD_BLOCKED_PORT = int(os.environ.get("BOUNTY_WORKER_PORT", "18798"))

DEFAULT_CONTROL_PERSIST = 120
DEFAULT_CONNECT_TIMEOUT = 15
DEFAULT_SERVER_ALIVE_INTERVAL = 20
DEFAULT_SERVER_ALIVE_COUNT_MAX = 3
DEFAULT_IDLE_TTL_S = 300.0
DEFAULT_EXEC_TIMEOUT_S = 60.0
MAX_EXEC_TIMEOUT_S = 300.0
DEFAULT_MAX_OUTPUT_CHARS = 24576
MIN_MAX_OUTPUT_CHARS = 2048
MAX_MAX_OUTPUT_CHARS = 32768

SESSION_ID_RX = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
HOST_SENTINEL_RX = re.compile(r"___SF_HOST_START___([A-Za-z0-9._:-]{1,128})___SF_HOST_END___")

WAF_BODY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare_challenge", re.compile(r"(?i)(attention required!?\s*\|\s*cloudflare|just a moment\.\.\.|cf-chl|cdn-cgi/challenge-platform|cloudflare ray id)")),
    ("captcha_wall", re.compile(r"(?i)(g-recaptcha|hcaptcha|cf-turnstile|please complete the security check|verify you are human|are you a robot|captcha)")),
    ("waf_access_denied", re.compile(r"(?i)(access denied|request blocked|akamai reference|incapsula incident|imperva|datadome|perimeterx|aws waf|your ip.*blocked|tor exit)")),
)


def validate_session_id(session_id: str) -> str:
    clean = (session_id or "default").strip()
    if not SESSION_ID_RX.match(clean) or clean in (".", ".."):
        raise ValueError(f"Invalid segfault session_id: {session_id!r}")
    return clean


def build_control_path_template(session_id: str = "default", base_dir: str = "/tmp") -> tuple[str, Path]:
    """Return (OpenSSH ControlPath template, concrete expanded socket Path)."""
    sid = validate_session_id(session_id)
    base = Path(base_dir)
    if sid == "default":
        template = str(base / "sf_%r@%h_%p.sock")
        concrete = base / f"sf_{SEGFAULT_USER}@{SEGFAULT_HOST}_{SEGFAULT_PORT}.sock"
    else:
        template = str(base / f"sf_{sid}_%r@%h_%p.sock")
        concrete = base / f"sf_{sid}_{SEGFAULT_USER}@{SEGFAULT_HOST}_{SEGFAULT_PORT}.sock"
    return template, concrete


def truncate_output(text: str, max_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    """Preserve head + tail of noisy command output within bounded context limit."""
    limit = max(MIN_MAX_OUTPUT_CHARS, min(int(max_chars), MAX_MAX_OUTPUT_CHARS))
    raw = text or ""
    if len(raw) <= limit:
        return raw, False
    marker_budget = 96
    usable = max(256, limit - marker_budget)
    head_len = usable // 2
    tail_len = usable - head_len
    dropped = len(raw) - (head_len + tail_len)
    marker = f"\n... [TRUNCATED {dropped} CHARS] ...\n"
    return raw[:head_len] + marker + raw[-tail_len:], True


def redact_secrets(text: str, secrets_to_scrub: list[str] | tuple[str, ...]) -> str:
    """Scrub sensitive tokens/secrets so they never leak into output, logs, or working_memory."""
    out = text or ""
    for secret in secrets_to_scrub:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    return out


def classify_waf_or_captcha(
    http_status: int | None = None,
    body: str = "",
    headers: dict[str, str] | None = None,
    stderr: str = "",
) -> dict[str, Any]:
    """Detect Tor-exit WAF blocks, HTTP 403/429 bans, and CAPTCHA walls."""
    signals: list[str] = []
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if hdrs.get("cf-mitigated", "").lower() == "challenge":
        signals.append("header:cf-mitigated=challenge")
    if "cloudflare" in hdrs.get("server", "").lower() and http_status in (403, 429, 503):
        signals.append(f"header:server=cloudflare+http_{http_status}")

    combined = f"{body or ''}\n{stderr or ''}"
    for label, rx in WAF_BODY_PATTERNS:
        if rx.search(combined):
            signals.append(label)

    if http_status in (403, 429):
        signals.append(f"http_status:{http_status}")
    elif http_status == 503 and signals:
        signals.append("http_status:503_waf")

    # Also detect raw curl/tool HTTP 403/429 messages when http_status wasn't parsed separately
    if http_status is None:
        if re.search(r"(?i)(the requested url returned error:\s*(403|429)\b|HTTP/\d(?:\.\d)?\s+(403|429)\b)", combined):
            signals.append("stderr:http_403_or_429")

    blocked = bool(signals)
    if not blocked:
        return {"waf_blocked": False, "retryable": True, "matched_signals": []}

    return {
        "waf_blocked": True,
        "error_code": "WAF_OR_CAPTCHA_BLOCKED",
        "retryable": False,
        "http_status": http_status,
        "matched_signals": sorted(set(signals)),
        "reason": "Target returned WAF block, HTTP 403/429, or CAPTCHA (common on segfault.net Tor exits).",
        "recommendation": "Stop retrying via segfault.net tunnel; do not loop.",
    }


def validate_public_http_url(url: str) -> str:
    """Validate public http(s) URL and block SSRF into loopback/RFC1918/Tailscale/internal hosts."""
    clean = (url or "").strip()
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http:// or https:// public URLs are allowed")
    host = parsed.hostname.lower()
    if host in ("localhost", "host.docker.internal") or host.endswith((".local", ".internal")):
        raise ValueError(f"Blocked internal host: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_non_public_ip(ip_obj):
            raise ValueError(f"Blocked non-public IP literal: {ip_obj}")
    except ValueError as exc:
        if "Blocked non-public IP" in str(exc):
            raise
    return clean


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("100.64.0.0/10"))
    )


def allocate_ephemeral_loopback_port() -> int:
    """Allocate a free ephemeral TCP port bound strictly to 127.0.0.1."""
    for _ in range(16):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((SOCKS_LOOPBACK_HOST, 0))
            port = int(sock.getsockname()[1])
        if port != WORKERD_BLOCKED_PORT:
            return port
    raise RuntimeError("Unable to allocate free ephemeral loopback port")


def build_hardened_ssh_options(
    control_path: str,
    *,
    is_master: bool = False,
    control_persist: int = DEFAULT_CONTROL_PERSIST,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    server_alive_interval: int = DEFAULT_SERVER_ALIVE_INTERVAL,
    server_alive_count_max: int = DEFAULT_SERVER_ALIVE_COUNT_MAX,
    send_secret_env: bool = False,
) -> list[str]:
    """Build strict per-invocation OpenSSH arguments without touching any global ssh config."""
    opts: list[str] = [
        "-F", "/dev/null",
        "-p", str(SEGFAULT_PORT),
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ForwardX11Trusted=no",
        "-o", "IdentitiesOnly=yes",
        "-o", "PubkeyAuthentication=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "StrictHostKeyChecking=no",
        "-o", "CheckHostIP=no",
        "-o", f"ServerAliveInterval={int(server_alive_interval)}",
        "-o", f"ServerAliveCountMax={int(server_alive_count_max)}",
        "-o", f"ConnectTimeout={int(connect_timeout)}",
        "-o", "ExitOnForwardFailure=yes",
        "-o", f"ControlPath={control_path}",
    ]
    if is_master:
        opts.extend([
            "-o", "ControlMaster=auto",
            "-o", f"ControlPersist={int(control_persist)}",
            "-o", "BatchMode=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1",
        ])
        if send_secret_env:
            opts.extend(["-o", "SendEnv=SECRET"])
    else:
        opts.extend([
            "-o", "ControlMaster=no",
            "-o", "BatchMode=yes",
        ])
    return opts


@dataclass
class SessionState:
    session_id: str
    control_path_template: str
    socket_path: Path
    ephemeral_host_id: str = ""
    created_monotonic: float = 0.0
    last_used_monotonic: float = 0.0
    tunnel_proc: subprocess.Popen[str] | None = None
    tunnel_port: int | None = None
    persist_secret_used: bool = False


class SegfaultSessionManager:
    """
    3-Layer Manager for ephemeral `ssh root@segfault.net` sessions,
    loopback-only SOCKS5 tunnels, and remote PoC/script execution.
    """

    def __init__(
        self,
        *,
        control_dir: str = "/tmp",
        control_persist: int = DEFAULT_CONTROL_PERSIST,
        idle_ttl_s: float = DEFAULT_IDLE_TTL_S,
        run_as_uid: int | None = None,
        run_as_gid: int | None = None,
        env_factory: Callable[[dict[str, str] | None], dict[str, str]] | None = None,
        preexec_fn: Callable[[], None] | None = None,
        extra_redact_secrets: list[str] | None = None,
        start_reaper: bool = True,
    ) -> None:
        self.control_dir = control_dir
        self.control_persist = int(control_persist)
        self.idle_ttl_s = float(idle_ttl_s)
        self._can_drop_priv = os.geteuid() == 0 and run_as_uid is not None and run_as_gid is not None
        self.run_as_uid = run_as_uid if self._can_drop_priv else None
        self.run_as_gid = run_as_gid if self._can_drop_priv else None
        self._env_factory = env_factory
        self._preexec_fn = preexec_fn if self._can_drop_priv else None
        self._extra_redact_secrets = [s for s in (extra_redact_secrets or []) if s]
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionState] = {}
        self._active_pids: set[int] = set()
        self._reaper_stop = threading.Event()
        self._reaper_thread: threading.Thread | None = None
        if start_reaper:
            self._start_reaper_thread()

    def _start_reaper_thread(self) -> None:
        t = threading.Thread(target=self._reaper_loop, name="segfault-idle-reaper", daemon=True)
        t.start()
        self._reaper_thread = t

    def _reaper_loop(self) -> None:
        while not self._reaper_stop.wait(30.0):
            try:
                self.reap_idle_sessions()
                self._reap_orphan_ssh_zombies()
            except Exception:
                pass

    def _reap_orphan_ssh_zombies(self) -> int:
        """When running under PID 1 (workerd), reap reparented exited ssh ControlMaster zombies safely."""
        if os.getpid() != 1:
            return 0
        reaped = 0
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return 0
        with self._lock:
            protected = set(self._active_pids)
            for st in self._sessions.values():
                if st.tunnel_proc is not None and st.tunnel_proc.pid:
                    protected.add(st.tunnel_proc.pid)
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid <= 1 or pid in protected:
                continue
            try:
                stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
                rparen = stat_txt.rfind(")")
                if rparen <= 0:
                    continue
                comm = stat_txt[stat_txt.find("(") + 1 : rparen]
                fields = stat_txt[rparen + 2 :].split()
                if len(fields) >= 2 and fields[0] == "Z" and fields[1] == "1" and comm in ("ssh", "sshpass"):
                    wpid, _ = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        reaped += 1
            except OSError:
                continue
        return reaped

    def reap_idle_sessions(self, now_monotonic: float | None = None) -> list[str]:
        now = time.monotonic() if now_monotonic is None else now_monotonic
        expired: list[str] = []
        with self._lock:
            for sid, st in list(self._sessions.items()):
                if st.last_used_monotonic and (now - st.last_used_monotonic) > self.idle_ttl_s:
                    expired.append(sid)
        for sid in expired:
            self.teardown(sid)
        return expired

    def _target(self) -> str:
        return f"{SEGFAULT_USER}@{SEGFAULT_HOST}"

    def _build_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        if self._env_factory is not None:
            env = dict(self._env_factory(None))
        else:
            env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            }
        if extra:
            for k, v in extra.items():
                env[k] = str(v)
        return env

    def _popen_kwargs(self, env: dict[str, str]) -> dict[str, Any]:
        kw: dict[str, Any] = {
            "env": env,
            "shell": False,
            "text": True,
            "errors": "replace",
            "start_new_session": True,
        }
        if self._can_drop_priv:
            kw["user"] = self.run_as_uid
            kw["group"] = self.run_as_gid
            if self._preexec_fn is not None:
                kw["preexec_fn"] = self._preexec_fn
        return kw

    def _get_or_create_state(self, session_id: str) -> SessionState:
        sid = validate_session_id(session_id)
        with self._lock:
            st = self._sessions.get(sid)
            if st is None:
                tpl, sock = build_control_path_template(sid, base_dir=self.control_dir)
                st = SessionState(
                    session_id=sid,
                    control_path_template=tpl,
                    socket_path=sock,
                    created_monotonic=time.monotonic(),
                    last_used_monotonic=time.monotonic(),
                )
                self._sessions[sid] = st
            return st

    def _kill_process_group(self, proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    return
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
        except Exception:
            pass

    def _run_subprocess(
        self,
        argv: list[str],
        *,
        env: dict[str, str],
        timeout_s: float,
        stdin_data: str | None = None,
    ) -> tuple[int, str, str, bool]:
        """Run a subprocess strictly with argv list (shell=False) and killpg timeout."""
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **self._popen_kwargs(env),
        )
        with self._lock:
            if proc.pid:
                self._active_pids.add(proc.pid)
        timed_out = False
        try:
            try:
                out, err = proc.communicate(input=stdin_data, timeout=max(1.0, float(timeout_s)))
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_process_group(proc)
                try:
                    out, err = proc.communicate(timeout=2.0)
                except Exception:
                    out, err = "", ""
            rc = -9 if timed_out else (proc.returncode if proc.returncode is not None else -1)
            return rc, out or "", err or "", timed_out
        finally:
            with self._lock:
                self._active_pids.discard(proc.pid)

    def _prepare_auth(
        self,
        password: str,
        secret: str | None,
    ) -> tuple[list[str], dict[str, str], Path | None]:
        """
        Prepare non-interactive SSH auth without exposing password or SECRET in CLI argv.
        Prefers `sshpass -e` (`SSHPASS` env); falls back to ephemeral `0700` `SSH_ASKPASS`.
        """
        extra_env: dict[str, str] = {}
        if secret:
            extra_env["SECRET"] = secret

        sshpass_bin = shutil.which("sshpass")
        if sshpass_bin:
            extra_env["SSHPASS"] = password
            return [sshpass_bin, "-e"], extra_env, None

        # Ephemeral 0700 SSH_ASKPASS fallback (password stays in env, never written to file)
        ask_dir = Path(tempfile.mkdtemp(prefix="sf_ask_", dir=self.control_dir))
        os.chmod(ask_dir, 0o700)
        ask_script = ask_dir / "askpass.sh"
        fd = os.open(
            str(ask_script),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o700,
        )
        try:
            os.write(fd, b"#!/bin/sh\nprintf '%s\\n' \"$SF_ASKPASS_PW\"\n")
        finally:
            os.close(fd)
        if self._can_drop_priv and self.run_as_uid is not None and self.run_as_gid is not None:
            os.chown(ask_dir, self.run_as_uid, self.run_as_gid)
            os.chown(ask_script, self.run_as_uid, self.run_as_gid)
        extra_env.update({
            "SF_ASKPASS_PW": password,
            "SSH_ASKPASS": str(ask_script),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": "none:0",
        })
        return [], extra_env, ask_dir

    # ── Layer 1: ControlMaster Lifecycle ──────────────────────────────────────

    def is_alive(self, session_id: str = "default") -> bool:
        """Healthcheck warmed ControlMaster via `ssh -O check`."""
        st = self._get_or_create_state(session_id)
        if not st.socket_path.exists():
            return False
        argv = [
            "ssh",
            "-F", "/dev/null",
            "-q",
            "-o", "LogLevel=ERROR",
            "-o", f"ControlPath={st.control_path_template}",
            "-O", "check",
            self._target(),
        ]
        rc, _, _, timed_out = self._run_subprocess(argv, env=self._build_env(), timeout_s=8.0)
        return (not timed_out) and rc == 0

    def ensure_master(
        self,
        session_id: str = "default",
        *,
        persist_secret: bool = False,
        secret: str | None = None,
        force_reconnect: bool = False,
        connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    ) -> dict[str, Any]:
        """
        Ensure a live, warmed ControlMaster socket exists.
        Runs bootstrap command (`hostname`) separately from `remote_exec` so initial
        segfault.net container startup + colored ASCII MOTD banner are absorbed here.
        """
        st = self._get_or_create_state(session_id)
        with self._lock:
            if not force_reconnect and self.is_alive(st.session_id):
                st.last_used_monotonic = time.monotonic()
                return {
                    "ok": True,
                    "reused": True,
                    "session_id": st.session_id,
                    "ephemeral_host_id": st.ephemeral_host_id,
                    "control_socket": str(st.socket_path),
                }

            # Clean stale socket before fresh bootstrap
            self._unlink_socket(st.socket_path)

            resolved_secret = ""
            if persist_secret:
                resolved_secret = (secret or os.environ.get("SEGFAULT_SECRET", "")).strip()

            prefix_argv, auth_env, ask_dir = self._prepare_auth(
                DEFAULT_PASSWORD,
                resolved_secret or None,
            )
            ssh_opts = build_hardened_ssh_options(
                st.control_path_template,
                is_master=True,
                control_persist=self.control_persist,
                connect_timeout=connect_timeout,
                send_secret_env=bool(resolved_secret),
            )
            bootstrap_cmd = "printf '___SF_HOST_START___%s___SF_HOST_END___\\n' \"$(hostname 2>/dev/null || uname -n)\""
            argv = [
                *prefix_argv,
                "ssh",
                *ssh_opts,
                "-T",
                "-q",
                "-o", "LogLevel=ERROR",
                self._target(),
                bootstrap_cmd,
            ]
            t0 = time.monotonic()
            try:
                rc, out, err, timed_out = self._run_subprocess(
                    argv,
                    env=self._build_env(auth_env),
                    timeout_s=float(connect_timeout) + 20.0,
                )
            finally:
                if ask_dir is not None:
                    shutil.rmtree(ask_dir, ignore_errors=True)

            elapsed_ms = int((time.monotonic() - t0) * 1000)
            scrub_list = self._collect_scrub_list(resolved_secret)
            clean_out = redact_secrets(out, scrub_list)
            clean_err = redact_secrets(err, scrub_list)

            if timed_out or rc != 0:
                self._unlink_socket(st.socket_path)
                return {
                    "ok": False,
                    "session_id": st.session_id,
                    "exit_code": rc,
                    "timed_out": timed_out,
                    "duration_ms": elapsed_ms,
                    "error": truncate_output(clean_err or clean_out or "ControlMaster bootstrap failed", 4096)[0],
                }

            match = HOST_SENTINEL_RX.search(clean_out)
            st.ephemeral_host_id = match.group(1) if match else ""
            st.last_used_monotonic = time.monotonic()
            st.persist_secret_used = bool(resolved_secret)
            return {
                "ok": True,
                "reused": False,
                "session_id": st.session_id,
                "ephemeral_host_id": st.ephemeral_host_id,
                "control_socket": str(st.socket_path),
                "duration_ms": elapsed_ms,
            }

    def _unlink_socket(self, sock_path: Path) -> None:
        try:
            if sock_path.is_symlink() or sock_path.exists():
                sock_path.unlink()
        except OSError:
            pass

    def _collect_scrub_list(self, active_secret: str = "") -> list[str]:
        items = list(self._extra_redact_secrets)
        if active_secret:
            items.append(active_secret)
        env_sec = os.environ.get("SEGFAULT_SECRET", "").strip()
        if env_sec:
            items.append(env_sec)
        return items

    # ── Layer 2: Mode A — Loopback-Only Dynamic SOCKS5 Tunnel ─────────────────

    def start_tunnel(
        self,
        session_id: str = "default",
        *,
        bind_host: str = SOCKS_LOOPBACK_HOST,
        persist_secret: bool = False,
        secret: str | None = None,
    ) -> dict[str, Any]:
        """Start `ssh -N -D 127.0.0.1:<free_ephemeral_port>` strictly on worker loopback."""
        if bind_host != SOCKS_LOOPBACK_HOST:
            raise ValueError(f"Refusing non-loopback SOCKS5 bind host {bind_host!r}; only 127.0.0.1 is allowed")

        st = self._get_or_create_state(session_id)
        with self._lock:
            # Reuse active tunnel if both process and master are healthy
            if (
                st.tunnel_proc is not None
                and st.tunnel_proc.poll() is None
                and st.tunnel_port is not None
                and self.is_alive(st.session_id)
                and self._probe_local_tcp(st.tunnel_port, timeout_s=0.4)
            ):
                st.last_used_monotonic = time.monotonic()
                return {
                    "ok": True,
                    "reused": True,
                    "session_id": st.session_id,
                    "host": SOCKS_LOOPBACK_HOST,
                    "port": st.tunnel_port,
                    "proxy_url": f"socks5h://{SOCKS_LOOPBACK_HOST}:{st.tunnel_port}",
                    "pid": st.tunnel_proc.pid,
                    "ephemeral_host_id": st.ephemeral_host_id,
                }

            # Clean dead tunnel process if any
            if st.tunnel_proc is not None:
                self._kill_process_group(st.tunnel_proc)
                st.tunnel_proc = None
                st.tunnel_port = None

            master = self.ensure_master(
                st.session_id,
                persist_secret=persist_secret,
                secret=secret,
            )
            if not master.get("ok"):
                return {
                    "ok": False,
                    "session_id": st.session_id,
                    "error": master.get("error", "Failed to establish ControlMaster"),
                }

            port = allocate_ephemeral_loopback_port()
            ssh_opts = build_hardened_ssh_options(
                st.control_path_template,
                is_master=False,
            )
            argv = [
                "ssh",
                *ssh_opts,
                "-N",
                "-T",
                "-q",
                "-o", "LogLevel=ERROR",
                "-D", f"{SOCKS_LOOPBACK_HOST}:{port}",
                self._target(),
            ]
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                **self._popen_kwargs(self._build_env()),
            )

            ready = False
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if self._probe_local_tcp(port, timeout_s=0.2):
                    ready = True
                    break
                time.sleep(0.1)

            if not ready:
                self._kill_process_group(proc)
                err_txt = ""
                try:
                    _, err_txt = proc.communicate(timeout=1.5)
                except Exception:
                    pass
                return {
                    "ok": False,
                    "session_id": st.session_id,
                    "error": redact_secrets(err_txt.strip() or f"SOCKS5 listener did not bind on 127.0.0.1:{port}", self._collect_scrub_list()),
                }

            st.tunnel_proc = proc
            st.tunnel_port = port
            st.last_used_monotonic = time.monotonic()
            return {
                "ok": True,
                "reused": False,
                "session_id": st.session_id,
                "host": SOCKS_LOOPBACK_HOST,
                "port": port,
                "proxy_url": f"socks5h://{SOCKS_LOOPBACK_HOST}:{port}",
                "pid": proc.pid,
                "ephemeral_host_id": st.ephemeral_host_id,
            }

    def _probe_local_tcp(self, port: int, timeout_s: float = 0.25) -> bool:
        try:
            with socket.create_connection((SOCKS_LOOPBACK_HOST, int(port)), timeout=timeout_s):
                return True
        except OSError:
            return False

    def stop_tunnel(self, session_id: str = "default") -> dict[str, Any]:
        sid = validate_session_id(session_id)
        with self._lock:
            st = self._sessions.get(sid)
            if st is None or st.tunnel_proc is None:
                return {"ok": True, "session_id": sid, "stopped": False}
            prev_port = st.tunnel_port
            self._kill_process_group(st.tunnel_proc)
            st.tunnel_proc = None
            st.tunnel_port = None
            st.last_used_monotonic = time.monotonic()
            return {"ok": True, "session_id": sid, "stopped": True, "port": prev_port}

    def tunnel_status(self, session_id: str | None = None) -> dict[str, Any]:
        self.reap_idle_sessions()
        with self._lock:
            if session_id is not None:
                sid = validate_session_id(session_id)
                st = self._sessions.get(sid)
                if st is None:
                    return {
                        "ok": True,
                        "session_id": sid,
                        "master_alive": False,
                        "tunnel_active": False,
                        "proxy_url": None,
                        "ephemeral_host_id": "",
                    }
                return self._format_session_status(st)

            sessions_out = {sid: self._format_session_status(st) for sid, st in sorted(self._sessions.items())}
            return {
                "ok": True,
                "active_sessions": len(sessions_out),
                "ssh_available": bool(shutil.which("ssh")),
                "sshpass_available": bool(shutil.which("sshpass")),
                "sessions": sessions_out,
            }

    def _format_session_status(self, st: SessionState) -> dict[str, Any]:
        master_alive = self.is_alive(st.session_id)
        tunnel_alive = bool(
            st.tunnel_proc is not None
            and st.tunnel_proc.poll() is None
            and st.tunnel_port is not None
        )
        return {
            "ok": True,
            "session_id": st.session_id,
            "master_alive": master_alive,
            "tunnel_active": tunnel_alive,
            "host": SOCKS_LOOPBACK_HOST if tunnel_alive else None,
            "port": st.tunnel_port if tunnel_alive else None,
            "proxy_url": f"socks5h://{SOCKS_LOOPBACK_HOST}:{st.tunnel_port}" if tunnel_alive else None,
            "ephemeral_host_id": st.ephemeral_host_id,
            "idle_seconds": round(max(0.0, time.monotonic() - st.last_used_monotonic), 1),
        }

    def proxy_fetch(
        self,
        url: str,
        *,
        session_id: str = "default",
        method: str = "GET",
        timeout_s: float = 30.0,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        auto_start_tunnel: bool = True,
    ) -> dict[str, Any]:
        """Fetch a public HTTP(S) target through the worker's loopback SOCKS5 tunnel with WAF/403 guard."""
        safe_url = validate_public_http_url(url)
        clean_method = (method or "GET").upper().strip()
        if clean_method not in ("GET", "HEAD", "OPTIONS"):
            raise ValueError(f"Unsupported proxy_fetch HTTP method: {clean_method!r}")

        status = self.tunnel_status(session_id)
        proxy_url = status.get("proxy_url")
        if not proxy_url:
            if not auto_start_tunnel:
                return {"ok": False, "error_code": "TUNNEL_NOT_RUNNING", "error": "SOCKS5 tunnel is not running"}
            started = self.start_tunnel(session_id)
            if not started.get("ok"):
                return started
            proxy_url = started["proxy_url"]

        marker = f"__SF_STATUS_{secrets.token_hex(4)}__"
        argv = [
            "curl",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs", "5",
            "--max-time", str(int(max(3.0, min(timeout_s, 120.0)))),
            "--max-filesize", "2097152",
            "--request", clean_method,
            "--proxy", proxy_url,
            "-w", f"\n{marker}%{{http_code}}",
            safe_url,
        ]
        proxy_env = {
            "ALL_PROXY": proxy_url,
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "NO_PROXY": "127.0.0.1,localhost",
        }
        t0 = time.monotonic()
        rc, out, err, timed_out = self._run_subprocess(
            argv,
            env=self._build_env(proxy_env),
            timeout_s=max(5.0, min(timeout_s, 120.0)) + 5.0,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        http_status: int | None = None
        body = out
        if marker in out:
            body, code_part = out.rsplit(marker, 1)
            code_digits = code_part.strip()[:3]
            if code_digits.isdigit():
                http_status = int(code_digits)

        waf = classify_waf_or_captcha(http_status=http_status, body=body, stderr=err)
        trunc_body, trunc_b = truncate_output(redact_secrets(body, self._collect_scrub_list()), max_output_chars)
        trunc_err, trunc_e = truncate_output(redact_secrets(err, self._collect_scrub_list()), max_output_chars)
        st = self._get_or_create_state(session_id)
        st.last_used_monotonic = time.monotonic()

        if waf["waf_blocked"]:
            return {
                "ok": False,
                "exit_code": rc,
                "http_status": http_status,
                "proxy_url": proxy_url,
                "duration_ms": elapsed_ms,
                "stdout": trunc_body,
                "stderr": trunc_err,
                "truncated": trunc_b or trunc_e,
                **waf,
            }

        return {
            "ok": (not timed_out) and rc == 0 and (http_status is None or http_status < 400),
            "exit_code": rc,
            "http_status": http_status,
            "timed_out": timed_out,
            "waf_blocked": False,
            "proxy_url": proxy_url,
            "duration_ms": elapsed_ms,
            "stdout": trunc_body,
            "stderr": trunc_err,
            "truncated": trunc_b or trunc_e,
        }

    def proxy_exec(
        self,
        argv: list[str],
        *,
        session_id: str = "default",
        timeout_s: float = DEFAULT_EXEC_TIMEOUT_S,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        auto_start_tunnel: bool = True,
    ) -> dict[str, Any]:
        """Run a worker-local argv command (shell=False) with ALL_PROXY/HTTP_PROXY/HTTPS_PROXY set to the loopback SOCKS5 tunnel."""
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
            raise ValueError("proxy_exec requires a non-empty list[str] argv (shell=False)")
        status = self.tunnel_status(session_id)
        proxy_url = status.get("proxy_url")
        if not proxy_url:
            if not auto_start_tunnel:
                return {"ok": False, "error_code": "TUNNEL_NOT_RUNNING", "error": "SOCKS5 tunnel is not running"}
            started = self.start_tunnel(session_id)
            if not started.get("ok"):
                return started
            proxy_url = started["proxy_url"]

        proxy_env = {
            "ALL_PROXY": proxy_url,
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "NO_PROXY": "127.0.0.1,localhost",
        }
        bounded_timeout = max(1.0, min(float(timeout_s), MAX_EXEC_TIMEOUT_S))
        t0 = time.monotonic()
        rc, out, err, timed_out = self._run_subprocess(
            argv,
            env=self._build_env(proxy_env),
            timeout_s=bounded_timeout,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        scrub = self._collect_scrub_list()
        clean_out = redact_secrets(out, scrub)
        clean_err = redact_secrets(err, scrub)
        waf = classify_waf_or_captcha(http_status=None, body=clean_out, stderr=clean_err)
        trunc_out, to_flag = truncate_output(clean_out, max_output_chars)
        trunc_err, te_flag = truncate_output(clean_err, max_output_chars)
        st = self._get_or_create_state(session_id)
        st.last_used_monotonic = time.monotonic()
        if waf["waf_blocked"]:
            return {
                "ok": False,
                "exit_code": rc,
                "timed_out": timed_out,
                "proxy_url": proxy_url,
                "duration_ms": elapsed_ms,
                "stdout": trunc_out,
                "stderr": trunc_err,
                "truncated": to_flag or te_flag,
                **waf,
            }
        return {
            "ok": (not timed_out) and rc == 0,
            "exit_code": rc,
            "timed_out": timed_out,
            "waf_blocked": False,
            "proxy_url": proxy_url,
            "duration_ms": elapsed_ms,
            "stdout": trunc_out,
            "stderr": trunc_err,
            "truncated": to_flag or te_flag,
        }

    # ── Layer 3: Mode B — Ephemeral Remote Exec ───────────────────────────────

    def remote_exec(
        self,
        *,
        command: str | None = None,
        script: str | None = None,
        interpreter: str = "bash",
        stage_remote_tmp: bool = False,
        timeout_s: float = DEFAULT_EXEC_TIMEOUT_S,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        session_id: str = "default",
        persist_secret: bool = False,
        secret: str | None = None,
    ) -> dict[str, Any]:
        """
        Execute a command, bash script, or python3 PoC inside the ephemeral segfault.net
        instance over the warmed ControlMaster socket (`-T -q -o LogLevel=ERROR`).
        """
        payload = script if script is not None else (command or "")
        if not payload.strip():
            raise ValueError("Either 'command' or 'script' must be non-empty")

        interp = (interpreter or "bash").strip().lower()
        if interp not in ("bash", "sh", "python3"):
            raise ValueError(f"Unsupported interpreter {interp!r}; choose bash, sh, or python3")

        bounded_timeout = max(1.0, min(float(timeout_s), MAX_EXEC_TIMEOUT_S))
        master = self.ensure_master(
            session_id,
            persist_secret=persist_secret,
            secret=secret,
        )
        if not master.get("ok"):
            return {
                "ok": False,
                "exit_code": int(master.get("exit_code") or -1),
                "stdout": "",
                "stderr": str(master.get("error") or "Master bootstrap failed"),
                "duration_ms": int(master.get("duration_ms") or 0),
                "ephemeral_host_id": "",
                "truncated": False,
                "timed_out": bool(master.get("timed_out")),
            }

        st = self._get_or_create_state(session_id)
        remote_cmd, stdin_data, mode_label = self._build_remote_exec_payload(
            payload=payload,
            interpreter=interp,
            stage_remote_tmp=stage_remote_tmp,
        )

        scrub_list = self._collect_scrub_list(secret or "")
        t0 = time.monotonic()
        rc, out, err, timed_out = self._exec_over_warm_socket(st, remote_cmd, stdin_data, bounded_timeout)

        # Auto-reconnect once if the ephemeral ControlMaster dropped mid-flight
        if not timed_out and rc == 255 and self._looks_like_transport_drop(err):
            reconnected = self.ensure_master(
                session_id,
                persist_secret=persist_secret,
                secret=secret,
                force_reconnect=True,
            )
            if reconnected.get("ok"):
                rc, out, err, timed_out = self._exec_over_warm_socket(st, remote_cmd, stdin_data, bounded_timeout)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        st.last_used_monotonic = time.monotonic()

        clean_out = redact_secrets(out, scrub_list)
        clean_err = redact_secrets(err, scrub_list)
        trunc_out, was_trunc_out = truncate_output(clean_out, max_output_chars)
        trunc_err, was_trunc_err = truncate_output(clean_err, max_output_chars)

        return {
            "ok": (not timed_out) and rc == 0,
            "exit_code": rc,
            "stdout": trunc_out,
            "stderr": trunc_err,
            "duration_ms": elapsed_ms,
            "ephemeral_host_id": st.ephemeral_host_id,
            "truncated": was_trunc_out or was_trunc_err,
            "timed_out": timed_out,
            "session_id": st.session_id,
            "mode": mode_label,
        }

    def _build_remote_exec_payload(
        self,
        *,
        payload: str,
        interpreter: str,
        stage_remote_tmp: bool,
    ) -> tuple[str, str, str]:
        if stage_remote_tmp:
            ext = "py" if interpreter == "python3" else "sh"
            tag = secrets.token_hex(6)
            remote_path = f"/tmp/sf_run_{tag}.{ext}"
            runner = "python3" if interpreter == "python3" else interpreter
            remote_cmd = (
                f"cat > {remote_path} && chmod 700 {remote_path}; "
                f"rc=$?; if [ $rc -eq 0 ]; then {runner} {remote_path}; rc=$?; fi; "
                f"rm -f {remote_path}; exit $rc"
            )
            return remote_cmd, payload, f"tmp:{interpreter}"

        if interpreter == "python3":
            return "python3 -", payload, "stdin:python3"
        return f"{interpreter} -s", payload, f"stdin:{interpreter}"

    def _exec_over_warm_socket(
        self,
        st: SessionState,
        remote_cmd: str,
        stdin_data: str,
        timeout_s: float,
    ) -> tuple[int, str, str, bool]:
        ssh_opts = build_hardened_ssh_options(
            st.control_path_template,
            is_master=False,
        )
        argv = [
            "ssh",
            *ssh_opts,
            "-T",
            "-q",
            "-o", "LogLevel=ERROR",
            self._target(),
            remote_cmd,
        ]
        return self._run_subprocess(
            argv,
            env=self._build_env(),
            timeout_s=timeout_s,
            stdin_data=stdin_data,
        )

    def _looks_like_transport_drop(self, stderr: str) -> bool:
        low = (stderr or "").lower()
        return any(
            sig in low
            for sig in (
                "control socket",
                "mux_client",
                "broken pipe",
                "connection closed",
                "connection reset",
                "not listening",
                "no such file",
            )
        )

    # ── Guaranteed Teardown ───────────────────────────────────────────────────

    def teardown(self, session_id: str = "default") -> dict[str, Any]:
        """Cleanly close SOCKS5 tunnel, issue `ssh -O exit`, and remove Unix control socket."""
        sid = validate_session_id(session_id)
        with self._lock:
            st = self._sessions.pop(sid, None)
            if st is None:
                tpl, sock = build_control_path_template(sid, base_dir=self.control_dir)
            else:
                tpl, sock = st.control_path_template, st.socket_path
                if st.tunnel_proc is not None:
                    self._kill_process_group(st.tunnel_proc)
                    st.tunnel_proc = None
                    st.tunnel_port = None

            exit_rc = 0
            if sock.exists():
                argv = [
                    "ssh",
                    "-F", "/dev/null",
                    "-q",
                    "-o", "LogLevel=ERROR",
                    "-o", f"ControlPath={tpl}",
                    "-O", "exit",
                    self._target(),
                ]
                exit_rc, _, _, _ = self._run_subprocess(argv, env=self._build_env(), timeout_s=8.0)

            self._unlink_socket(sock)
            self._reap_orphan_ssh_zombies()
            return {
                "ok": True,
                "session_id": sid,
                "master_exit_rc": exit_rc,
                "socket_removed": not sock.exists(),
            }

    def teardown_all(self) -> dict[str, Any]:
        """Teardown all active sessions (called on worker SIGTERM or explicit cleanup)."""
        self._reaper_stop.set()
        with self._lock:
            sids = list(self._sessions.keys())
        results = [self.teardown(sid) for sid in sids]
        return {"ok": True, "torn_down": len(results), "sessions": results}
