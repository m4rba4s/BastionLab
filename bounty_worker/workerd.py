#!/usr/bin/env python3
"""
Aegis-Worker (`workerd.py`) — Hardened Isolated Polyglot Build, Test & Bounty Sandbox Bridge (:18798).

Security & Privilege Architecture:
  - `workerd.py` runs as PID 1 (UID 0, `read_only` rootfs) and installs a strict container-netns `nftables`
    egress policy blocking UID 1000 (`builder`) from ALL RFC1918 LAN (`192.168.0.0/16`, `10.0.0.0/8`),
    Docker bridge/host gateways (`172.16.0.0/12`, incl. host `:18795` & `:22`), Tailscale (`100.64.0.0/10`),
    link-local (`169.254.0.0/16`), IPv6 ULA/link-local, and local `workerd` (`127.0.0.0/8:18798`), while
    allowing public Internet (`github.com`, `crates.io`, `pypi.org`) and local unit-test loopback servers.
  - Holds `BOUNTY_WORKER_TOKEN` exclusively in PID 1 memory (`/proc/1/environ` is `0400 root:root`).
  - Every `clone` / `exec` / `diff` drops privileges to `builder` (`UID=1000, GID=1000`, `CapEff=0`) with
    scrubbed env, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=256MB`, `start_new_session=True`, and `killpg` timeout.
  - TOCTOU symlink-safe file I/O (`O_NOFOLLOW` + intermediate symlink rejection + `S_ISREG` checks).
  - Native PID 1 `SIGTERM` handler for instant `<0.2s` clean shutdowns.
"""
from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import re
import resource
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

HOST = "0.0.0.0"
PORT = int(os.environ.get("BOUNTY_WORKER_PORT", "18798"))
AUTH_TOKEN = os.environ.pop("BOUNTY_WORKER_TOKEN", "").strip()

BUILDER_UID = 1000
BUILDER_GID = 1000

WORK_ROOT = Path("/work")
REPOS_DIR = WORK_ROOT / "repos"
CACHE_DIR = WORK_ROOT / "cache"
HOME_DIR = WORK_ROOT / "home"
EXCHANGE_DIR = WORK_ROOT / "exchange"

WS_ID_RX = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
POISON_BUILD_FILES = ("build.rs", "setup.py", "pyproject.toml", "Makefile", "CMakeLists.txt", "package.json")
POISON_PATTERNS = re.compile(
    r"(curl\s+-|wget\s+http|urllib\.request\.urlopen|socket\.connect|base64\.b64decode\s*\(|"
    r"subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|eval\s*\(\s*compile|"
    r"rustc-wrapper|preinstall|postinstall.*(?:curl|wget|bash|sh\s+-c|nc\s+))",
    re.IGNORECASE,
)

_EXEC_SEMAPHORE = threading.Semaphore(4)
_TOOLCHAIN_CACHE: dict[str, str] | None = None
_FIREWALL_STATUS = "INIT"
_SERVER: ThreadingHTTPServer | None = None
_SEGFAULT_MANAGER: Any = None
_SEGFAULT_LOCK = threading.Lock()


def _get_segfault_manager() -> Any:
    global _SEGFAULT_MANAGER
    if _SEGFAULT_MANAGER is None:
        with _SEGFAULT_LOCK:
            if _SEGFAULT_MANAGER is None:
                import segfault_bridge

                _SEGFAULT_MANAGER = segfault_bridge.SegfaultSessionManager(
                    run_as_uid=BUILDER_UID,
                    run_as_gid=BUILDER_GID,
                    env_factory=_builder_env,
                    preexec_fn=_apply_builder_rlimits,
                    extra_redact_secrets=[AUTH_TOKEN] if AUTH_TOKEN else [],
                )
    return _SEGFAULT_MANAGER

NFT_RULESET = f"""
table inet worker_guard {{
    chain output {{
        type filter hook output priority 0; policy accept;
        # Allow PID 1 daemon (uid 0) replies over botz-worker-ipc; restrict builder (uid {BUILDER_UID}) strictly!
        meta skuid != {BUILDER_UID} accept

        # Allow Docker embedded DNS resolver (127.0.0.11:53)
        ip daddr 127.0.0.11 udp dport 53 accept
        ip daddr 127.0.0.11 tcp dport 53 accept

        # Block builder from probing/attacking workerd RPC port on loopback
        ip daddr 127.0.0.0/8 tcp dport {PORT} drop
        ip6 daddr ::1 tcp dport {PORT} drop

        # Allow loopback for local unit-test HTTP/TCP servers (cargo test / pytest / go test)
        oifname "lo" accept

        # Block ALL private LAN, Docker bridge/host gateways (:18795/:22), Tailscale, and link-local!
        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }} drop
        ip6 daddr {{ fc00::/7, fe80::/10 }} drop
    }}
}}
"""


def _install_egress_firewall() -> str:
    global _FIREWALL_STATUS
    try:
        subprocess.run(["nft", "delete", "table", "inet", "worker_guard"], capture_output=True, timeout=5)
        res = subprocess.run(["nft", "-f", "-"], input=NFT_RULESET, text=True, capture_output=True, timeout=5)
        if res.returncode == 0:
            _FIREWALL_STATUS = "ENFORCED (nftables: RFC1918/DockerGW/Tailscale/Workerd-Port blocked for uid=1000)"
        else:
            _FIREWALL_STATUS = f"DEGRADED ({res.stderr.strip()[:80]})"
    except Exception as exc:
        _FIREWALL_STATUS = f"UNAVAILABLE ({exc})"
    sys.stderr.write(f"[bounty-worker] Egress firewall: {_FIREWALL_STATUS}\n")
    return _FIREWALL_STATUS


def _init_work_dirs() -> None:
    for sub in (
        REPOS_DIR,
        CACHE_DIR / "cargo",
        CACHE_DIR / "go" / "build",
        CACHE_DIR / "go" / "tmp",
        CACHE_DIR / "pip",
        CACHE_DIR / "npm",
        EXCHANGE_DIR,
        HOME_DIR,
    ):
        sub.mkdir(parents=True, exist_ok=True)
        try:
            os.chown(sub, BUILDER_UID, BUILDER_GID)
        except OSError:
            pass
    for base in (WORK_ROOT, CACHE_DIR, CACHE_DIR / "go"):
        try:
            os.chown(base, BUILDER_UID, BUILDER_GID)
        except OSError:
            pass


def _reap_stale_workspaces(max_age_s: float = 7 * 86400.0) -> None:
    """Clean abandoned repo sandboxes older than 7 days to keep NVMe tidy."""
    if not REPOS_DIR.is_dir():
        return
    cutoff = time.time() - max_age_s
    for p in REPOS_DIR.iterdir():
        try:
            if p.is_dir() and not p.is_symlink() and p.stat().st_mtime < cutoff:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def _builder_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": "/work/cache/cargo/bin:/work/cache/go/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(HOME_DIR),
        "USER": "builder",
        "LOGNAME": "builder",
        "CARGO_HOME": str(CACHE_DIR / "cargo"),
        "GOPATH": str(CACHE_DIR / "go"),
        "GOCACHE": str(CACHE_DIR / "go" / "build"),
        "GOTMPDIR": str(CACHE_DIR / "go" / "tmp"),
        "PIP_CACHE_DIR": str(CACHE_DIR / "pip"),
        "NPM_CONFIG_CACHE": str(CACHE_DIR / "npm"),
        "GIT_TERMINAL_PROMPT": "0",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "xterm-256color",
    }
    if extra:
        for k, v in extra.items():
            if isinstance(k, str) and "TOKEN" not in k.upper() and k.upper() not in ("LD_PRELOAD", "LD_LIBRARY_PATH"):
                env[k] = str(v)
    return env


def _safe_ws_dir(ws_id: str) -> Path:
    clean = (ws_id or "").strip()
    if not WS_ID_RX.match(clean) or clean in (".", ".."):
        raise ValueError(f"Invalid workspace_id: {ws_id!r}")
    candidate = REPOS_DIR / clean
    if candidate.is_symlink():
        raise ValueError("Workspace symlink rejected")
    target = candidate.resolve()
    if REPOS_DIR.resolve() not in target.parents:
        raise ValueError("Workspace path escape blocked")
    return target


def _safe_rel_path(ws_dir: Path, rel_path: str) -> Path:
    rel = (rel_path or "").lstrip("/")
    if not rel:
        raise ValueError("Empty relative file path")
    # Reject '..' segments and intermediate symlinks BEFORE resolving to prevent TOCTOU symlink tricks
    parts = Path(rel).parts
    if any(part in ("..", "") for part in parts):
        raise ValueError("Path traversal outside workspace blocked")
    cur = ws_dir
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink component rejected: {part}")
    target = cur.resolve()
    ws_resolved = ws_dir.resolve()
    if target != ws_resolved and ws_resolved not in target.parents:
        raise ValueError("Path traversal outside workspace blocked")
    return target


def _safe_read_regular_file(fpath: Path, max_bytes: int = 10 * 1024 * 1024) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(fpath), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Target is not a regular file")
        if st.st_size > max_bytes:
            raise OverflowError(f"File exceeds {max_bytes} byte limit")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(max_bytes + 1)
    finally:
        os.close(fd)


def _safe_write_regular_file(fpath: Path, raw_bytes: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(fpath), flags, 0o644)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Target is not a regular file")
        os.fchown(fd, BUILDER_UID, BUILDER_GID)
        with os.fdopen(fd, "wb", closefd=False) as fh:
            fh.write(raw_bytes)
    finally:
        os.close(fd)


def _validate_public_git_url(url: str) -> str:
    u = (url or "").strip()
    parsed = urlparse(u)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only https:// public repository URLs are allowed")
    host = parsed.hostname.lower()
    if host in ("localhost", "host.docker.internal") or host.endswith((".local", ".internal")):
        raise ValueError(f"Blocked internal host: {host}")
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj in ipaddress.ip_network("100.64.0.0/10")
        ):
            raise ValueError(f"SSRF blocked: {host} resolved to non-public IP {ip_obj}")
    return u


def _apply_builder_rlimits() -> None:
    """Prevent core-dump bombs and runaway disk-fill writes from untrusted test suites."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass
    try:
        # 256 MB max single file size (plenty for Rust/C++ binaries/rlibs, blocks 500GB NVMe fill bombs!)
        fsize = 256 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
    except Exception:
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    except Exception:
        pass


def _run_as_builder(
    argv: list[str] | str,
    cwd: Path,
    timeout_s: float = 120.0,
    shell: bool = False,
    extra_env: dict[str, str] | None = None,
    max_output_chars: int = 48000,
) -> dict[str, Any]:
    t0 = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=_builder_env(extra_env),
        user=BUILDER_UID,
        group=BUILDER_GID,
        shell=shell,
        executable="/bin/bash" if shell else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
        preexec_fn=_apply_builder_rlimits,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=max(1.0, min(timeout_s, 600.0)))
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if AUTH_TOKEN:
        out = out.replace(AUTH_TOKEN, "[REDACTED]")
        err = err.replace(AUTH_TOKEN, "[REDACTED]")
    if len(out) > max_output_chars:
        half = max_output_chars // 2
        out = out[:half] + f"\n... [TRUNCATED {len(out) - max_output_chars} CHARS] ...\n" + out[-half:]
    if len(err) > max_output_chars:
        half = max_output_chars // 2
        err = err[:half] + f"\n... [TRUNCATED {len(err) - max_output_chars} CHARS] ...\n" + err[-half:]

    return {
        "exit_code": -9 if timed_out else proc.returncode,
        "timed_out": timed_out,
        "duration_ms": elapsed_ms,
        "stdout": out,
        "stderr": err,
    }


def _audit_build_scripts(repo_dir: Path) -> list[str]:
    alerts: list[str] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "target", "vendor")]
        for fname in files:
            if fname in POISON_BUILD_FILES:
                fpath = Path(root) / fname
                if fpath.is_symlink():
                    alerts.append(f"{fpath.relative_to(repo_dir)}: suspicious symlink")
                    continue
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")[:50000]
                except Exception:
                    continue
                m = POISON_PATTERNS.search(txt)
                if m:
                    alerts.append(f"{fpath.relative_to(repo_dir)}: `{m.group(0)[:65]}`")
    return alerts[:20]


def _get_toolchains() -> dict[str, str]:
    global _TOOLCHAIN_CACHE
    if _TOOLCHAIN_CACHE is not None:
        return _TOOLCHAIN_CACHE
    probes = {
        "rustc": ["rustc", "--version"],
        "cargo": ["cargo", "--version"],
        "clang": ["clang", "--version"],
        "gcc": ["gcc", "--version"],
        "go": ["go", "version"],
        "python3": ["python3", "--version"],
        "node": ["node", "--version"],
        "cmake": ["cmake", "--version"],
    }
    out: dict[str, str] = {}
    for name, cmd in probes.items():
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            first = (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr) else "unavailable"
            out[name] = first[:80]
        except Exception:
            out[name] = "missing"
    _TOOLCHAIN_CACHE = out
    return out


def _rss_mb() -> float:
    try:
        for ln in Path("/proc/self/status").read_text().splitlines():
            if ln.startswith("VmRSS:"):
                return round(int(ln.split()[1]) / 1024.0, 1)
    except Exception:
        pass
    return 0.0


class HardenedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class WorkerRPCHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30.0

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(self.timeout)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[bounty-worker] {fmt % args}\n")

    def _send_json(self, code: int, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        if not AUTH_TOKEN:
            self._send_json(503, {"error": "Worker token not configured"})
            return False
        got = self.headers.get("X-Worker-Token", "").strip()
        if not got or not hmac.compare_digest(got, AUTH_TOKEN):
            self._send_json(403, {"error": "FORBIDDEN: invalid X-Worker-Token"})
            return False
        return True

    def _read_body_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 25 * 1024 * 1024:
            raise ValueError("Payload size out of bounds (max 25MB)")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            got = self.headers.get("X-Worker-Token", "").strip()
            authed = bool(AUTH_TOKEN and got and hmac.compare_digest(got, AUTH_TOKEN))
            if not authed:
                self._send_json(200, {"status": "ok", "service": "bounty-builder-sandbox"})
                return
            disk = shutil.disk_usage(WORK_ROOT)
            ws_list = sorted(p.name for p in REPOS_DIR.iterdir() if p.is_dir()) if REPOS_DIR.is_dir() else []
            self._send_json(200, {
                "status": "ok",
                "service": "bounty-builder-sandbox",
                "os": "Fedora 44 (builder uid=1000 isolated)",
                "egress_firewall": _FIREWALL_STATUS,
                "rss_mb": _rss_mb(),
                "disk_free_gb": round(disk.free / (1024 ** 3), 1),
                "active_workspaces": ws_list,
                "toolchains": _get_toolchains(),
            })
            return

        if not self._check_auth():
            return

        if parsed.path == "/v1/workspaces":
            rows = []
            for p in sorted(REPOS_DIR.iterdir()):
                if p.is_dir() and not p.is_symlink():
                    rows.append({"workspace_id": p.name, "mtime": int(p.stat().st_mtime)})
            self._send_json(200, {"workspaces": rows})
            return

        if parsed.path == "/v1/segfault/status":
            if os.environ.get("SEGFAULT_BRIDGE_ENABLED", "false").strip().lower() not in ("1", "true", "yes"):
                self._send_json(403, {"error": "SEGFAULT_BRIDGE_DISABLED", "detail": "Set SEGFAULT_BRIDGE_ENABLED=true to enable opt-in segfault bridge."})
                return
            qs = parse_qs(parsed.query)
            sid = (qs.get("session_id") or [None])[0]
            try:
                res = _get_segfault_manager().tunnel_status(session_id=sid)
                self._send_json(200, res)
            except ValueError as vexc:
                self._send_json(400, {"error": str(vexc)})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        try:
            body = self._read_body_json()
        except Exception as exc:
            self._send_json(400, {"error": f"Bad JSON: {exc}"})
            return

        try:
            if parsed.path == "/v1/clone":
                _reap_stale_workspaces()
                repo_url = _validate_public_git_url(str(body.get("url") or ""))
                ws_id = str(body.get("workspace_id") or "").strip()
                if not ws_id:
                    slug = repo_url.rstrip("/").removesuffix(".git").split("/")[-2:]
                    ws_id = "_".join(slug)
                ws_dir = _safe_ws_dir(ws_id)
                if ws_dir.exists():
                    shutil.rmtree(ws_dir, ignore_errors=True)
                depth = max(1, min(int(body.get("depth") or 1), 50))
                branch = str(body.get("branch") or "").strip()
                cmd = ["git", "clone", "--depth", str(depth), "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false"]
                if branch:
                    cmd.extend(["--branch", branch])
                cmd.extend([repo_url, str(ws_dir)])
                if not _EXEC_SEMAPHORE.acquire(timeout=10.0):
                    self._send_json(429, {"error": "Worker concurrency slots saturated (max 4 parallel jobs)"})
                    return
                try:
                    res = _run_as_builder(cmd, cwd=REPOS_DIR, timeout_s=float(body.get("timeout_s") or 120))
                finally:
                    _EXEC_SEMAPHORE.release()
                if res["exit_code"] != 0:
                    self._send_json(422, {"error": "git clone failed", **res})
                    return
                alerts = _audit_build_scripts(ws_dir)
                self._send_json(200, {
                    "ok": True,
                    "workspace_id": ws_id,
                    "path": str(ws_dir),
                    "build_script_alerts": alerts,
                    "duration_ms": res["duration_ms"],
                })
                return

            if parsed.path == "/v1/exec":
                ws_id = str(body.get("workspace_id") or "scratch")
                ws_dir = _safe_ws_dir(ws_id)
                if not ws_dir.exists():
                    ws_dir.mkdir(parents=True, exist_ok=True)
                    os.chown(ws_dir, BUILDER_UID, BUILDER_GID)
                command = str(body.get("command") or "").strip()
                if not command:
                    self._send_json(400, {"error": "Missing 'command'"})
                    return
                timeout_s = float(body.get("timeout_s") or 180.0)
                extra_env = body.get("env") if isinstance(body.get("env"), dict) else None
                if not _EXEC_SEMAPHORE.acquire(timeout=10.0):
                    self._send_json(429, {"error": "Worker concurrency slots saturated (max 4 parallel jobs)"})
                    return
                try:
                    res = _run_as_builder(command, cwd=ws_dir, timeout_s=timeout_s, shell=True, extra_env=extra_env)
                finally:
                    _EXEC_SEMAPHORE.release()
                self._send_json(200, {"workspace_id": ws_id, **res})
                return

            if parsed.path == "/v1/write_file":
                ws_dir = _safe_ws_dir(str(body.get("workspace_id") or "scratch"))
                if not ws_dir.exists():
                    ws_dir.mkdir(parents=True, exist_ok=True)
                    os.chown(ws_dir, BUILDER_UID, BUILDER_GID)
                fpath = _safe_rel_path(ws_dir, str(body.get("path") or ""))
                fpath.parent.mkdir(parents=True, exist_ok=True)
                for parent in [fpath.parent, *[p for p in fpath.parents if ws_dir in p.parents]]:
                    if parent.is_symlink():
                        raise ValueError("Parent symlink rejected")
                    try:
                        os.chown(parent, BUILDER_UID, BUILDER_GID)
                    except OSError:
                        pass
                if "content_b64" in body:
                    raw_bytes = base64.b64decode(str(body["content_b64"]))
                else:
                    raw_bytes = str(body.get("content") or "").encode("utf-8")
                _safe_write_regular_file(fpath, raw_bytes)
                self._send_json(200, {"ok": True, "bytes": len(raw_bytes), "path": str(fpath.relative_to(ws_dir))})
                return

            if parsed.path == "/v1/read_file":
                ws_dir = _safe_ws_dir(str(body.get("workspace_id") or "scratch"))
                fpath = _safe_rel_path(ws_dir, str(body.get("path") or ""))
                if not fpath.exists():
                    self._send_json(404, {"error": "File not found"})
                    return
                try:
                    raw_bytes = _safe_read_regular_file(fpath, max_bytes=10 * 1024 * 1024)
                except OverflowError:
                    self._send_json(413, {"error": "File > 10MB"})
                    return
                self._send_json(200, {
                    "ok": True,
                    "bytes": len(raw_bytes),
                    "content": raw_bytes.decode("utf-8", "replace"),
                    "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                })
                return

            if parsed.path == "/v1/diff":
                ws_dir = _safe_ws_dir(str(body.get("workspace_id") or ""))
                if not ws_dir.is_dir():
                    self._send_json(404, {"error": "Workspace not found"})
                    return
                _run_as_builder(["git", "add", "-N", "."], cwd=ws_dir, timeout_s=15)
                res = _run_as_builder(["git", "diff"], cwd=ws_dir, timeout_s=30, max_output_chars=200000)
                self._send_json(200, {"ok": True, "diff": res["stdout"], "exit_code": res["exit_code"]})
                return

            if parsed.path.startswith("/v1/segfault/"):
                if os.environ.get("SEGFAULT_BRIDGE_ENABLED", "false").strip().lower() not in ("1", "true", "yes"):
                    self._send_json(403, {"error": "SEGFAULT_BRIDGE_DISABLED", "detail": "Set SEGFAULT_BRIDGE_ENABLED=true to enable opt-in segfault bridge."})
                    return

            if parsed.path == "/v1/segfault/tunnel/start":
                mgr = _get_segfault_manager()
                res = mgr.start_tunnel(
                    session_id=str(body.get("session_id") or "default"),
                    bind_host=str(body.get("bind_host") or "127.0.0.1"),
                    persist_secret=bool(body.get("persist_secret", False)),
                    secret=str(body["secret"]) if body.get("secret") else None,
                )
                self._send_json(200 if res.get("ok") else 502, res)
                return

            if parsed.path == "/v1/segfault/tunnel/stop":
                res = _get_segfault_manager().stop_tunnel(session_id=str(body.get("session_id") or "default"))
                self._send_json(200, res)
                return

            if parsed.path == "/v1/segfault/exec":
                if not _EXEC_SEMAPHORE.acquire(timeout=10.0):
                    self._send_json(429, {"error": "Worker concurrency slots saturated (max 4 parallel jobs)"})
                    return
                try:
                    res = _get_segfault_manager().remote_exec(
                        command=str(body["command"]) if body.get("command") is not None else None,
                        script=str(body["script"]) if body.get("script") is not None else None,
                        interpreter=str(body.get("interpreter") or "bash"),
                        stage_remote_tmp=bool(body.get("stage_remote_tmp", False)),
                        timeout_s=float(body.get("timeout_s") or 60.0),
                        max_output_chars=int(body.get("max_output_chars") or 24576),
                        session_id=str(body.get("session_id") or "default"),
                        persist_secret=bool(body.get("persist_secret", False)),
                        secret=str(body["secret"]) if body.get("secret") else None,
                    )
                finally:
                    _EXEC_SEMAPHORE.release()
                self._send_json(200, res)
                return

            if parsed.path == "/v1/segfault/proxy_fetch":
                if not _EXEC_SEMAPHORE.acquire(timeout=10.0):
                    self._send_json(429, {"error": "Worker concurrency slots saturated (max 4 parallel jobs)"})
                    return
                try:
                    res = _get_segfault_manager().proxy_fetch(
                        url=str(body.get("url") or ""),
                        session_id=str(body.get("session_id") or "default"),
                        method=str(body.get("method") or "GET"),
                        timeout_s=float(body.get("timeout_s") or 30.0),
                        max_output_chars=int(body.get("max_output_chars") or 24576),
                        auto_start_tunnel=bool(body.get("auto_start_tunnel", True)),
                    )
                finally:
                    _EXEC_SEMAPHORE.release()
                self._send_json(200, res)
                return

            if parsed.path == "/v1/segfault/proxy_exec":
                raw_argv = body.get("argv")
                if not isinstance(raw_argv, list) or not raw_argv:
                    raise ValueError("Missing non-empty 'argv' list")
                if not _EXEC_SEMAPHORE.acquire(timeout=10.0):
                    self._send_json(429, {"error": "Worker concurrency slots saturated (max 4 parallel jobs)"})
                    return
                try:
                    res = _get_segfault_manager().proxy_exec(
                        argv=[str(x) for x in raw_argv],
                        session_id=str(body.get("session_id") or "default"),
                        timeout_s=float(body.get("timeout_s") or 60.0),
                        max_output_chars=int(body.get("max_output_chars") or 24576),
                        auto_start_tunnel=bool(body.get("auto_start_tunnel", True)),
                    )
                finally:
                    _EXEC_SEMAPHORE.release()
                self._send_json(200, res)
                return

            if parsed.path == "/v1/segfault/teardown":
                mgr = _get_segfault_manager()
                if bool(body.get("all", False)):
                    res = mgr.teardown_all()
                else:
                    res = mgr.teardown(session_id=str(body.get("session_id") or "default"))
                self._send_json(200, res)
                return

            self._send_json(404, {"error": "Unknown endpoint"})
        except ValueError as vexc:
            self._send_json(400, {"error": str(vexc)})
        except OSError as oexc:
            # ELOOP (40) raised by O_NOFOLLOW when symlink race attempted
            self._send_json(400, {"error": f"Filesystem security rejection: {oexc}"})
        except Exception as exc:
            self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

    def do_DELETE(self) -> None:
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/v1/workspace":
            qs = parse_qs(parsed.query)
            ws_id = (qs.get("workspace_id") or [""])[0]
            try:
                ws_dir = _safe_ws_dir(ws_id)
                if ws_dir.exists():
                    shutil.rmtree(ws_dir, ignore_errors=True)
                self._send_json(200, {"ok": True, "deleted": ws_id})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return
        self._send_json(404, {"error": "Not found"})


def _handle_sigterm(_signum: int, _frame: Any) -> None:
    sys.stderr.write("[bounty-worker] Received SIGTERM — shutting down cleanly.\n")
    if _SEGFAULT_MANAGER is not None:
        try:
            _SEGFAULT_MANAGER.teardown_all()
        except Exception:
            pass
    if _SERVER is not None:
        threading.Thread(target=_SERVER.shutdown, daemon=True).start()
    else:
        raise SystemExit(0)


def main() -> None:
    global _SERVER
    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)
    _init_work_dirs()
    _install_egress_firewall()
    _reap_stale_workspaces()
    _SERVER = HardenedThreadingHTTPServer((HOST, PORT), WorkerRPCHandler)
    sys.stderr.write(f"[bounty-worker] Listening on {HOST}:{PORT} (Fedora 44 isolated builder uid={BUILDER_UID})\n")
    _SERVER.serve_forever()


if __name__ == "__main__":
    main()
