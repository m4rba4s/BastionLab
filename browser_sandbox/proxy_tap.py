#!/usr/bin/env python3
"""
Aegis Passive HTTP Inspector & Authorized Bug-Bounty Workbench (`proxy_tap.py`).

Strictly Passive Defensive & Authorized Assessment Engine embedded inside `aegis-browser`:
1. `ScopeGuard`: Fail-closed domain allowlist (`*.example.com`, `api.example.com`),
   immutable private/internal/gov/mil denylist, and per-host sliding-window RPS cap.
   Passive capture records ONLY traffic matching explicit authorized scope (regular
   browsing / ATS workflows stay completely private and unrecorded).
2. `PassiveFlowStore`: Bounded WAL-mode SQLite ring buffer (`/state/proxy_flows.sqlite`,
   max 1000 flows, `0600` perms) with mandatory pre-storage redaction of credentials,
   session cookies, Authorization tokens, and API keys.
3. `PassiveOwaspLinter`: Zero-token passive configuration auditor detecting:
   - CORS wildcard/reflection with credentials (`OWASP-CORS-01`)
   - Missing HttpOnly/Secure/SameSite on auth-like cookies (`OWASP-COOKIE-01`)
   - Weak/unsigned JWT headers (`alg: none`, missing `exp`) (`OWASP-JWT-01`)
   - Exposed `.map` source maps (`OWASP-SOURCEMAP-01`)
   - Missing baseline security headers (`OWASP-HDR-01`)
   - Server version / stack-trace disclosure (`OWASP-INFO-01`)
   - Exposed cloud/API credentials in client JS/JSON (`OWASP-SECRET-LEAK-01`, redacted)
4. `ApiCartographer`: Normalizes observed API endpoints (`{int}`, `{uuid}`, `{hex}`),
   tracks GraphQL operations, and extracts unvisited client routes from JS bundles
   using linear, ReDoS-safe patterns.
5. `export_har`: Redacted HAR 1.2 JSON exporter for human review & bounty reports.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

MAX_FLOWS_STORED = 1000
MAX_BODY_PREVIEW_CHARS = 32_768
MAX_REQ_BODY_CHARS = 8_192
MAX_JS_FILES_SCAN = 50
DEFAULT_MAX_RPS = 2.0
HARD_MAX_RPS = 5.0

STATIC_SKIP_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".avi", ".mov",
    ".css",
})

TEXT_CONTENT_MARKERS = (
    "application/json",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/graphql",
    "application/xml",
    "text/xml",
    "text/html",
    "text/plain",
    "+json",
    "+xml",
)

SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
})

AUTH_COOKIE_HINT_RX = re.compile(
    r"(?i)(sess|sid|token|auth|jwt|csrf|xsrf|login|user|account|identity|bearer|refresh)"
)

IMMUTABLE_FORBIDDEN_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".gov",
    ".mil",
)

IMMUTABLE_FORBIDDEN_EXACT = frozenset({
    "localhost",
    "host.docker.internal",
    "aegis-browser",
    "nanobot",
    "synapse-redis",
    "bounty-worker",
})

_DOMAIN_PATTERN_RX = re.compile(r"^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_UUID_SEG_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_INT_SEG_RX = re.compile(r"^\d{1,20}$")
_HEX_SEG_RX = re.compile(r"^[0-9a-fA-F]{16,64}$")

# Strictly linear (no nested quantifiers) JS API endpoint extraction regexes
_JS_ROUTE_RX = re.compile(
    r"""["'`](/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.:\-${}-]+){0,6})["'`]"""
)
_JS_INTERESTING_PREFIXES = (
    "/api/", "/api", "/v1/", "/v2/", "/v3/", "/v4/",
    "/graphql", "/gql", "/rest/", "/rpc/", "/trpc/",
    "/auth/", "/oauth/", "/oauth2/", "/login", "/logout", "/token", "/session",
    "/admin/", "/internal/", "/debug/", "/metrics", "/health", "/status",
    "/users/", "/user/", "/account/", "/billing/", "/webhook", "/upload",
)

# Client-side secret leak indicators (redacted before returning!)
_SECRET_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub Personal Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)

_STACKTRACE_MARKERS = (
    "traceback (most recent call last):",
    "sqlstate[",
    "syntax error at or near",
    "unhandledpromiserejection",
    "java.lang.nullpointerexception",
    "fatal error: uncaught",
    "actioncontroller::routingerror",
)

_SOURCEMAP_HINT_RX = re.compile(r"//#\s*sourceMappingURL=([^\s'\"<>]{1,200})")

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:8]


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _is_forbidden_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or h in IMMUTABLE_FORBIDDEN_EXACT:
        return True
    if any(h.endswith(sfx) for sfx in IMMUTABLE_FORBIDDEN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return (
            (not ip.is_global)
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
        )
    except ValueError:
        return False


def _normalize_scope_pattern(raw: str) -> tuple[str | None, str]:
    """Validate and normalize an allowlist scope pattern (`example.com` or `*.example.com`)."""
    cleaned = raw.strip().lower()
    if "://" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        cleaned = (parsed.hostname or "").strip().lower()
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return None, "Empty scope pattern"
    if not _DOMAIN_PATTERN_RX.fullmatch(cleaned):
        return None, f"Invalid domain pattern '{raw}' (expected 'example.com' or '*.example.com')"
    base_host = cleaned[2:] if cleaned.startswith("*.") else cleaned
    if _is_forbidden_host(base_host):
        return None, f"Forbidden target '{cleaned}' (internal/private/gov/mil domains cannot be scoped)"
    if "." not in base_host:
        return None, f"Pattern '{cleaned}' is too broad (must include a registrable domain)"
    return cleaned, "ok"


def _extract_jwt_metadata(token_str: str) -> dict[str, Any] | None:
    """Passively inspect JWT header & claim key names WITHOUT storing raw token or signature."""
    m = re.search(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", token_str)
    if not m:
        return None
    parts = m.group(0).split(".")
    if len(parts) < 2:
        return None

    def _b64json(seg: str) -> dict[str, Any] | None:
        try:
            pad = "=" * ((4 - len(seg) % 4) % 4)
            raw = base64.urlsafe_b64decode(seg + pad)
            obj = json.loads(raw.decode("utf-8", errors="ignore"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    hdr = _b64json(parts[0])
    if not hdr:
        return None
    payload = _b64json(parts[1]) or {}
    return {
        "alg": str(hdr.get("alg") or ""),
        "typ": str(hdr.get("typ") or ""),
        "has_kid": "kid" in hdr,
        "has_sig": bool(len(parts) >= 3 and parts[2]),
        "claim_keys": sorted(str(k) for k in list(payload.keys())[:24]),
        "has_exp": "exp" in payload,
    }


def _redact_set_cookie(raw_cookie: str) -> str:
    """Preserve cookie name and security flags while redacting the cookie value."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return "[REDACTED]"
    name_val = parts[0]
    if "=" in name_val:
        name, val = name_val.split("=", 1)
        redacted_first = f"{name.strip()}=[REDACTED:{_short_hash(val)}]"
    else:
        redacted_first = "[REDACTED]"
    return "; ".join([redacted_first] + parts[1:])


def redact_headers(
    headers: dict[str, str] | list[tuple[str, str]],
) -> tuple[dict[str, str], list[dict[str, Any]], list[str]]:
    """
    Redact credentials & cookies from headers before persistence.
    Returns (redacted_headers_map, observed_jwt_metas, redacted_set_cookie_list).
    """
    items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    out: dict[str, str] = {}
    jwt_metas: list[dict[str, Any]] = []
    set_cookies: list[str] = []

    for raw_k, raw_v in items:
        k = str(raw_k).strip()
        kl = k.lower()
        v = str(raw_v)

        if kl == "set-cookie":
            rc = _redact_set_cookie(v)
            set_cookies.append(rc)
            out[kl] = " | ".join(set_cookies)
            continue

        if kl in SENSITIVE_HEADER_NAMES or "secret" in kl or "token" in kl:
            jm = _extract_jwt_metadata(v)
            if jm is not None:
                jwt_metas.append(jm)
            out[kl] = f"[REDACTED:{_short_hash(v)}]"
            continue

        # Also check accidental Bearer/JWT inside non-standard headers
        if "bearer " in v.lower() or "eyJ" in v:
            jm = _extract_jwt_metadata(v)
            if jm is not None:
                jwt_metas.append(jm)
                out[kl] = f"[REDACTED_TOKEN:{_short_hash(v)}]"
                continue

        out[kl] = v[:1024]

    return out, jwt_metas, set_cookies


def redact_body_preview(body: str, limit: int = MAX_BODY_PREVIEW_CHARS) -> str:
    """Truncate and scrub bearer tokens, passwords, and exposed keys before SQLite persistence."""
    if not body:
        return ""
    snippet = body[:limit]
    # Scrub obvious Authorization/Bearer/JWT/password JSON fields inside request/response previews
    snippet = re.sub(
        r'(?i)("(?:password|passwd|secret|access_token|refresh_token|id_token|api_key|apikey|client_secret)"\s*:\s*")([^"]{1,512})(")',
        lambda m: f'{m.group(1)}[REDACTED:{_short_hash(m.group(2))}]{m.group(3)}',
        snippet,
    )
    snippet = re.sub(
        r"\bBearer\s+[A-Za-z0-9._~+/-]{12,}\b",
        lambda m: f"Bearer [REDACTED:{_short_hash(m.group(0))}]",
        snippet,
        flags=re.IGNORECASE,
    )
    # Replace raw cloud/API key leaks with redacted audit markers so SQLite never holds live secrets
    for label, rx in _SECRET_LEAK_RULES:
        snippet = rx.sub(
            lambda m, _lbl=label: f"[EXPOSED_KEY:{_lbl}:{m.group(0)[:6]}...{_short_hash(m.group(0))}]",
            snippet,
        )
    if len(body) > limit:
        snippet += f"\n... [TRUNCATED total={len(body)} chars]"
    return snippet


def normalize_api_path(path: str) -> str:
    """Canonicalize dynamic path segments (`/users/42/orders/<uuid>` -> `/users/{int}/orders/{uuid}`)."""
    if not path or path == "/":
        return "/"
    segs = path.split("/")
    norm: list[str] = []
    for seg in segs:
        if not seg:
            continue
        if _UUID_SEG_RX.fullmatch(seg):
            norm.append("{uuid}")
        elif _INT_SEG_RX.fullmatch(seg):
            norm.append("{int}")
        elif _HEX_SEG_RX.fullmatch(seg):
            norm.append("{hex}")
        else:
            norm.append(seg[:64])
    return "/" + "/".join(norm)


class ScopeGuard:
    """Persistent fail-closed domain allowlist & per-host RPS rate limiter."""

    def __init__(self, state_dir: Path) -> None:
        self._path = state_dir / "scope.json"
        self._lock = threading.Lock()
        self._allowlist: list[str] = []
        self._enabled: bool = True
        self._max_rps: float = DEFAULT_MAX_RPS
        self._rps_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._load()

    def _load(self) -> None:
        if not self._path.is_file():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                raw_list = data.get("allowlist") or []
                clean: list[str] = []
                for item in raw_list:
                    norm, _ = _normalize_scope_pattern(str(item))
                    if norm and norm not in clean:
                        clean.append(norm)
                self._allowlist = clean
                self._enabled = bool(data.get("enabled", True))
                rps = float(data.get("max_rps", DEFAULT_MAX_RPS))
                self._max_rps = max(0.2, min(HARD_MAX_RPS, rps))
        except Exception:
            pass

    def _save_unlocked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "enabled": self._enabled,
            "max_rps": self._max_rps,
            "allowlist": self._allowlist,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        fd, tmp = tempfile.mkstemp(dir=str(self._path.parent), prefix=".scope_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "max_rps": self._max_rps,
                "allowlist": list(self._allowlist),
                "immutable_denylist_suffixes": list(IMMUTABLE_FORBIDDEN_SUFFIXES),
            }

    def add(self, pattern: str) -> tuple[bool, str]:
        norm, msg = _normalize_scope_pattern(pattern)
        if not norm:
            return False, msg
        with self._lock:
            if norm not in self._allowlist:
                self._allowlist.append(norm)
                self._save_unlocked()
            return True, norm

    def remove(self, pattern: str) -> tuple[bool, str]:
        cleaned = pattern.strip().lower().rstrip(".")
        with self._lock:
            if cleaned in self._allowlist:
                self._allowlist.remove(cleaned)
                self._save_unlocked()
                return True, cleaned
            return False, f"Pattern '{pattern}' not in scope"

    def clear(self) -> None:
        with self._lock:
            self._allowlist.clear()
            self._save_unlocked()

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)
            self._save_unlocked()

    def set_max_rps(self, rps: float) -> float:
        clamped = max(0.2, min(HARD_MAX_RPS, float(rps)))
        with self._lock:
            self._max_rps = round(clamped, 2)
            self._save_unlocked()
            return self._max_rps

    def is_in_scope(self, url_or_host: str) -> bool:
        """Return True ONLY if capture is enabled, host is not forbidden, and matches allowlist."""
        raw = (url_or_host or "").strip()
        if not raw:
            return False
        if "://" in raw:
            parsed = urllib.parse.urlparse(raw)
            if (parsed.scheme or "").lower() not in ("http", "https"):
                return False
            host = (parsed.hostname or "").strip().lower().rstrip(".")
        else:
            host = raw.lower().rstrip(".")

        if _is_forbidden_host(host):
            return False

        with self._lock:
            if not self._enabled or not self._allowlist:
                return False
            for pat in self._allowlist:
                if pat.startswith("*."):
                    base = pat[2:]
                    if host == base or host.endswith("." + base):
                        return True
                elif host == pat:
                    return True
            return False

    def check_rate_limit(self, host: str) -> tuple[bool, float]:
        """Enforce per-host sliding 1-second RPS cap. Returns (allowed, retry_after_s)."""
        h = host.strip().lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            bucket = self._rps_buckets[h]
            window = 1.0 if self._max_rps >= 1.0 else (1.0 / self._max_rps)
            limit = max(1, int(self._max_rps)) if self._max_rps >= 1.0 else 1
            cutoff = now - window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(0.05, (bucket[0] + window) - now)
                return False, round(retry_after, 2)
            bucket.append(now)
            return True, 0.0


class PassiveFlowStore:
    """Bounded WAL-mode SQLite ring buffer for redacted in-scope HTTP flows."""

    def __init__(self, state_dir: Path, max_flows: int = MAX_FLOWS_STORED) -> None:
        self._db_path = state_dir / "proxy_flows.sqlite"
        self._max_flows = max(50, int(max_flows))
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS flows (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        session_id TEXT NOT NULL,
                        method TEXT NOT NULL,
                        url TEXT NOT NULL,
                        host TEXT NOT NULL,
                        path TEXT NOT NULL,
                        query_keys TEXT NOT NULL,
                        status INTEGER NOT NULL,
                        resource_type TEXT NOT NULL,
                        content_type TEXT NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        body_bytes INTEGER NOT NULL,
                        req_headers_json TEXT NOT NULL,
                        resp_headers_json TEXT NOT NULL,
                        req_body_preview TEXT NOT NULL,
                        resp_body_preview TEXT NOT NULL,
                        jwt_meta_json TEXT NOT NULL,
                        graphql_op TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_flows_host_ts ON flows (host, ts DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows (ts DESC)")
                conn.commit()
            finally:
                conn.close()
            try:
                os.chmod(self._db_path, 0o600)
            except OSError:
                pass

    def insert_flow(self, record: dict[str, Any]) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO flows (
                        ts, session_id, method, url, host, path, query_keys,
                        status, resource_type, content_type, duration_ms, body_bytes,
                        req_headers_json, resp_headers_json, req_body_preview,
                        resp_body_preview, jwt_meta_json, graphql_op
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        float(record.get("ts") or time.time()),
                        str(record.get("session_id") or "default")[:64],
                        str(record.get("method") or "GET").upper()[:16],
                        str(record.get("url") or "")[:2048],
                        str(record.get("host") or "").lower()[:255],
                        str(record.get("path") or "/")[:1024],
                        str(record.get("query_keys") or "")[:512],
                        int(record.get("status") or 0),
                        str(record.get("resource_type") or "")[:32],
                        str(record.get("content_type") or "")[:128],
                        int(record.get("duration_ms") or 0),
                        int(record.get("body_bytes") or 0),
                        json.dumps(record.get("req_headers") or {}, ensure_ascii=False),
                        json.dumps(record.get("resp_headers") or {}, ensure_ascii=False),
                        str(record.get("req_body_preview") or ""),
                        str(record.get("resp_body_preview") or ""),
                        json.dumps(record.get("jwt_meta") or [], ensure_ascii=False),
                        str(record.get("graphql_op") or "")[:128],
                    ),
                )
                row_id = int(cur.lastrowid or 0)
                # Enforce bounded ring buffer
                conn.execute(
                    """
                    DELETE FROM flows
                    WHERE id NOT IN (SELECT id FROM flows ORDER BY id DESC LIMIT ?)
                    """,
                    (self._max_flows,),
                )
                conn.commit()
                return row_id
            finally:
                conn.close()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                total = int(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0])
                hosts = [
                    {"host": r["host"], "flows": r["cnt"]}
                    for r in conn.execute(
                        "SELECT host, COUNT(*) AS cnt FROM flows GROUP BY host ORDER BY cnt DESC LIMIT 15"
                    ).fetchall()
                ]
                return {"total_flows": total, "max_flows": self._max_flows, "hosts": hosts}
            finally:
                conn.close()

    def list_flows(
        self,
        *,
        host: str | None = None,
        method: str | None = None,
        status: int | None = None,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(200, int(limit)))
        clauses: list[str] = []
        params: list[Any] = []
        if host:
            clauses.append("host = ?")
            params.append(host.strip().lower())
        if method:
            clauses.append("method = ?")
            params.append(method.strip().upper())
        if status is not None:
            clauses.append("status = ?")
            params.append(int(status))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT id, ts, session_id, method, url, host, path, query_keys, status, "
            "resource_type, content_type, duration_ms, body_bytes, graphql_op "
            f"FROM flows {where} ORDER BY id DESC LIMIT ?"
        )
        params.append(lim)
        with self._lock:
            conn = self._connect()
            try:
                return [dict(r) for r in conn.execute(sql, params).fetchall()]
            finally:
                conn.close()

    def get_flow(self, flow_id: int) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM flows WHERE id = ?", (int(flow_id),)).fetchone()
                if row is None:
                    return None
                d = dict(row)
                d["req_headers"] = json.loads(d.pop("req_headers_json") or "{}")
                d["resp_headers"] = json.loads(d.pop("resp_headers_json") or "{}")
                d["jwt_meta"] = json.loads(d.pop("jwt_meta_json") or "[]")
                return d
            finally:
                conn.close()

    def iter_full_flows(self, *, host: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        lim = max(1, min(MAX_FLOWS_STORED, int(limit)))
        with self._lock:
            conn = self._connect()
            try:
                if host:
                    rows = conn.execute(
                        "SELECT * FROM flows WHERE host = ? ORDER BY id DESC LIMIT ?",
                        (host.strip().lower(), lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM flows ORDER BY id DESC LIMIT ?",
                        (lim,),
                    ).fetchall()
                out: list[dict[str, Any]] = []
                for row in rows:
                    d = dict(row)
                    d["req_headers"] = json.loads(d.pop("req_headers_json") or "{}")
                    d["resp_headers"] = json.loads(d.pop("resp_headers_json") or "{}")
                    d["jwt_meta"] = json.loads(d.pop("jwt_meta_json") or "[]")
                    out.append(d)
                return out
            finally:
                conn.close()

    def clear(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM flows")
                conn.commit()
                return int(cur.rowcount or 0)
            finally:
                conn.close()


class PassiveOwaspLinter:
    """Zero-token passive security configuration linter over captured flows."""

    @classmethod
    def audit(
        cls,
        flows: list[dict[str, Any]],
        *,
        min_severity: str = "low",
    ) -> list[dict[str, Any]]:
        min_rank = _SEV_RANK.get(min_severity.strip().lower(), 1)
        findings: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()

        def _add(rule: str, severity: str, host: str, key: str, title: str, evidence: str, flow_id: int) -> None:
            if _SEV_RANK.get(severity, 0) < min_rank:
                return
            dedup = (rule, host, key)
            if dedup in seen:
                return
            seen.add(dedup)
            findings.append({
                "rule": rule,
                "severity": severity,
                "host": host,
                "title": title,
                "evidence": evidence[:320],
                "flow_id": flow_id,
            })

        for f in flows:
            fid = int(f.get("id") or 0)
            host = str(f.get("host") or "")
            url = str(f.get("url") or "")
            path = str(f.get("path") or "/")
            status = int(f.get("status") or 0)
            ctype = str(f.get("content_type") or "").lower()
            req_h = {k.lower(): str(v) for k, v in (f.get("req_headers") or {}).items()}
            resp_h = {k.lower(): str(v) for k, v in (f.get("resp_headers") or {}).items()}
            resp_body = str(f.get("resp_body_preview") or "")
            jwt_metas = f.get("jwt_meta") or []

            # 1. OWASP-CORS-01: Wildcard or cross-origin reflection with credentials
            acao = resp_h.get("access-control-allow-origin", "").strip()
            acac = resp_h.get("access-control-allow-credentials", "").strip().lower()
            req_origin = req_h.get("origin", "").strip()
            if acao:
                if acao == "*" and acac == "true":
                    _add(
                        "OWASP-CORS-01", "high", host, f"wildcard-creds:{normalize_api_path(path)}",
                        "Wildcard CORS with Access-Control-Allow-Credentials: true",
                        f"path={path} ACAO={acao} ACAC=true", fid,
                    )
                elif acao == "null" and acac == "true":
                    _add(
                        "OWASP-CORS-01", "high", host, f"null-origin:{normalize_api_path(path)}",
                        "CORS allows 'null' origin with credentials",
                        f"path={path} ACAO=null ACAC=true", fid,
                    )
                elif req_origin and acao == req_origin and acac == "true":
                    orig_host = (urllib.parse.urlparse(req_origin).hostname or "").lower()
                    if orig_host and orig_host != host:
                        _add(
                            "OWASP-CORS-01", "medium", host, f"cross-reflect:{orig_host}",
                            "Cross-origin CORS reflection with credentials (verify allowlist strictness)",
                            f"path={path} Origin={req_origin} reflected with ACAC=true", fid,
                        )

            # 2. OWASP-COOKIE-01: Auth-like Set-Cookie missing HttpOnly/Secure/SameSite
            raw_sc = resp_h.get("set-cookie", "")
            if raw_sc:
                for cookie_entry in raw_sc.split(" | "):
                    cname = cookie_entry.split("=", 1)[0].strip()
                    if not cname or not AUTH_COOKIE_HINT_RX.search(cname):
                        continue
                    clow = cookie_entry.lower()
                    missing: list[str] = []
                    if "httponly" not in clow and "csrf" not in cname.lower() and "xsrf" not in cname.lower():
                        missing.append("HttpOnly")
                    if url.startswith("https://") and "secure" not in clow:
                        missing.append("Secure")
                    if "samesite=" not in clow:
                        missing.append("SameSite")
                    if missing:
                        sev = "medium" if ("HttpOnly" in missing or "Secure" in missing) else "low"
                        _add(
                            "OWASP-COOKIE-01", sev, host, f"cookie:{cname}",
                            f"Session/auth cookie '{cname}' missing flags: {', '.join(missing)}",
                            f"Set-Cookie: {cookie_entry[:180]}", fid,
                        )

            # 3. OWASP-JWT-01: Passive JWT structural check (alg:none / missing exp)
            for jm in jwt_metas:
                alg = str(jm.get("alg") or "").lower()
                if alg == "none" or not jm.get("has_sig"):
                    _add(
                        "OWASP-JWT-01", "high", host, f"jwt-alg-none:{alg}",
                        "Unsigned JWT observed (alg=none or empty signature)",
                        f"path={path} jwt_alg={jm.get('alg')} has_sig={jm.get('has_sig')}", fid,
                    )
                elif not jm.get("has_exp"):
                    _add(
                        "OWASP-JWT-01", "medium", host, "jwt-no-exp",
                        "Observed JWT lacks 'exp' expiration claim",
                        f"path={path} alg={jm.get('alg')} claim_keys={jm.get('claim_keys')}", fid,
                    )

            # 4. OWASP-SOURCEMAP-01: Exposed source map
            if path.lower().endswith(".map") and 200 <= status < 300:
                _add(
                    "OWASP-SOURCEMAP-01", "medium", host, f"map:{path}",
                    "Publicly accessible JavaScript/CSS SourceMap (.map)",
                    f"HTTP {status} {url}", fid,
                )
            elif "sourcemap" in resp_h or "x-sourcemap" in resp_h:
                sm = resp_h.get("sourcemap") or resp_h.get("x-sourcemap") or ""
                _add(
                    "OWASP-SOURCEMAP-01", "low", host, f"hdr-map:{sm}",
                    "Response advertises SourceMap header",
                    f"path={path} SourceMap={sm}", fid,
                )
            elif "javascript" in ctype and resp_body:
                sm_m = _SOURCEMAP_HINT_RX.search(resp_body[-2048:])
                if sm_m and not sm_m.group(1).startswith("data:"):
                    _add(
                        "OWASP-SOURCEMAP-01", "low", host, f"js-map:{sm_m.group(1)}",
                        "JS bundle references external sourceMappingURL",
                        f"path={path} sourceMappingURL={sm_m.group(1)}", fid,
                    )

            # 5. OWASP-HDR-01: Missing core security headers on HTML documents
            if "text/html" in ctype and 200 <= status < 400:
                missing_hdrs: list[str] = []
                if url.startswith("https://") and "strict-transport-security" not in resp_h:
                    missing_hdrs.append("HSTS")
                if "content-security-policy" not in resp_h:
                    missing_hdrs.append("CSP")
                if "x-content-type-options" not in resp_h:
                    missing_hdrs.append("X-Content-Type-Options")
                csp_val = resp_h.get("content-security-policy", "").lower()
                if "x-frame-options" not in resp_h and "frame-ancestors" not in csp_val:
                    missing_hdrs.append("X-Frame-Options/frame-ancestors")
                if missing_hdrs:
                    _add(
                        "OWASP-HDR-01", "low", host, "missing-doc-headers",
                        f"Document response missing security headers: {', '.join(missing_hdrs)}",
                        f"path={path} status={status}", fid,
                    )

            # 6. OWASP-INFO-01: Technology banner / verbose 5xx stack trace disclosure
            for hdr_name in ("x-powered-by", "x-aspnet-version", "x-runtime"):
                if hdr_name in resp_h and resp_h[hdr_name]:
                    _add(
                        "OWASP-INFO-01", "info", host, f"hdr:{hdr_name}",
                        f"Server discloses technology header '{hdr_name}'",
                        f"{hdr_name}: {resp_h[hdr_name]}", fid,
                    )
            if status >= 500 and resp_body:
                low_body = resp_body.lower()
                for marker in _STACKTRACE_MARKERS:
                    if marker in low_body:
                        _add(
                            "OWASP-INFO-01", "medium", host, f"stacktrace:{normalize_api_path(path)}",
                            "Verbose server stack trace / SQL error leaked in HTTP 5xx response",
                            f"HTTP {status} {path} matched '{marker}'", fid,
                        )
                        break

            # 7. OWASP-SECRET-LEAK-01: Exposed cloud/API keys inside JS/JSON client payload
            if resp_body and (
                "javascript" in ctype
                or "json" in ctype
                or "html" in ctype
                or path.lower().endswith((".js", ".mjs", ".json", ".map"))
            ):
                for m_red in re.finditer(r"\[EXPOSED_KEY:([^:\]]+):([^\]]+)\]", resp_body):
                    lbl, sample = m_red.group(1), m_red.group(2)
                    _add(
                        "OWASP-SECRET-LEAK-01", "high", host, f"leak:{lbl}:{sample}",
                        f"Potential {lbl} exposed in client-visible response",
                        f"path={path} sample={sample}", fid,
                    )
                for label, rx in _SECRET_LEAK_RULES:
                    m = rx.search(resp_body)
                    if m:
                        tok = m.group(0)
                        redacted_tok = f"{tok[:6]}...[REDACTED:{_short_hash(tok)}]"
                        _add(
                            "OWASP-SECRET-LEAK-01", "high", host, f"leak:{label}:{_short_hash(tok)}",
                            f"Potential {label} exposed in client-visible response",
                            f"path={path} sample={redacted_tok}", fid,
                        )

        findings.sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), x["host"], x["rule"]))
        return findings


class ApiCartographer:
    """Zero-token API endpoint & JS client route mapper."""

    @classmethod
    def build_api_map(cls, flows: list[dict[str, Any]]) -> dict[str, Any]:
        endpoints: dict[tuple[str, str, str], dict[str, Any]] = {}
        graphql_ops: dict[tuple[str, str], int] = defaultdict(int)

        for f in flows:
            host = str(f.get("host") or "")
            method = str(f.get("method") or "GET").upper()
            path = str(f.get("path") or "/")
            tmpl = normalize_api_path(path)
            status = int(f.get("status") or 0)
            qkeys = [k for k in str(f.get("query_keys") or "").split(",") if k]
            gql = str(f.get("graphql_op") or "").strip()
            ctype = str(f.get("content_type") or "").split(";")[0].strip().lower()

            key = (host, method, tmpl)
            entry = endpoints.get(key)
            if entry is None:
                entry = {
                    "host": host,
                    "method": method,
                    "template": tmpl,
                    "hits": 0,
                    "statuses": set(),
                    "query_keys": set(),
                    "content_types": set(),
                    "sample_flow_id": int(f.get("id") or 0),
                }
                endpoints[key] = entry
            entry["hits"] += 1
            if status:
                entry["statuses"].add(status)
            entry["query_keys"].update(qkeys)
            if ctype:
                entry["content_types"].add(ctype)
            if gql:
                graphql_ops[(host, gql)] += 1

        serialized = [
            {
                "host": e["host"],
                "method": e["method"],
                "template": e["template"],
                "hits": e["hits"],
                "statuses": sorted(e["statuses"]),
                "query_keys": sorted(e["query_keys"])[:20],
                "content_types": sorted(e["content_types"])[:5],
                "sample_flow_id": e["sample_flow_id"],
            }
            for e in sorted(endpoints.values(), key=lambda x: (-x["hits"], x["host"], x["template"]))
        ]
        gql_list = [
            {"host": h, "operation": op, "hits": cnt}
            for (h, op), cnt in sorted(graphql_ops.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "endpoint_count": len(serialized),
            "endpoints": serialized[:150],
            "graphql_operations": gql_list[:60],
        }

    @classmethod
    def extract_js_endpoints(cls, flows: list[dict[str, Any]]) -> dict[str, Any]:
        observed_paths = {normalize_api_path(str(f.get("path") or "/")) for f in flows}
        discovered: dict[str, set[str]] = defaultdict(set)
        scanned_js = 0

        for f in flows:
            if scanned_js >= MAX_JS_FILES_SCAN:
                break
            ctype = str(f.get("content_type") or "").lower()
            path = str(f.get("path") or "")
            body = str(f.get("resp_body_preview") or "")
            if not body:
                continue
            if not ("javascript" in ctype or path.lower().endswith((".js", ".mjs"))):
                continue
            scanned_js += 1
            src_label = f"{f.get('host', '')}{path}"[:120]
            for m in _JS_ROUTE_RX.finditer(body):
                cand = m.group(1)
                low_c = cand.lower()
                if any(low_c.endswith(ext) for ext in STATIC_SKIP_EXTS):
                    continue
                if any(low_c.startswith(pfx) for pfx in _JS_INTERESTING_PREFIXES):
                    discovered[cand].add(src_label)

        routes = []
        for route, sources in sorted(discovered.items()):
            norm = normalize_api_path(route)
            routes.append({
                "route": route,
                "already_observed": norm in observed_paths,
                "sources": sorted(sources)[:3],
            })
        return {
            "js_files_scanned": scanned_js,
            "discovered_count": len(routes),
            "unvisited_count": sum(1 for r in routes if not r["already_observed"]),
            "routes": routes[:150],
        }


def build_har_export(flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a redacted HAR 1.2 archive from captured flows."""
    entries: list[dict[str, Any]] = []
    for f in reversed(flows):
        ts_iso = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(float(f.get("ts") or 0)))
        req_h = [{"name": k, "value": v} for k, v in (f.get("req_headers") or {}).items()]
        resp_h = [{"name": k, "value": v} for k, v in (f.get("resp_headers") or {}).items()]
        entry: dict[str, Any] = {
            "startedDateTime": ts_iso,
            "time": int(f.get("duration_ms") or 0),
            "request": {
                "method": str(f.get("method") or "GET"),
                "url": str(f.get("url") or ""),
                "httpVersion": "HTTP/1.1",
                "headers": req_h,
                "queryString": [],
                "headersSize": -1,
                "bodySize": len(str(f.get("req_body_preview") or "")),
            },
            "response": {
                "status": int(f.get("status") or 0),
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": resp_h,
                "content": {
                    "size": int(f.get("body_bytes") or 0),
                    "mimeType": str(f.get("content_type") or ""),
                    "text": str(f.get("resp_body_preview") or ""),
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": int(f.get("body_bytes") or 0),
            },
            "cache": {},
            "timings": {"send": 0, "wait": int(f.get("duration_ms") or 0), "receive": 0},
        }
        if f.get("req_body_preview"):
            entry["request"]["postData"] = {
                "mimeType": (f.get("req_headers") or {}).get("content-type", "text/plain"),
                "text": str(f.get("req_body_preview") or ""),
            }
        entries.append(entry)

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "BastionLab Aegis Passive Inspector", "version": "1.0"},
            "comment": "All Authorization, Cookie, Set-Cookie values, and sensitive tokens are redacted.",
            "entries": entries,
        }
    }


def _extract_graphql_op(req_body: str, url: str) -> str:
    if "graphql" not in url.lower() and "operationName" not in req_body:
        return ""
    try:
        obj = json.loads(req_body)
        if isinstance(obj, dict) and obj.get("operationName"):
            return str(obj["operationName"])[:128]
    except Exception:
        pass
    m = re.search(r'"operationName"\s*:\s*"([A-Za-z0-9_]{1,80})"', req_body)
    return m.group(1) if m else ""


class ProxyWorkbench:
    """High-level coordinator attached to `BrowserManager` inside `aegis-browser`."""

    def __init__(self, state_dir: Path) -> None:
        self.scope = ScopeGuard(state_dir)
        self.store = PassiveFlowStore(state_dir)

    def should_skip_static(self, url: str, status: int, resource_type: str) -> bool:
        if status >= 400:
            return False
        parsed = urllib.parse.urlparse(url)
        ext = Path(parsed.path.lower()).suffix
        if ext == ".map":
            return False
        if ext in STATIC_SKIP_EXTS:
            return True
        if resource_type in ("image", "font", "media", "stylesheet"):
            return True
        return False

    def record_raw_exchange(
        self,
        *,
        session_id: str,
        method: str,
        url: str,
        status: int,
        resource_type: str = "",
        req_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        resp_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        req_body: str = "",
        resp_body: str = "",
        body_bytes: int | None = None,
        duration_ms: int = 0,
    ) -> int | None:
        """Passively store an HTTP exchange ONLY if its host matches authorized ScopeGuard."""
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not self.scope.is_in_scope(url):
            return None
        if self.should_skip_static(url, status, resource_type):
            return None

        red_req_h, req_jwts, _ = redact_headers(req_headers or {})
        red_resp_h, resp_jwts, _ = redact_headers(resp_headers or {})
        ctype = red_resp_h.get("content-type", "")
        qkeys = sorted(set(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys()))
        gql_op = _extract_graphql_op(req_body, url)

        is_text = any(m in ctype.lower() for m in TEXT_CONTENT_MARKERS) or parsed.path.lower().endswith((".js", ".mjs", ".json", ".map"))
        actual_bytes = body_bytes if body_bytes is not None else len(resp_body.encode("utf-8", errors="ignore"))
        resp_preview = redact_body_preview(resp_body) if is_text else (f"[BINARY {actual_bytes}B]" if actual_bytes else "")

        rec = {
            "ts": time.time(),
            "session_id": session_id,
            "method": method.upper(),
            "url": url,
            "host": host,
            "path": parsed.path or "/",
            "query_keys": ",".join(qkeys[:25]),
            "status": int(status),
            "resource_type": resource_type,
            "content_type": ctype,
            "duration_ms": max(0, int(duration_ms)),
            "body_bytes": max(0, int(actual_bytes)),
            "req_headers": red_req_h,
            "resp_headers": red_resp_h,
            "req_body_preview": redact_body_preview(req_body, limit=MAX_REQ_BODY_CHARS),
            "resp_body_preview": resp_preview,
            "jwt_meta": req_jwts + resp_jwts,
            "graphql_op": gql_op,
        }
        return self.store.insert_flow(rec)

    async def capture_playwright_response(self, session_id: str, response: Any) -> int | None:
        """Async Playwright `page.on('response')` passive tap handler (never blocks page render)."""
        try:
            url = str(response.url or "")
            if not url.startswith(("http://", "https://")):
                return None
            if not self.scope.is_in_scope(url):
                return None

            req = response.request
            status = int(response.status)
            rtype = str(getattr(req, "resource_type", "") or "")
            if self.should_skip_static(url, status, rtype):
                return None

            method = str(req.method or "GET")
            try:
                req_headers = await req.all_headers()
            except Exception:
                req_headers = dict(getattr(req, "headers", {}) or {})
            try:
                resp_headers_list = await response.headers_array()
                resp_headers: list[tuple[str, str]] = [
                    (str(h.get("name", "")), str(h.get("value", "")))
                    for h in resp_headers_list
                ]
            except Exception:
                resp_headers = list((getattr(response, "headers", {}) or {}).items())

            req_body = ""
            try:
                post_data = req.post_data
                if isinstance(post_data, str):
                    req_body = post_data[:MAX_REQ_BODY_CHARS]
            except Exception:
                pass

            ctype = ""
            for k, v in resp_headers:
                if k.lower() == "content-type":
                    ctype = v.lower()
                    break

            resp_body = ""
            body_bytes = 0
            should_read_body = (
                status not in (204, 301, 302, 303, 304, 307, 308)
                and (
                    any(m in ctype for m in TEXT_CONTENT_MARKERS)
                    or urllib.parse.urlparse(url).path.lower().endswith((".js", ".mjs", ".json", ".map"))
                )
            )
            if should_read_body:
                try:
                    raw_bytes = await response.body()
                    body_bytes = len(raw_bytes)
                    if body_bytes <= 2 * 1024 * 1024:
                        resp_body = raw_bytes[: MAX_BODY_PREVIEW_CHARS * 2].decode("utf-8", errors="replace")
                except Exception:
                    pass

            duration_ms = 0
            try:
                timing = req.timing
                if isinstance(timing, dict) and timing.get("responseEnd", -1) > 0:
                    duration_ms = int(timing["responseEnd"])
            except Exception:
                pass

            return self.record_raw_exchange(
                session_id=session_id,
                method=method,
                url=url,
                status=status,
                resource_type=rtype,
                req_headers=req_headers,
                resp_headers=resp_headers,
                req_body=req_body,
                resp_body=resp_body,
                body_bytes=body_bytes,
                duration_ms=duration_ms,
            )
        except Exception:
            return None

    def status_report(self) -> dict[str, Any]:
        return {
            "scope": self.scope.snapshot(),
            "store": self.store.stats(),
        }
