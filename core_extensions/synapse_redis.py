"""Zero-Dependency RESP2 + Lua Synapse Client for Jenny's Cognitive & Affective Engine."""

from __future__ import annotations

import math
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

# Atomic Redis Lua script for continuous-time exponential affect decay + event impulses:
#   E_i(t) = clamp_[0, 1]( E_i(t0) * exp(-lambda_i * dt) + impulse_i )
LUA_AFFECT_UPDATE = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local d_anger = tonumber(ARGV[2])
local d_excitement = tonumber(ARGV[3])
local d_happiness = tonumber(ARGV[4])
local d_boredom = tonumber(ARGV[5])
local idle_s = tonumber(ARGV[6])

local t0 = tonumber(redis.call('HGET', key, 'updated_ts') or now)
local dt = math.max(0.0, now - t0)

local anger = tonumber(redis.call('HGET', key, 'anger') or '0.10')
local excitement = tonumber(redis.call('HGET', key, 'excitement') or '0.45')
local happiness = tonumber(redis.call('HGET', key, 'happiness') or '0.50')
local boredom = tonumber(redis.call('HGET', key, 'boredom') or '0.05')

-- Half-lives: anger=20m (1200s), excitement=3h (10800s), happiness=6h (21600s)
local ln2 = 0.69314718056
anger = anger * math.exp(-ln2 * dt / 1200.0) + d_anger
excitement = excitement * math.exp(-ln2 * dt / 10800.0) + d_excitement
happiness = happiness * math.exp(-ln2 * dt / 21600.0) + d_happiness

if idle_s > 600.0 then
    -- Saturation growth during idle periods (tau = 4h = 14400s)
    local target = 1.0 - (1.0 - boredom) * math.exp(-math.min(idle_s, 43200.0) / 14400.0)
    boredom = target + d_boredom
else
    boredom = boredom * math.exp(-ln2 * dt / 3600.0) + d_boredom
end

local function clamp(v)
    if v < 0.0 then return 0.0 end
    if v > 1.0 then return 1.0 end
    return v
end

anger = clamp(anger)
excitement = clamp(excitement)
happiness = clamp(happiness)
boredom = clamp(boredom)

redis.call('HSET', key,
    'updated_ts', tostring(now),
    'anger', string.format('%.4f', anger),
    'excitement', string.format('%.4f', excitement),
    'happiness', string.format('%.4f', happiness),
    'boredom', string.format('%.4f', boredom)
)
return {
    string.format('%.4f', boredom),
    string.format('%.4f', excitement),
    string.format('%.4f', anger),
    string.format('%.4f', happiness)
}
"""


def _resolve_synapse_password() -> str:
    env_p = os.environ.get("SYNAPSE_REDIS_PASS", "").strip()
    if env_p:
        return env_p
    for cand in (
        Path("/home/nanobot/.nanobot/workspace/.synapse_token"),
        Path("${BASTION_DIR:-/opt/bastionlab}/data/workspace/.synapse_token"),
    ):
        if cand.is_file():
            try:
                return cand.read_text(encoding="utf-8").strip()
            except OSError:
                pass
    for env_file in (Path("${BASTION_DIR:-/opt/bastionlab}/.env"),):
        if env_file.is_file():
            try:
                for line in env_file.read_text(encoding="utf-8").splitlines():
                    if line.startswith("SYNAPSE_REDIS_PASS="):
                        return line.split("=", 1)[1].strip().strip('"').strip("'")
            except OSError:
                pass
    return ""


class SynapseRedisError(RuntimeError):
    """Raised when Redis returns an error reply or connection fails."""


class SynapseRedisClient:
    """Thread-safe, sub-millisecond pure-Python RESP2 client with circuit-breaker & pipelining."""

    _CIRCUIT_COOLDOWN_S = 5.0
    _MAX_LINE_BYTES = 65_536
    _MAX_BULK_BYTES = 4 * 1024 * 1024
    _MAX_ARRAY_LEN = 4096
    _MAX_RESP_DEPTH = 16

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        password: str | None = None,
        timeout: float = 0.25,
    ) -> None:
        self.host = host or os.environ.get("SYNAPSE_REDIS_HOST", "synapse-redis")
        self.port = int(port or os.environ.get("SYNAPSE_REDIS_PORT", "6379"))
        self.password = password if password is not None else _resolve_synapse_password()
        self.timeout = timeout
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._reader: Any = None
        self._down_until: float = 0.0

    def close(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)
        reader = sock.makefile("rb")
        self._sock = sock
        self._reader = reader
        if self.password:
            self._send_raw("AUTH", self.password)
            reply = self._read_reply()
            if reply != "OK":
                self.close()
                raise SynapseRedisError(f"Redis AUTH failed: {reply}")
        self._down_until = 0.0

    @staticmethod
    def _encode_cmd(*args: object) -> bytes:
        chunks = [f"*{len(args)}\r\n".encode("ascii")]
        for a in args:
            b = a if isinstance(a, bytes) else str(a).encode("utf-8")
            chunks.append(f"${len(b)}\r\n".encode("ascii"))
            chunks.append(b)
            chunks.append(b"\r\n")
        return b"".join(chunks)

    def _send_raw(self, *args: object) -> None:
        if self._sock is None:
            raise ConnectionError("Not connected")
        self._sock.sendall(self._encode_cmd(*args))

    def _read_exact(self, length: int) -> bytes:
        buf = bytearray()
        while len(buf) < length:
            chunk = self._reader.read(length - len(buf))
            if not chunk:
                raise ConnectionError("Truncated RESP bulk payload from Redis")
            buf.extend(chunk)
        return bytes(buf)

    def _read_reply(self, _depth: int = 0) -> Any:
        if _depth > self._MAX_RESP_DEPTH:
            self.close()
            raise SynapseRedisError(f"RESP2 nesting depth exceeded ({self._MAX_RESP_DEPTH})")
        line = self._reader.readline(self._MAX_LINE_BYTES + 1)
        if not line or len(line) > self._MAX_LINE_BYTES or not line.endswith(b"\r\n"):
            self.close()
            raise ConnectionError("EOF, oversized line, or malformed RESP line from Redis")
        prefix = line[:1]
        payload = line[1:-2]
        if prefix == b"+":
            return payload.decode("utf-8", "replace")
        if prefix == b"-":
            raise SynapseRedisError(payload.decode("utf-8", "replace"))
        if prefix == b":":
            return int(payload)
        if prefix == b"$":
            length = int(payload)
            if length < 0:
                return None
            if length > self._MAX_BULK_BYTES:
                self.close()
                raise SynapseRedisError(f"RESP2 bulk reply exceeds safety limit ({length} > {self._MAX_BULK_BYTES})")
            data = self._read_exact(length)
            crlf = self._read_exact(2)
            if crlf != b"\r\n":
                self.close()
                raise ConnectionError("Missing CRLF terminator on bulk reply")
            return data.decode("utf-8", "replace")
        if prefix == b"*":
            count = int(payload)
            if count < 0:
                return None
            if count > self._MAX_ARRAY_LEN:
                self.close()
                raise SynapseRedisError(f"RESP2 array reply exceeds safety limit ({count} > {self._MAX_ARRAY_LEN})")
            return [self._read_reply(_depth + 1) for _ in range(count)]
        self.close()
        raise SynapseRedisError(f"Unexpected RESP prefix: {prefix!r}")

    def execute(self, *args: object) -> Any:
        with self._lock:
            now_m = time.monotonic()
            if now_m < self._down_until:
                raise SynapseRedisError("Synapse Redis circuit open (fast fallback active)")
            for attempt in range(2):
                try:
                    if self._sock is None:
                        self._connect()
                    self._send_raw(*args)
                    return self._read_reply()
                except SynapseRedisError:
                    raise
                except BaseException as exc:
                    self.close()
                    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                        raise
                    if attempt == 1:
                        self._down_until = time.monotonic() + self._CIRCUIT_COOLDOWN_S
                        raise SynapseRedisError(f"Redis unreachable ({self.host}:{self.port}): {exc}") from exc

    def pipeline(self, commands: list[tuple[object, ...]]) -> list[Any]:
        """Execute multiple RESP2 commands in a single TCP roundtrip."""
        if not commands:
            return []
        with self._lock:
            now_m = time.monotonic()
            if now_m < self._down_until:
                raise SynapseRedisError("Synapse Redis circuit open (fast fallback active)")
            payload = b"".join(self._encode_cmd(*cmd) for cmd in commands)
            for attempt in range(2):
                try:
                    if self._sock is None:
                        self._connect()
                    assert self._sock is not None
                    self._sock.sendall(payload)
                    results: list[Any] = []
                    first_err: SynapseRedisError | None = None
                    for _ in commands:
                        try:
                            results.append(self._read_reply())
                        except SynapseRedisError as rerr:
                            results.append(None)
                            if first_err is None:
                                first_err = rerr
                    if first_err is not None:
                        raise first_err
                    return results
                except SynapseRedisError:
                    raise
                except BaseException as exc:
                    self.close()
                    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                        raise
                    if attempt == 1:
                        self._down_until = time.monotonic() + self._CIRCUIT_COOLDOWN_S
                        raise SynapseRedisError(f"Redis pipeline unreachable ({self.host}:{self.port}): {exc}") from exc

    # --- High-level Cognitive Primitives ---

    def ping(self) -> bool:
        try:
            return self.execute("PING") == "PONG"
        except Exception:
            return False

    def xadd(self, stream: str, fields: dict[str, object], maxlen: int = 2000) -> str:
        flat: list[object] = ["XADD", stream, "MAXLEN", "~", maxlen, "*"]
        for k, v in fields.items():
            flat.append(str(k))
            flat.append(str(v))
        return str(self.execute(*flat))

    def xrevrange(self, stream: str, count: int = 25) -> list[tuple[str, dict[str, str]]]:
        raw = self.execute("XREVRANGE", stream, "+", "-", "COUNT", count) or []
        out: list[tuple[str, dict[str, str]]] = []
        for entry in raw:
            if isinstance(entry, list) and len(entry) == 2:
                eid = str(entry[0])
                kv_list = entry[1] if isinstance(entry[1], list) else []
                fmap = {str(kv_list[i]): str(kv_list[i + 1]) for i in range(0, len(kv_list) - 1, 2)}
                out.append((eid, fmap))
        return out

    def hset(self, key: str, mapping: dict[str, object]) -> int:
        if not mapping:
            return 0
        flat: list[object] = ["HSET", key]
        for k, v in mapping.items():
            flat.append(str(k))
            flat.append(str(v))
        return int(self.execute(*flat))

    def hgetall(self, key: str) -> dict[str, str]:
        raw = self.execute("HGETALL", key) or []
        return {str(raw[i]): str(raw[i + 1]) for i in range(0, len(raw) - 1, 2)}

    def sadd(self, key: str, *members: object, ttl_s: int | None = None) -> int:
        if not members:
            return 0
        added = int(self.execute("SADD", key, *[str(m) for m in members]))
        if ttl_s:
            self.execute("EXPIRE", key, int(ttl_s))
        return added

    def sinter(self, *keys: str) -> set[str]:
        if not keys:
            return set()
        raw = self.execute("SINTER", *keys) or []
        return {str(x) for x in raw}

    def zadd(self, key: str, score: float, member: str, ttl_s: int | None = None) -> int:
        res = int(self.execute("ZADD", key, f"{score:.4f}", member))
        if ttl_s:
            self.execute("EXPIRE", key, int(ttl_s))
        return res

    def zincrby(self, key: str, delta: float, member: str) -> float:
        return float(self.execute("ZINCRBY", key, f"{delta:.4f}", member))

    def zrevrange(self, key: str, start: int = 0, stop: int = 9) -> list[tuple[str, float]]:
        raw = self.execute("ZREVRANGE", key, start, stop, "WITHSCORES") or []
        return [(str(raw[i]), float(raw[i + 1])) for i in range(0, len(raw) - 1, 2)]

    def set_dedup(self, key: str, value: str = "1", ttl_s: int = 604800) -> bool:
        """Atomic SET NX EX deduplicator (returns True if newly seen, False if duplicate)."""
        res = self.execute("SET", key, value, "NX", "EX", int(ttl_s))
        return res == "OK"

    def eval_lua(self, script: str, keys: list[str], args: list[object]) -> Any:
        return self.execute("EVAL", script, len(keys), *keys, *[str(a) for a in args])

    def update_affect_decay(
        self,
        *,
        d_anger: float = 0.0,
        d_excitement: float = 0.0,
        d_happiness: float = 0.0,
        d_boredom: float = 0.0,
        idle_s: float = 0.0,
        key: str = "synapse:affect",
    ) -> dict[str, float]:
        res = self.eval_lua(
            LUA_AFFECT_UPDATE,
            [key],
            [time.time(), d_anger, d_excitement, d_happiness, d_boredom, idle_s],
        )
        return {
            "boredom": float(res[0]),
            "excitement": float(res[1]),
            "anger": float(res[2]),
            "happiness": float(res[3]),
        }


_SHARED_CLIENT: SynapseRedisClient | None = None
_SHARED_LOCK = threading.Lock()


def get_synapse_client() -> SynapseRedisClient:
    global _SHARED_CLIENT
    with _SHARED_LOCK:
        if _SHARED_CLIENT is None:
            _SHARED_CLIENT = SynapseRedisClient()
        return _SHARED_CLIENT


def fallback_affect_decay(
    prev_emotions: dict[str, float],
    prev_ts: float,
    *,
    d_anger: float = 0.0,
    d_excitement: float = 0.0,
    d_happiness: float = 0.0,
    d_boredom: float = 0.0,
    idle_s: float = 0.0,
) -> dict[str, float]:
    """Pure-Python mirror of LUA_AFFECT_UPDATE so Jenny has 100% graceful fallback if Redis is down."""
    now = time.time()
    dt = max(0.0, now - (prev_ts or now))
    ln2 = 0.69314718056
    anger = float(prev_emotions.get("anger", 0.10)) * math.exp(-ln2 * dt / 1200.0) + d_anger
    excitement = float(prev_emotions.get("excitement", 0.45)) * math.exp(-ln2 * dt / 10800.0) + d_excitement
    happiness = float(prev_emotions.get("happiness", 0.50)) * math.exp(-ln2 * dt / 21600.0) + d_happiness
    b0 = float(prev_emotions.get("boredom", 0.05))
    if idle_s > 600.0:
        boredom = (1.0 - (1.0 - b0) * math.exp(-min(idle_s, 43200.0) / 14400.0)) + d_boredom
    else:
        boredom = b0 * math.exp(-ln2 * dt / 3600.0) + d_boredom
    return {
        "boredom": round(min(1.0, max(0.0, boredom)), 4),
        "excitement": round(min(1.0, max(0.0, excitement)), 4),
        "anger": round(min(1.0, max(0.0, anger)), 4),
        "happiness": round(min(1.0, max(0.0, happiness)), 4),
    }
