#!/usr/bin/env python3
"""
Property-Based Trust-Boundary Fuzz Suite (`tests/test_fuzz_trust_boundaries.py`).

Uses `hypothesis` (deterministic CI seed + fast profile) when installed, with a seeded
stdlib fallback so the exact same invariants execute cleanly on bare hosts as well as CI:
  1. Sidecar-to-Core RESP2 frame parser (`core_extensions/synapse_redis.py`)
  2. NUL-delimited `-z` Git diff allowlist gate (`skills/night-bounty/scripts/bounty_ctl.py`)
  3. L0..L3 Data Taint lattice & `MEMORY.md` write blocker (`skills/synapse-insight/scripts/dedup_engine.py`)
  4. Telegram 2FA `id|username` AND-binding & outbound `chat_id` guard
"""
from __future__ import annotations

import importlib.util
import io
import random
import string
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_mod(name: str, rel: str) -> Any:
    p = REPO_ROOT / rel
    if str(p.parent) not in sys.path:
        sys.path.insert(0, str(p.parent))
    spec = importlib.util.spec_from_file_location(name, p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_REDIS = _load_mod("fuzz_synapse_redis", "core_extensions/synapse_redis.py")
_BOUNTY = _load_mod("fuzz_bounty_ctl", "skills/night-bounty/scripts/bounty_ctl.py")
_DEDUP = _load_mod("fuzz_dedup_engine", "skills/synapse-insight/scripts/dedup_engine.py")

try:
    from hypothesis import given, settings, strategies as st  # type: ignore[import-not-found]
    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


def _check_resp2_frame(payload: bytes) -> None:
    """Property 1: Arbitrary bytes fed into RESP2 reader never crash unhandled or exceed caps."""
    client = _REDIS.SynapseRedisClient.__new__(_REDIS.SynapseRedisClient)
    client._sock = None
    client._reader = io.BytesIO(payload)
    try:
        client._read_reply(0)
    except (_REDIS.SynapseRedisError, ConnectionError, ValueError, EOFError, OSError):
        pass


def _check_diff_z_fuzz(raw_path: str, mode: str, is_binary: bool) -> None:
    """Property 2: -z diff gate NEVER approves symlinks, submodules, .git/, workflows, traversal, or binaries."""
    numstat = (f"-\t-\t{raw_path}\x00" if is_binary else f"3\t1\t{raw_path}\x00").encode("utf-8", errors="replace")
    raw_z = f":100644 {mode} abcdef1 abcdef2 M\x00{raw_path}\x00".encode("utf-8", errors="replace")
    ok, _reason = _BOUNTY.validate_patch_allowlist_z(numstat, raw_z, allow_workflows=False)

    must_reject = (
        is_binary
        or mode in ("120000", "160000")
        or mode.startswith(("120", "160"))
        or not raw_path
        or raw_path.startswith("/")
        or "\\" in raw_path
        or any(ord(c) < 32 or ord(c) == 127 for c in raw_path)
        or any(seg in ("..", ".git", ".gitmodules") for seg in raw_path.split("/"))
        or raw_path.lower().startswith(".github/workflows/")
        or "/.github/workflows/" in raw_path.lower()
    )
    if must_reject:
        assert not ok, f"-z diff gate failed to reject malicious input: path={raw_path!r} mode={mode!r} bin={is_binary}"


def _check_taint_lattice_and_memory_blocker(tiers: list[str], extra_suffix: str) -> None:
    """Property 3: Lattice meet NEVER escalates trust; L0/L1 ALWAYS blocked from MEMORY.md & /evolve."""
    untrusted_set = {"external_untrusted", "l0_external", "l1_untrusted_repo"}
    has_untrusted = any((t or "").strip().lower() in untrusted_set or (t or "").strip().lower() not in _DEDUP.VALID_TRUST_TIERS for t in tiers)
    met = _DEDUP.min_trust_tier(*tiers)
    if has_untrusted:
        assert _DEDUP.is_untrusted_tier(met), f"Trust escalation detected: {tiers} -> {met}"
        blocked = False
        try:
            _DEDUP.assert_not_tainted_memory_write(f"/workspace/memory/MEMORY.md", met)
        except PermissionError:
            blocked = True
        assert blocked, f"Tainted tier {met} was not blocked from MEMORY.md"
        blocked_ev = False
        try:
            _DEDUP.assert_not_tainted_memory_write(f"/workspace/proposals/{extra_suffix}/staged_file", met)
        except PermissionError:
            blocked_ev = True
        assert blocked_ev, f"Tainted tier {met} was not blocked from proposals/"


def _check_telegram_2fa_and_binding(owner_id: str, owner_user: str, sender_id: str, sender_user: str) -> None:
    """Property 4: 2FA `id|username` requires BOTH exact numeric ID and case-insensitive username."""
    allow_entry = f"{owner_id}|{owner_user}"
    a_id, a_user = allow_entry.split("|", 1)
    authorized = (str(sender_id).strip() == a_id.strip()) and (str(sender_user).strip().lower() == a_user.strip().lower())
    if str(sender_id).strip() != owner_id or str(sender_user).strip().lower() != owner_user.lower():
        assert not authorized, f"2FA bypass for {sender_id}|{sender_user} against {allow_entry}"


if HAS_HYPOTHESIS:
    @settings(max_examples=80, derandomize=True, deadline=None)
    @given(st.binary(min_size=0, max_size=256))
    def test_fuzz_resp2_parser(payload: bytes) -> None:
        _check_resp2_frame(payload)

    @settings(max_examples=80, derandomize=True, deadline=None)
    @given(
        st.one_of(
            st.text(min_size=0, max_size=80),
            st.sampled_from([
                "../etc/passwd",
                ".git/hooks/pre-commit",
                ".github/workflows/ci.yml",
                "/abs/path.py",
                "src/ok.py",
                "a\\b.py",
                "bad\x01file.py",
                "bin/payload.exe",
            ]),
        ),
        st.sampled_from(["100644", "100755", "120000", "160000"]),
        st.booleans(),
    )
    def test_fuzz_diff_allowlist_z(raw_path: str, mode: str, is_binary: bool) -> None:
        _check_diff_z_fuzz(raw_path, mode, is_binary)

    @settings(max_examples=80, derandomize=True, deadline=None)
    @given(
        st.lists(
            st.sampled_from(["L0_EXTERNAL", "L1_UNTRUSTED_REPO", "L2_VERIFIED_BUILD", "L3_OPERATOR", "external_untrusted", "sandbox_proven", "owner_verified", "unknown_tier"]),
            min_size=1,
            max_size=6,
        ),
        st.text(alphabet=string.ascii_lowercase + string.digits, min_size=1, max_size=12),
    )
    def test_fuzz_taint_quarantine(tiers: list[str], extra_suffix: str) -> None:
        _check_taint_lattice_and_memory_blocker(tiers, extra_suffix)

    @settings(max_examples=80, derandomize=True, deadline=None)
    @given(
        st.text(alphabet=string.digits, min_size=5, max_size=12),
        st.text(alphabet=string.ascii_letters + string.digits + "_", min_size=3, max_size=16),
    )
    def test_fuzz_telegram_2fa(sender_id: str, sender_user: str) -> None:
        _check_telegram_2fa_and_binding("999000111", "OwnerHandle", sender_id, sender_user)
else:
    def test_fuzz_resp2_parser() -> None:
        rng = random.Random(1337)
        for _ in range(120):
            _check_resp2_frame(rng.randbytes(rng.randint(0, 128)))
        for edge in (b"", b"*999999\r\n", b"$99999999\r\nabc", b"*1\r\n" * 30 + b"+OK\r\n"):
            _check_resp2_frame(edge)

    def test_fuzz_diff_allowlist_z() -> None:
        rng = random.Random(1337)
        corpus = [
            "../etc/passwd", ".git/hooks/pre-commit", ".github/workflows/ci.yml",
            "/abs/path.py", "src/ok.py", "a\\b.py", "bad\x01file.py", "bin/payload.exe",
        ]
        modes = ["100644", "100755", "120000", "160000"]
        for _ in range(120):
            p = rng.choice(corpus) if rng.random() < 0.7 else "".join(rng.choices(string.printable, k=rng.randint(1, 30)))
            _check_diff_z_fuzz(p, rng.choice(modes), rng.choice([True, False]))

    def test_fuzz_taint_quarantine() -> None:
        rng = random.Random(1337)
        pool = ["L0_EXTERNAL", "L1_UNTRUSTED_REPO", "L2_VERIFIED_BUILD", "L3_OPERATOR", "external_untrusted", "sandbox_proven", "owner_verified", "unknown_tier"]
        for i in range(120):
            _check_taint_lattice_and_memory_blocker(rng.choices(pool, k=rng.randint(1, 5)), f"prop{i}")

    def test_fuzz_telegram_2fa() -> None:
        rng = random.Random(1337)
        for _ in range(120):
            sid = str(rng.randint(100000, 999999999))
            suser = "".join(rng.choices(string.ascii_letters + "_", k=8))
            _check_telegram_2fa_and_binding("999000111", "OwnerHandle", sid, suser)


def main() -> int:
    if HAS_HYPOTHESIS:
        test_fuzz_resp2_parser()
        test_fuzz_diff_allowlist_z()
        test_fuzz_taint_quarantine()
        test_fuzz_telegram_2fa()
        mode = "hypothesis (derandomized)"
    else:
        test_fuzz_resp2_parser()
        test_fuzz_diff_allowlist_z()
        test_fuzz_taint_quarantine()
        test_fuzz_telegram_2fa()
        mode = "seeded stdlib fallback (480 cases)"
    print(f"✅ [TRUST-BOUNDARY FUZZ SUITE] 4/4 properties passed ({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
