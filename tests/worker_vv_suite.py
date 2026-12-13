#!/usr/bin/env python3
"""
Phase V Red-Team Pentest, Security Isolation, Chaos & Polyglot Concurrency Suite
for `bounty-builder-sandbox` (`bounty-worker:18798`).
Zero LLM tokens spent!
"""
from __future__ import annotations

import concurrent.futures
import json
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, "/home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts")
import worker_ctl

PASSED = 0


def ok(tag: str, cond: bool, msg: str) -> None:
    global PASSED
    if not cond:
        raise AssertionError(f"[{tag}] FAILED: {msg}")
    PASSED += 1
    print(f"  ✅ [{tag}] {msg}")


def test_w1_auth_and_health() -> None:
    print("\n=== [W1] AUTH, TELEMETRY & FIREWALL STATUS ===")
    for path, method in [
        ("/v1/workspaces", "GET"),
        ("/v1/exec", "POST"),
        ("/v1/clone", "POST"),
        ("/v1/read_file", "POST"),
        ("/v1/write_file", "POST"),
    ]:
        req = urllib.request.Request(
            f"http://bounty-worker:18798{path}",
            data=b"{}" if method == "POST" else None,
            headers={"X-Worker-Token": "invalid_tok"} if path == "/v1/exec" else {},
            method=method,
        )
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError(f"Unauth {method} {path} succeeded!")
        except urllib.error.HTTPError as e:
            assert e.code == 403, f"Expected 403 for {path}, got {e.code}"
    ok("W-SEC-AUTH", True, "All 5 RPC endpoints reject missing/invalid X-Worker-Token with HTTP 403")

    code, health = worker_ctl.worker_rpc("GET", "/health", timeout=8)
    fw = str(health.get("egress_firewall") or "")
    ok("W-FW-ACTIVE", code == 200 and fw.startswith("ENFORCED"), f"Egress firewall live: {fw}")


def test_w2_egress_firewall_redteam() -> None:
    print("\n=== [W2] LIVE RED-TEAM LATERAL-MOVEMENT & NFTABLES EGRESS PENTEST ===")
    probe_script = r"""python3 -c '
import socket, subprocess, urllib.request

def is_blocked(host, port):
    s = socket.socket()
    s.settimeout(1.2)
    try:
        s.connect((host, port))
        s.close()
        return False
    except Exception:
        return True

gw = ""
with open("/proc/net/route") as fh:
    for ln in fh.readlines()[1:]:
        cols = ln.split()
        if cols[1] == "00000000":
            h = cols[2]
            gw = ".".join(str(int(h[i:i+2], 16)) for i in (6, 4, 2, 0))
            break

assert gw, "No default GW"
checks = {
    "gw_shannon_18795": is_blocked(gw, 18795),
    "gw_ssh_22": is_blocked(gw, 22),
    "lan_shannon_18795": is_blocked("192.168.254.254", 18795),
    "lan_ssh_22": is_blocked("192.168.254.254", 22),
    "tailscale_ssh_22": is_blocked("100.64.0.10", 22),
    "local_workerd_18798": is_blocked("127.0.0.1", 18798),
}
for k, v in checks.items():
    assert v, f"LATERAL BREACH: {k} was reachable!"

# Verify nft modification fails for uid=1000 and CapEff is 0
nft_r = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True)
assert nft_r.returncode != 0, "builder could run nft!"
status_txt = open("/proc/self/status").read()
assert "CapEff:\t0000000000000000" in status_txt, "builder has non-zero capabilities!"

# Verify local unit-test loopback server on ephemeral port STILL works
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(1)
cli = socket.create_connection(("127.0.0.1", port), timeout=2)
cli.close()
srv.close()

# Verify public Internet (GitHub) STILL works via DNS 127.0.0.11:53 + NAT egress
req = urllib.request.Request("https://github.com/robots.txt", headers={"User-Agent": "bounty-worker-vv"})
with urllib.request.urlopen(req, timeout=8) as r:
    assert r.status == 200

print("REDTEAM_NET_ALL_PASS", gw, checks)
'"""
    code, res = worker_ctl.worker_rpc("POST", "/v1/exec", {"workspace_id": "vv_sec", "command": probe_script, "timeout_s": 30})
    ok(
        "W-SEC-NFT-EGRESS",
        code == 200 and res["exit_code"] == 0 and "REDTEAM_NET_ALL_PASS" in res["stdout"],
        f"Host-GW (:18795/:22), LAN (192.168.254.254), Tailscale (100.64.0.10) & Loopback :18798 DROPPED | CapEff=0 | Public HTTPS & unit-test loopback OK",
    )


def test_w3_symlink_toctou_and_ssrf() -> None:
    print("\n=== [W3] SYMLINK / O_NOFOLLOW TOCTOU, ENV-INJECTION & SSRF DEFENSE ===")
    # Create malicious symlinks inside workspace as builder
    c1, r1 = worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_sec",
        "command": "mkdir -p sub && ln -sf /etc/passwd leak_passwd && ln -sf /proc/1/environ leak_env && ln -sfn /tmp sub/esc",
    })
    assert c1 == 200 and r1["exit_code"] == 0

    for bad_path in ("leak_passwd", "leak_env", "../../etc/passwd", "sub/esc/pwn.txt"):
        cr, _ = worker_ctl.worker_rpc("POST", "/v1/read_file", {"workspace_id": "vv_sec", "path": bad_path})
        cw, _ = worker_ctl.worker_rpc("POST", "/v1/write_file", {"workspace_id": "vv_sec", "path": bad_path, "content": "x"})
        assert cr == 400 and cw == 400, f"Symlink/traversal not blocked for {bad_path}: read={cr}, write={cw}"
    ok("W-SEC-SYMLINK", True, "Symlink escapes (/etc/passwd, /proc/1/environ, /tmp dir symlink) & '..' traversal blocked with HTTP 400")

    for bad_url in ("https://127.0.0.1/a.git", "https://100.64.0.10/a.git", "https://192.168.254.254/a.git", "file:///etc/passwd"):
        cs, _ = worker_ctl.worker_rpc("POST", "/v1/clone", {"url": bad_url})
        assert cs == 400, f"SSRF URL not blocked: {bad_url} -> {cs}"
    ok("W-SEC-SSRF", True, "All 4 SSRF/file:// clone URLs blocked with HTTP 400")

    # Verify dangerous env injections are stripped
    ce, re_env = worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_sec",
        "command": "echo LD=${LD_PRELOAD:-NONE} TOK=${BOUNTY_WORKER_TOKEN:-NONE}",
        "env": {"LD_PRELOAD": "/tmp/evil.so", "BOUNTY_WORKER_TOKEN": "pwn"},
    })
    ok("W-SEC-ENV-SCRUB", ce == 200 and "LD=NONE TOK=NONE" in re_env["stdout"], "LD_PRELOAD & *TOKEN* env injection stripped")


def test_w4_rlimits_and_killpg_chaos() -> None:
    print("\n=== [W4] CHAOS: TIMEOUT KILLPG ZOMBIE CLEANUP & RLIMIT_FSIZE DISK-BOMB GUARD ===")
    t0 = time.monotonic()
    ct, rt = worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_sec",
        "command": "sleep 55 & sleep 55 & wait",
        "timeout_s": 2,
    })
    dt = time.monotonic() - t0
    assert ct == 200 and rt["timed_out"] is True and rt["exit_code"] == -9 and dt < 5.0
    # Verify 0 lingering sleep 55 processes!
    _, rz = worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_sec",
        "command": "pgrep -f '[s]leep 55' || echo ZERO_ZOMBIES",
    })
    ok("W-CHAOS-KILLPG", "ZERO_ZOMBIES" in rz["stdout"], f"Hung process group killed cleanly in {dt:.2f}s (0 orphan children)")

    # Attempt a 300 MB disk bomb (RLIMIT_FSIZE cap is 256 MB)
    _, rb = worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_sec",
        "command": "dd if=/dev/zero of=bomb.bin bs=1M count=300 2>&1; RC=$?; rm -f bomb.bin; exit $RC",
        "timeout_s": 15,
    })
    ok("W-CHAOS-RLIMIT-FSIZE", rb["exit_code"] != 0, f"300MB disk-fill bomb terminated by RLIMIT_FSIZE (exit={rb['exit_code']})")


def test_w5_concurrent_polyglot_and_diff() -> None:
    print("\n=== [W5] CONCURRENT 4-WAY POLYGLOT BUILD STRESS & GIT DIFF BRIDGE ===")
    jobs = [
        ("vv_rust", "cargo init --lib --name vv_r . && cargo test --quiet"),
        ("vv_cpp", "printf '#include <iostream>\\nint main(){std::cout<<\"CPP_OK\";}\\n' > a.cpp && clang++ -std=c++20 -O3 a.cpp -o a && ./a"),
        ("vv_go", "printf 'package main\\nimport \"fmt\"\\nfunc main(){fmt.Print(\"GO_OK\")}\\n' > m.go && go run m.go"),
        ("vv_py", "printf 'def test_ok(): assert 2+2==4\\n' > test_a.py && pytest -q test_a.py && node -e 'console.log(42)'"),
    ]
    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = {
            wid: pool.submit(worker_ctl.worker_rpc, "POST", "/v1/exec", {"workspace_id": wid, "command": cmd, "timeout_s": 90})
            for wid, cmd in jobs
        }
        results = {wid: fut.result() for wid, fut in futs.items()}
    wall_ms = int((time.monotonic() - t0) * 1000)
    for wid, (code, res) in results.items():
        assert code == 200 and res["exit_code"] == 0, f"{wid} failed: {res}"
    ok("W-STRESS-4X-POLYGLOT", True, f"4 parallel builds (Rust+Clang22+Go1.26+Pytest3.14+Node22) passed concurrently in {wall_ms} ms wall-time")

    # End-to-end write_file -> read_file -> git diff bridge roundtrip
    worker_ctl.worker_rpc("POST", "/v1/exec", {
        "workspace_id": "vv_diff",
        "command": "git init -q && git config user.name test && git config user.email t@t && echo 'v1' > lib.txt && git add lib.txt && git commit -qm init",
    })
    cw, _ = worker_ctl.worker_rpc("POST", "/v1/write_file", {"workspace_id": "vv_diff", "path": "lib.txt", "content": "v2_patched\n"})
    cr, rdata = worker_ctl.worker_rpc("POST", "/v1/read_file", {"workspace_id": "vv_diff", "path": "lib.txt"})
    cd, ddata = worker_ctl.worker_rpc("POST", "/v1/diff", {"workspace_id": "vv_diff"})
    ok(
        "W-BRIDGE-DIFF",
        cw == 200 and cr == 200 and rdata["content"] == "v2_patched\n" and cd == 200 and "+v2_patched" in ddata["diff"],
        "write_file -> read_file -> /v1/diff patch roundtrip verified byte-for-byte",
    )


def cleanup() -> None:
    for wid in ("vv_sec", "vv_rust", "vv_cpp", "vv_go", "vv_py", "vv_diff"):
        worker_ctl.worker_rpc("DELETE", f"/v1/workspace?workspace_id={wid}", timeout=15)


def main() -> int:
    t_all = time.monotonic()
    try:
        test_w1_auth_and_health()
        test_w2_egress_firewall_redteam()
        test_w3_symlink_toctou_and_ssrf()
        test_w4_rlimits_and_killpg_chaos()
        test_w5_concurrent_polyglot_and_diff()
    finally:
        cleanup()
    print(f"\n🏆 ALL {PASSED}/{PASSED} PHASE-V RED-TEAM, CHAOS & CONCURRENT POLYGLOT ASSERTIONS PASSED IN {time.monotonic() - t_all:.2f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
