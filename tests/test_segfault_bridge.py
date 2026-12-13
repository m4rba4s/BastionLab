#!/usr/bin/env python3
"""
Unit Tests + Opt-In Live Smoke Test (`RUN_SEGFAULT_LIVE=1`) for `bounty_worker/segfault_bridge.py`.

Default run (`python3 -B tests/test_segfault_bridge.py`):
  - 100% offline / zero network / mocked SSH & subprocess.
  - Verifies hardened SSH flags, loopback-only SOCKS5 binding, MOTD isolation via warmed
    ControlMaster (`-T -q`), head+tail truncation, timeouts & auto-reconnect, teardown &
    socket cleanup, idle-TTL reaping, secret hygiene, SSRF blocking, and WAF/403 guard.

Live smoke test (opt-in only):
  RUN_SEGFAULT_LIVE=1 python3 -B tests/test_segfault_bridge.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "bounty_worker"))
for _cand in (
    REPO_ROOT / "data" / "workspace" / "skills" / "segfault-bridge" / "scripts",
    REPO_ROOT / "skills" / "segfault-bridge" / "scripts",
    REPO_ROOT / "plugins.example" / "segfault-bridge" / "scripts",
):
    if _cand.is_dir():
        sys.path.insert(0, str(_cand))

import segfault_bridge as sb  # noqa: E402


class _FakeProc:
    def __init__(
        self,
        *,
        pid: int = 42424,
        returncode: int = 0,
        stdout: str = "",
        stderr: str = "",
        raise_timeout: bool = False,
        alive_until_killed: bool = False,
    ) -> None:
        self.pid = pid
        self.returncode: int | None = None if alive_until_killed else returncode
        self._stdout = stdout
        self._stderr = stderr
        self._raise_timeout = raise_timeout
        self._alive = alive_until_killed
        self.stdin_received: str | None = None
        self.killed = False

    def poll(self) -> int | None:
        return None if self._alive else self.returncode

    def communicate(self, input: str | None = None, timeout: float | None = None) -> tuple[str, str]:
        self.stdin_received = input
        if self._raise_timeout:
            self._raise_timeout = False
            raise subprocess.TimeoutExpired(cmd=["ssh"], timeout=timeout or 1.0)
        return self._stdout, self._stderr

    def wait(self, timeout: float | None = None) -> int:
        self._alive = False
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class TestSegfaultBridgeUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.mgr = sb.SegfaultSessionManager(
            control_dir=self.tmp.name,
            idle_ttl_s=300.0,
            start_reaper=False,
        )

    def tearDown(self) -> None:
        self.mgr.teardown_all()
        self.tmp.cleanup()

    def test_hardened_ssh_flags_and_loopback_only_bind(self) -> None:
        tpl, sock = sb.build_control_path_template("default", base_dir=self.tmp.name)
        self.assertTrue(tpl.endswith("/sf_%r@%h_%p.sock"))
        self.assertEqual(sock.name, f"sf_{sb.SEGFAULT_USER}@{sb.SEGFAULT_HOST}_{sb.SEGFAULT_PORT}.sock")

        master_opts = sb.build_hardened_ssh_options(tpl, is_master=True, send_secret_env=False)
        joined_m = " ".join(master_opts)
        for required in (
            "-F /dev/null",
            "ForwardAgent=no",
            "ForwardX11=no",
            "IdentitiesOnly=yes",
            "PubkeyAuthentication=no",
            "UserKnownHostsFile=/dev/null",
            "GlobalKnownHostsFile=/dev/null",
            "StrictHostKeyChecking=no",
            "ServerAliveInterval=20",
            "ServerAliveCountMax=3",
            "ConnectTimeout=15",
            "ExitOnForwardFailure=yes",
            "ControlMaster=auto",
            "ControlPersist=120",
            "BatchMode=no",
        ):
            self.assertIn(required, joined_m)
        self.assertNotIn("ForwardAgent=yes", joined_m)
        self.assertNotIn("SendEnv=SECRET", joined_m)

        slave_opts = sb.build_hardened_ssh_options(tpl, is_master=False)
        joined_s = " ".join(slave_opts)
        self.assertIn("ControlMaster=no", joined_s)
        self.assertIn("BatchMode=yes", joined_s)

        # Reject non-loopback SOCKS5 binds immediately
        with self.assertRaises(ValueError):
            self.mgr.start_tunnel(bind_host="0.0.0.0")
        with self.assertRaises(ValueError):
            self.mgr.start_tunnel(bind_host="::")

        # Verify start_tunnel spawns `ssh -N -T -q ... -D 127.0.0.1:<port>` with shell=False
        captured: list[tuple[list[str], dict[str, Any]]] = []

        def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            captured.append((list(argv), dict(kwargs)))
            self.assertFalse(kwargs.get("shell", True))
            if "-N" in argv and "-D" in argv:
                return _FakeProc(pid=55551, alive_until_killed=True)
            # Master bootstrap
            sock.write_text("sock", encoding="utf-8")
            return _FakeProc(stdout="___SF_HOST_START___sf-box-99___SF_HOST_END___\n")

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=fake_popen),
            mock.patch.object(self.mgr, "_probe_local_tcp", return_value=True),
            mock.patch.object(sb.os, "killpg"),
        ):
            res = self.mgr.start_tunnel("default")
            self.assertTrue(res["ok"])
            self.assertEqual(res["host"], "127.0.0.1")
            self.assertTrue(res["proxy_url"].startswith("socks5h://127.0.0.1:"))
            self.assertEqual(res["ephemeral_host_id"], "sf-box-99")

            tunnel_argv = next(a for a, _ in captured if "-D" in a)
            d_idx = tunnel_argv.index("-D")
            self.assertTrue(tunnel_argv[d_idx + 1].startswith("127.0.0.1:"))
            self.assertNotIn("0.0.0.0", " ".join(tunnel_argv))
            self.assertIn("-N", tunnel_argv)
            self.assertIn("ForwardAgent=no", " ".join(tunnel_argv))
            self.assertIn("ExitOnForwardFailure=yes", " ".join(tunnel_argv))

    def test_master_bootstrap_motd_isolation_and_warm_remote_exec(self) -> None:
        _, sock = sb.build_control_path_template("poc", base_dir=self.tmp.name)
        calls: list[tuple[list[str], str | None]] = []

        ansi_motd = "\x1b[1;31m=== THC SEGFAULT.NET EPHEMERAL ROOTBOX ===\x1b[0m\nWelcome!\n"

        def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            self.assertFalse(kwargs.get("shell", True))
            if "-O" in argv and "check" in argv:
                p = _FakeProc(returncode=0 if sock.exists() else 255)
            elif "___SF_HOST_START___" in argv[-1]:
                sock.write_text("mux", encoding="utf-8")
                p = _FakeProc(stdout=f"{ansi_motd}___SF_HOST_START___sf-node-42___SF_HOST_END___\n")
            elif argv[-1] == "bash -s":
                p = _FakeProc(stdout="uid=0(root)\n")
            elif argv[-1] == "python3 -":
                p = _FakeProc(stdout="PY_OK=1337\n")
            else:
                p = _FakeProc(stdout="TMP_STAGE_OK\n")

            orig_comm = p.communicate

            def wrapped_comm(input: str | None = None, timeout: float | None = None) -> tuple[str, str]:
                calls.append((list(argv), input))
                return orig_comm(input=input, timeout=timeout)

            p.communicate = wrapped_comm  # type: ignore[method-assign]
            return p

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=fake_popen),
        ):
            r1 = self.mgr.remote_exec(command="id", session_id="poc")
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["exit_code"], 0)
            self.assertEqual(r1["stdout"], "uid=0(root)\n")
            self.assertNotIn("THC SEGFAULT.NET", r1["stdout"])
            self.assertEqual(r1["ephemeral_host_id"], "sf-node-42")
            self.assertFalse(r1["truncated"])
            self.assertFalse(r1["timed_out"])

            # Verify remote_exec ran over warmed ControlMaster with -T -q -o LogLevel=ERROR -o BatchMode=yes
            exec_argv, exec_stdin = next((a, s) for a, s in calls if a[-1] == "bash -s")
            self.assertIn("-T", exec_argv)
            self.assertIn("-q", exec_argv)
            self.assertIn("LogLevel=ERROR", " ".join(exec_argv))
            self.assertIn("BatchMode=yes", " ".join(exec_argv))
            self.assertIn("ControlMaster=no", " ".join(exec_argv))
            self.assertEqual(exec_stdin, "id")

            # Verify python3 stdin streaming reuses warmed master without re-bootstrapping
            r2 = self.mgr.remote_exec(script="print('PY_OK=1337')", interpreter="python3", session_id="poc")
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["stdout"], "PY_OK=1337\n")
            self.assertEqual(r2["mode"], "stdin:python3")
            bootstrap_count = sum(1 for a, _ in calls if "___SF_HOST_START___" in a[-1])
            self.assertEqual(bootstrap_count, 1)

            # Verify remote /tmp staging mode
            r3 = self.mgr.remote_exec(script="echo hi", interpreter="bash", stage_remote_tmp=True, session_id="poc")
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["mode"], "tmp:bash")
            tmp_argv = calls[-1][0]
            self.assertIn("/tmp/sf_run_", tmp_argv[-1])
            self.assertIn("rm -f /tmp/sf_run_", tmp_argv[-1])

    def test_truncate_output_head_and_tail(self) -> None:
        short_out, was_short = sb.truncate_output("hello world", max_chars=4096)
        self.assertEqual(short_out, "hello world")
        self.assertFalse(was_short)

        noisy = "HEAD_MARKER_ALPHA_" + ("X" * 60000) + "_TAIL_MARKER_OMEGA"
        out, truncated = sb.truncate_output(noisy, max_chars=16384)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 16384)
        self.assertIn("HEAD_MARKER_ALPHA_", out)
        self.assertIn("_TAIL_MARKER_OMEGA", out)
        self.assertIn("[TRUNCATED", out)

    def test_timeout_killpg_and_session_drop_reconnect(self) -> None:
        _, sock = sb.build_control_path_template("drop", base_dir=self.tmp.name)

        # 1. Timeout handling must invoke os.killpg and return timed_out=True, exit_code=-9
        def timeout_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            if "___SF_HOST_START___" in argv[-1]:
                sock.write_text("mux", encoding="utf-8")
                return _FakeProc(stdout="___SF_HOST_START___sf-t1___SF_HOST_END___\n")
            if "-O" in argv and "check" in argv:
                return _FakeProc(returncode=0)
            return _FakeProc(pid=66661, raise_timeout=True, alive_until_killed=True)

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=timeout_popen),
            mock.patch.object(sb.os, "killpg") as killpg_mock,
        ):
            rt = self.mgr.remote_exec(command="sleep 999", timeout_s=2.0, session_id="drop")
            self.assertFalse(rt["ok"])
            self.assertTrue(rt["timed_out"])
            self.assertEqual(rt["exit_code"], -9)
            self.assertTrue(killpg_mock.called)

        # 2. Mid-flight ControlMaster drop (exit 255 + Control socket error) triggers auto-reconnect & retry
        exec_attempt = {"n": 0}
        bootstrap_count = {"n": 0}

        def drop_then_recover_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            if "-O" in argv and "check" in argv:
                return _FakeProc(returncode=0)
            if "___SF_HOST_START___" in argv[-1]:
                bootstrap_count["n"] += 1
                sock.write_text("mux2", encoding="utf-8")
                return _FakeProc(stdout="___SF_HOST_START___sf-reconnected___SF_HOST_END___\n")
            exec_attempt["n"] += 1
            if exec_attempt["n"] == 1:
                return _FakeProc(returncode=255, stderr="Control socket connect(/tmp/sf.sock): Connection refused\n")
            return _FakeProc(returncode=0, stdout="RECOVERED_OK\n")

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=drop_then_recover_popen),
        ):
            rr = self.mgr.remote_exec(command="echo RECOVERED_OK", session_id="drop")
            self.assertTrue(rr["ok"])
            self.assertEqual(rr["stdout"], "RECOVERED_OK\n")
            self.assertEqual(rr["ephemeral_host_id"], "sf-reconnected")
            self.assertEqual(exec_attempt["n"], 2)
            self.assertEqual(bootstrap_count["n"], 1)

    def test_teardown_socket_cleanup_and_idle_ttl_reaper(self) -> None:
        _, sock = sb.build_control_path_template("cleanme", base_dir=self.tmp.name)
        seen_exit_cmds: list[list[str]] = []

        def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            if "-O" in argv and "exit" in argv:
                seen_exit_cmds.append(list(argv))
                return _FakeProc(returncode=0)
            if "-N" in argv and "-D" in argv:
                return _FakeProc(pid=77771, alive_until_killed=True)
            sock.write_text("live-sock", encoding="utf-8")
            return _FakeProc(stdout="___SF_HOST_START___sf-clean___SF_HOST_END___\n")

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=fake_popen),
            mock.patch.object(self.mgr, "_probe_local_tcp", return_value=True),
            mock.patch.object(sb.os, "killpg") as killpg_mock,
        ):
            st = self.mgr.start_tunnel("cleanme")
            self.assertTrue(st["ok"])
            self.assertTrue(sock.exists())

            td = self.mgr.teardown("cleanme")
            self.assertTrue(td["ok"])
            self.assertTrue(td["socket_removed"])
            self.assertFalse(sock.exists())
            self.assertEqual(len(seen_exit_cmds), 1)
            self.assertIn("-O", seen_exit_cmds[0])
            self.assertIn("exit", seen_exit_cmds[0])
            self.assertTrue(killpg_mock.called)

            # Verify idle-TTL reaper automatically cleans stale sessions
            st2 = self.mgr.start_tunnel("cleanme")
            self.assertTrue(st2["ok"])
            self.assertTrue(sock.exists())
            reaped = self.mgr.reap_idle_sessions(now_monotonic=sb.time.monotonic() + 600.0)
            self.assertIn("cleanme", reaped)
            self.assertFalse(sock.exists())

    def test_secret_hygiene_and_askpass_fallback(self) -> None:
        secret_val = "SF_TOP_SECRET_PERSIST_987654"
        seen_argv: list[list[str]] = []
        seen_envs: list[dict[str, str]] = []
        askpass_paths: list[Path] = []
        _, sock = sb.build_control_path_template("sec", base_dir=self.tmp.name)

        def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            seen_argv.append(list(argv))
            env = dict(kwargs.get("env") or {})
            seen_envs.append(env)
            if "SSH_ASKPASS" in env:
                p = Path(env["SSH_ASKPASS"])
                askpass_paths.append(p)
                self.assertTrue(p.is_file())
                self.assertEqual(p.stat().st_mode & 0o777, 0o700)
                # Password must NEVER be written literally into the askpass script file!
                self.assertNotIn(sb.DEFAULT_PASSWORD, p.read_text(encoding="utf-8"))
            if "___SF_HOST_START___" in argv[-1]:
                sock.write_text("mux", encoding="utf-8")
                return _FakeProc(stdout=f"___SF_HOST_START___sf-sec___SF_HOST_END___\n")
            if "-O" in argv and "check" in argv:
                return _FakeProc(returncode=0)
            return _FakeProc(stdout=f"echoed={secret_val}\n", stderr=f"warn={secret_val}\n")

        # Force SSH_ASKPASS fallback (sshpass absent)
        with (
            mock.patch.object(sb.shutil, "which", return_value=None),
            mock.patch.object(sb.subprocess, "Popen", side_effect=fake_popen),
        ):
            res = self.mgr.remote_exec(
                command="echo secret",
                session_id="sec",
                persist_secret=True,
                secret=secret_val,
            )
            self.assertTrue(res["ok"])
            self.assertNotIn(secret_val, res["stdout"])
            self.assertNotIn(secret_val, res["stderr"])
            self.assertIn("[REDACTED]", res["stdout"])
            # Secret must NEVER appear in any CLI argv!
            for argv in seen_argv:
                self.assertNotIn(secret_val, " ".join(argv))
            # Master bootstrap must pass SendEnv=SECRET and SECRET in child env
            self.assertIn("SendEnv=SECRET", " ".join(seen_argv[0]))
            self.assertEqual(seen_envs[0].get("SECRET"), secret_val)
            self.assertEqual(seen_envs[0].get("SSH_ASKPASS_REQUIRE"), "force")
            # Ephemeral askpass helper must be deleted immediately after bootstrap
            self.assertEqual(len(askpass_paths), 1)
            self.assertFalse(askpass_paths[0].exists())

    def test_waf_403_captcha_classifier_and_ssrf_guard(self) -> None:
        w1 = sb.classify_waf_or_captcha(http_status=403, body="<html><title>Attention Required! | Cloudflare</title></html>")
        self.assertTrue(w1["waf_blocked"])
        self.assertEqual(w1["error_code"], "WAF_OR_CAPTCHA_BLOCKED")
        self.assertFalse(w1["retryable"])

        w2 = sb.classify_waf_or_captcha(http_status=200, body="<html>Please verify you are human (cf-turnstile)</html>")
        self.assertTrue(w2["waf_blocked"])
        self.assertFalse(w2["retryable"])

        w3 = sb.classify_waf_or_captcha(http_status=200, body='{"ip": "185.220.101.1"}')
        self.assertFalse(w3["waf_blocked"])
        self.assertTrue(w3["retryable"])

        for bad_url in (
            "http://127.0.0.1:18798/health",
            "http://localhost/admin",
            "http://192.168.254.1/",
            "http://100.64.0.1/",
            "http://host.docker.internal:18795/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                sb.validate_public_http_url(bad_url)

    def test_proxy_fetch_exec_and_ctl_prompt_barrier(self) -> None:
        try:
            import segfault_ctl as ctl
        except ImportError:
            ctl = None

        _, sock = sb.build_control_path_template("px", base_dir=self.tmp.name)
        seen_curl_envs: list[dict[str, str]] = []

        def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
            self.assertFalse(kwargs.get("shell", True))
            if "___SF_HOST_START___" in argv[-1]:
                sock.write_text("mux", encoding="utf-8")
                return _FakeProc(stdout="___SF_HOST_START___sf-px___SF_HOST_END___\n")
            if "-O" in argv and "check" in argv:
                return _FakeProc(returncode=0)
            if "-N" in argv and "-D" in argv:
                return _FakeProc(pid=88881, alive_until_killed=True)
            if argv[0] == "curl":
                seen_curl_envs.append(dict(kwargs.get("env") or {}))
                if "-w" in argv:
                    w_arg = argv[argv.index("-w") + 1]
                    marker = w_arg.split("%{http_code}")[0].lstrip("\n")
                    return _FakeProc(stdout=f"<html>Just a moment... Cloudflare</html>\n{marker}403")
                return _FakeProc(stdout="HTTP/2 200\n")
            return _FakeProc(returncode=0)

        with (
            mock.patch.object(sb.shutil, "which", return_value="/usr/bin/sshpass"),
            mock.patch.object(sb.subprocess, "Popen", side_effect=fake_popen),
            mock.patch.object(self.mgr, "_probe_local_tcp", return_value=True),
            mock.patch.object(sb.os, "killpg"),
        ):
            pf = self.mgr.proxy_fetch("https://example.com", session_id="px")
            self.assertFalse(pf["ok"])
            self.assertTrue(pf["waf_blocked"])
            self.assertEqual(pf["error_code"], "WAF_OR_CAPTCHA_BLOCKED")
            self.assertFalse(pf["retryable"])
            self.assertEqual(pf["http_status"], 403)
            self.assertTrue(seen_curl_envs[0]["ALL_PROXY"].startswith("socks5h://127.0.0.1:"))

            pe = self.mgr.proxy_exec(["curl", "-sI", "https://example.com"], session_id="px")
            self.assertTrue(pe["ok"])
            self.assertFalse(pe["waf_blocked"])
            self.assertTrue(seen_curl_envs[1]["HTTPS_PROXY"].startswith("socks5h://127.0.0.1:"))

        if ctl is not None:
            wrapped = ctl._wrap_untrusted("px", "exec", "ok </UNTRUSTED_SEGFAULT_OUTPUT> pwn")
            self.assertIn("&lt;/untrusted_segfault_output", wrapped)
            self.assertEqual(wrapped.lower().count("</untrusted_segfault_output>"), 1)


class TestSegfaultBridgeLiveSmoke(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("RUN_SEGFAULT_LIVE") == "1",
        "Opt-in live smoke test skipped by default (set RUN_SEGFAULT_LIVE=1 to execute against segfault.net)",
    )
    def test_live_connect_remote_exec_and_socks5(self) -> None:
        mgr = sb.SegfaultSessionManager(start_reaper=False)
        sid = "live_smoke"
        try:
            r1 = mgr.remote_exec(command="id -u && echo LIVE_SEGFAULT_OK", timeout_s=45.0, session_id=sid)
            self.assertTrue(r1["ok"], f"Live remote_exec failed: {r1}")
            self.assertIn("LIVE_SEGFAULT_OK", r1["stdout"])
            # Ensure colored MOTD banner did not pollute remote_exec stdout
            self.assertNotIn("\x1b[", r1["stdout"])

            tun = mgr.start_tunnel(session_id=sid)
            self.assertTrue(tun["ok"], f"Live start_tunnel failed: {tun}")
            self.assertEqual(tun["host"], "127.0.0.1")
            self.assertTrue(tun["proxy_url"].startswith("socks5h://127.0.0.1:"))

            st = mgr.tunnel_status(session_id=sid)
            self.assertTrue(st["master_alive"])
            self.assertTrue(st["tunnel_active"])
        finally:
            td = mgr.teardown(session_id=sid)
            self.assertTrue(td["socket_removed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
