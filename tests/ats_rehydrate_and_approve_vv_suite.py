#!/usr/bin/env python3
"""
Zero-Token Verification & Validation Suite for:
  1. Aegis-Browser Auto-Rehydrate (eliminates HTTP 410 BROWSER_SESSION_CLOSED_RESTAGE_REQUIRED / 404)
  2. Dead Job URL pruning (?error=true, /404) & (company, role) duplicate reputation shield
  3. ATS Auto-Submit Autopilot (/browse auto [on|off|status]) & ats_hunter compatibility
  4. Zero-Token Swipe-Reply & Natural-Language Approval ('подтверждаю', /approve, /ok) + Anti-Hijack Guards
  5. Live Aegis-Browser Sidecar Selftest & 7-day Stage TTL validation

Usage (inside nanobot container or on host):
  python3 ats_rehydrate_and_approve_vv_suite.py [--live]
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import types
from pathlib import Path
from typing import Any

# Locate paths cleanly whether running on host or inside nanobot container
_CANDIDATE_WS = [
    Path("/home/nanobot/.nanobot/workspace"),
    Path("${BASTION_DIR:-/opt/bastionlab}/data/workspace"),
]
WS = next((p for p in _CANDIDATE_WS if (p / "skills" / "stealth-browser").is_dir()), _CANDIDATE_WS[0])

_CANDIDATE_ROOT = [
    Path("${BASTION_DIR:-/opt/bastionlab}"),
    Path("/home/nanobot/.nanobot"),
]
ROOT = next((p for p in _CANDIDATE_ROOT if (p / "browser_sandbox" / "browserd.py").is_file()), None)


def _load_browser_ctl():
    mod_path = WS / "skills" / "stealth-browser" / "scripts" / "browser_ctl.py"
    spec = importlib.util.spec_from_file_location("test_browser_ctl", mod_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _import_builtin():
    try:
        from nanobot.command import builtin as nb_builtin
        return nb_builtin
    except ImportError:
        core_parent = Path("${BASTION_DIR:-/opt/bastionlab}")
        if (core_parent / "core" / "command" / "builtin.py").is_file():
            # Load resolve_natural_approval directly when running outside container venv
            sys.path.insert(0, str(core_parent))
        raise


passed = 0
failed = 0


def check(name: str, fn) -> None:
    global passed, failed
    try:
        fn()
        passed += 1
        print(f"  ✅ PASS: {name}")
    except Exception as exc:
        failed += 1
        print(f"  ❌ FAIL: {name} -> {type(exc).__name__}: {exc}")


# ==============================================================================
# [ATS-1] Auto-Rehydrate on HTTP 410 (session closed / expired) & HTTP 404
# ==============================================================================
def test_auto_rehydrate_410_and_404() -> None:
    bc = _load_browser_ctl()
    for err_http, err_code in [
        (410, "BROWSER_SESSION_CLOSED_RESTAGE_REQUIRED"),
        (410, "APPROVAL_TOKEN_EXPIRED"),
        (404, "STAGED_APP_NOT_FOUND"),
    ]:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bc.TOKEN_VAULT = tdp / "vault.json"
            bc.SENT_LOG_JSON = tdp / "sent.json"
            bc.AUTOPILOT_JSON = tdp / "autopilot.json"
            bc.PROFILE_JSON = tdp / "profile.json"
            bc.PROFILE_JSON.write_text(
                json.dumps({"personal": {"first_name": "Test", "last_name": "User", "email": "t@example.com"}}),
                encoding="utf-8",
            )
            bc._download_and_send_shot = lambda *a, **kw: True
            bc._ensure_cv_uploaded = lambda: "Candidate_CV.pdf"

            vault = {
                "app_old123": {
                    "approval_token": "tok_stale",
                    "session_id": "job_old",
                    "url": "https://job-boards.greenhouse.io/acme/jobs/999",
                    "company": "AcmeSec",
                    "role": "Staff Security Engineer",
                    "note": "hello",
                    "staged_at": time.time() - 3600,
                    "expires_at": time.time() - 1800,
                    "submitted": False,
                }
            }
            bc._save_token_vault(vault)

            calls: list[tuple[str, str, Any]] = []

            def fake_rpc(method: str, path: str, payload=None, timeout=45):
                calls.append((method, path, payload))
                if path == "/v1/submit":
                    if payload["app_id"] == "app_old123":
                        return err_http, {"error": err_code}
                    if payload["app_id"] == "app_fresh999" and payload["approval_token"] == "tok_fresh":
                        return 200, {
                            "url": "https://job-boards.greenhouse.io/acme/jobs/999/confirmation",
                            "screenshot_name": "done_app_fresh999.png",
                            "verified": True,
                        }
                if path == "/v1/open":
                    return 200, {
                        "url": payload["url"],
                        "title": "Staff Security Engineer",
                        "elements": [{"ref": "e1", "tag": "input", "type": "text", "label": "First Name"}],
                    }
                if path == "/v1/act":
                    return 200, {"applied": 1, "errors": []}
                if path == "/v1/stage":
                    return 200, {
                        "app_id": "app_fresh999",
                        "approval_token": "tok_fresh",
                        "url": "https://job-boards.greenhouse.io/acme/jobs/999",
                        "company": "AcmeSec",
                        "role": "Staff Security Engineer",
                        "screenshot_name": "stage_app_fresh999.png",
                        "filled_fields": {"First Name": "Test"},
                        "missing_required": [],
                        "submit_ref": "e9",
                    }
                if path == "/v1/close":
                    return 200, {"closed": True}
                return 500, {"error": f"unexpected {path}"}

            bc._rpc = fake_rpc
            rc = bc.cmd_approve("app_old123")
            assert rc == 0, f"Expected rc=0 for {err_http}/{err_code}, got {rc}"

            updated = bc._load_token_vault()
            assert updated["app_old123"]["submitted"] is True, "Vault entry not marked submitted"

            sent = json.loads(bc.SENT_LOG_JSON.read_text(encoding="utf-8"))
            assert len(sent) == 1 and sent[0]["rehydrated"] is True, f"Sent log mismatch: {sent}"
            assert sent[0]["app_id"] == "app_old123"
            submit_calls = [c for c in calls if c[1] == "/v1/submit"]
            assert len(submit_calls) == 2, f"Expected 2 submit calls (stale + fresh), got {len(submit_calls)}"


# ==============================================================================
# [ATS-2] Dead Job URL Detection, Filtering & Vault Pruning
# ==============================================================================
def test_dead_job_url_pruning() -> None:
    bc = _load_browser_ctl()
    assert bc._is_dead_job_url("https://job-boards.greenhouse.io/canonical?error=true") is True
    assert bc._is_dead_job_url("https://example.com/jobs/123&error=true") is True
    assert bc._is_dead_job_url("https://example.com/404") is True
    assert bc._is_dead_job_url("https://job-boards.greenhouse.io/mozilla/jobs/8237815") is False

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        bc.TOKEN_VAULT = tdp / "vault.json"
        bc.SENT_LOG_JSON = tdp / "sent.json"
        bc.PROFILE_JSON = tdp / "profile.json"
        bc.PROFILE_JSON.write_text(json.dumps({"personal": {}}), encoding="utf-8")
        bc._ensure_cv_uploaded = lambda: "Candidate_CV.pdf"

        now = time.time()
        vault = {
            "app_dead": {
                "approval_token": "tok_dead",
                "session_id": "s1",
                "url": "https://job-boards.greenhouse.io/canonical?error=true",
                "company": "Canonical",
                "role": "Dead Role",
                "staged_at": now,
                "submitted": False,
            },
            "app_redirect_dead": {
                "approval_token": "tok_rd",
                "session_id": "s2",
                "url": "https://job-boards.greenhouse.io/canonical/jobs/closed",
                "company": "Canonical",
                "role": "Closed Role",
                "staged_at": now,
                "submitted": False,
            },
            "app_alive": {
                "approval_token": "tok_ok",
                "session_id": "s3",
                "url": "https://job-boards.greenhouse.io/acme/jobs/123",
                "company": "Acme",
                "role": "Live Role",
                "staged_at": now,
                "submitted": False,
            },
        }
        bc._save_token_vault(vault)

        pending_ids = [aid for aid, _ in bc._pending_apps(bc._load_token_vault())]
        assert "app_dead" not in pending_ids, "Dead ?error=true URL leaked into _pending_apps"
        assert "app_alive" in pending_ids

        def fake_rpc(method: str, path: str, payload=None, timeout=45):
            if path == "/v1/submit":
                return 410, {"error": "BROWSER_SESSION_CLOSED_RESTAGE_REQUIRED"}
            if path == "/v1/open":
                return 200, {"url": "https://job-boards.greenhouse.io/canonical?error=true", "elements": []}
            if path == "/v1/close":
                return 200, {"closed": True}
            return 500, {}

        bc._rpc = fake_rpc
        assert bc.cmd_approve("app_dead") == 1
        assert "app_dead" not in bc._load_token_vault(), "Dead URL should be pruned from vault"
        assert bc.cmd_approve("app_redirect_dead") == 1
        assert "app_redirect_dead" not in bc._load_token_vault(), "Redirected dead URL should be pruned"


# ==============================================================================
# [ATS-3] Duplicate (company, role) Reputation Shield
# ==============================================================================
def test_duplicate_company_role_shield() -> None:
    bc = _load_browser_ctl()
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        bc.TOKEN_VAULT = tdp / "vault.json"
        bc.SENT_LOG_JSON = tdp / "sent.json"
        bc.SENT_LOG_JSON.write_text(
            json.dumps([{
                "url": "https://job-boards.greenhouse.io/mozilla/jobs/8191473",
                "company": "Mozilla",
                "role": "Senior Security Engineer - SecOps",
                "sent_at": "2026-12-01 10:00 UTC",
            }]),
            encoding="utf-8",
        )
        bc._save_token_vault({
            "app_dup_moz": {
                "approval_token": "tok_dup",
                "session_id": "s_dup",
                "url": "https://job-boards.greenhouse.io/mozilla/jobs/8237815",
                "company": "Mozilla",
                "role": "Senior Security Engineer - SecOps",
                "staged_at": time.time(),
                "submitted": False,
            }
        })

        rpc_called = False

        def forbid_rpc(*a, **kw):
            nonlocal rpc_called
            rpc_called = True
            return 200, {}

        bc._rpc = forbid_rpc
        rc = bc.cmd_approve("app_dup_moz")
        assert rc == 0, f"Expected rc=0 on skipped duplicate, got {rc}"
        assert rpc_called is False, "Duplicate (company, role) MUST NOT trigger /v1/submit!"
        v = bc._load_token_vault()
        assert v["app_dup_moz"]["submitted"] is True and v["app_dup_moz"].get("skipped_duplicate") is True


# ==============================================================================
# [ATS-4] ATS Auto-Submit Autopilot (clean -> auto-submit; missing -> hold; off -> hold)
# ==============================================================================
def test_auto_submit_autopilot() -> None:
    bc = _load_browser_ctl()
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        bc.TOKEN_VAULT = tdp / "vault.json"
        bc.SENT_LOG_JSON = tdp / "sent.json"
        bc.AUTOPILOT_JSON = tdp / "autopilot.json"
        bc.PROFILE_JSON = tdp / "profile.json"
        bc.PROFILE_JSON.write_text(
            json.dumps({"personal": {"first_name": "Op", "last_name": "One", "email": "op@example.com"}}),
            encoding="utf-8",
        )
        bc._download_and_send_shot = lambda *a, **kw: True
        bc._ensure_cv_uploaded = lambda: "Candidate_CV.pdf"

        submitted_ids: list[str] = []
        missing_flag: list[str] = []

        def fake_rpc(method: str, path: str, payload=None, timeout=45):
            if path == "/v1/open":
                return 200, {
                    "url": payload["url"],
                    "title": "Rust Security Engineer",
                    "elements": [{"ref": "e1", "tag": "input", "type": "text", "label": "First Name"}],
                }
            if path == "/v1/act":
                return 200, {"applied": 1, "errors": []}
            if path == "/v1/stage":
                aid = f"app_auto_{len(submitted_ids)}_{len(missing_flag)}"
                return 200, {
                    "app_id": aid,
                    "approval_token": "tok_auto",
                    "url": "https://job-boards.greenhouse.io/clean/jobs/1",
                    "company": payload.get("company", "CleanCo"),
                    "role": payload.get("role", "Rust Security Engineer"),
                    "screenshot_name": f"stage_{aid}.png",
                    "filled_fields": {"First Name": "Op"},
                    "missing_required": list(missing_flag),
                    "submit_ref": "e9",
                }
            if path == "/v1/submit":
                submitted_ids.append(payload["app_id"])
                return 200, {"url": "https://job-boards.greenhouse.io/clean/jobs/1/thanks", "screenshot_name": "done.png", "verified": True}
            if path == "/v1/close":
                return 200, {"closed": True}
            return 500, {}

        bc._rpc = fake_rpc

        # 1. Default ON + 0 missing -> auto-submits immediately
        assert bc._load_autopilot()["auto_submit_clean"] is True
        rc1 = bc.cmd_stage("https://job-boards.greenhouse.io/clean/jobs/1", company="CleanCo", role="Rust Sec")
        assert rc1 == 0 and len(submitted_ids) == 1, f"Clean form should auto-submit! submitted={submitted_ids}"
        sent = json.loads(bc.SENT_LOG_JSON.read_text(encoding="utf-8"))
        assert sent[-1]["auto_submitted"] is True

        # 2. Missing required field -> holds for manual approval
        missing_flag.append("Visa Sponsorship")
        rc2 = bc.cmd_stage("https://job-boards.greenhouse.io/clean/jobs/2", company="CustomCo", role="Kernel Sec")
        assert rc2 == 0 and len(submitted_ids) == 1, "Form with missing required fields MUST NOT auto-submit!"

        # 3. Toggle /browse auto off -> even clean form holds for manual approval
        missing_flag.clear()
        assert bc.cmd_auto("off") == 0
        assert bc._load_autopilot()["auto_submit_clean"] is False
        rc3 = bc.cmd_stage("https://job-boards.greenhouse.io/clean/jobs/3", company="ManualCo", role="eBPF Sec")
        assert rc3 == 0 and len(submitted_ids) == 1, "Auto-submit OFF MUST hold clean form!"

    # Also verify ats_hunter.py accepts both APPLICATION STAGED and APPLICATION AUTO-SUBMITTED
    hunter_src = (WS / "skills" / "stealth-browser" / "scripts" / "ats_hunter.py").read_text(encoding="utf-8")
    assert "APPLICATION AUTO-SUBMITTED" in hunter_src and "APPLICATION STAGED" in hunter_src


# ==============================================================================
# [ATS-5 & ATS-6] Zero-Token Natural Approval & Anti-Hijack Invariants
# ==============================================================================
def test_natural_approval_and_anti_hijack() -> None:
    nb_builtin = _import_builtin()
    resolve = nb_builtin.resolve_natural_approval

    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        (ws / "memory").mkdir(parents=True)
        (ws / "income" / "bounty_staged").mkdir(parents=True)

        now = 1_800_000_000.0
        # Stage 1 ATS app (100s ago) and 1 dead ATS app + 1 Bounty patch (50s ago)
        (ws / "memory" / "browser_staged_tokens.json").write_text(
            json.dumps({
                "app_a0967c92": {
                    "url": "https://job-boards.greenhouse.io/mozilla/jobs/8237815",
                    "company": "Mozilla",
                    "role": "Senior Security Engineer",
                    "staged_at": now - 100.0,
                    "submitted": False,
                },
                "app_dead_entry": {
                    "url": "https://job-boards.greenhouse.io/canonical?error=true",
                    "company": "Canonical",
                    "role": "Closed",
                    "staged_at": now - 10.0,
                    "submitted": False,
                },
            }),
            encoding="utf-8",
        )
        bounty_json = ws / "income" / "bounty_staged" / "cb_CapSoftware_Cap_73.json"
        bounty_json.write_text(
            json.dumps({"id": "cb_CapSoftware_Cap_73", "status": "PATCH_PACKAGED", "repo": "CapSoftware/Cap"}),
            encoding="utf-8",
        )
        os.utime(bounty_json, (now - 50.0, now - 50.0))

        # --- Swipe-Reply on ATS photo card (including nested [brackets] in caption!) ---
        ats_caption = (
            "📝 [STAGE READY | app_a0967c92] (GREENHOUSE)\n"
            "• Role: Senior Security Engineer - SecOps\n"
            "✅ Ответь «подтверждаю» или /browse approve app_a0967c92 | ❌ /browse cancel app_a0967c92"
        )
        for reply_word in ("подтверждаю", "да", "ок", "👍", "+", "отправляй", "/approve", "yes!"):
            res = resolve(
                ws,
                f"[Reply to bot: {ats_caption}]\n{reply_word}",
                reply_to_text=ats_caption,
                raw_user_text=reply_word,
                last_chat_user_ts=now - 2.0,  # even during active chat, swipe-reply is 100% explicit!
                now_ts=now,
            )
            assert res == ("browse", "app_a0967c92"), f"Swipe-reply '{reply_word}' failed: {res}"

        # Fallback parsing without raw_user_text/reply_to_text metadata (pure raw_text with nested brackets)
        res_fallback = resolve(
            ws,
            f"[Reply to bot: {ats_caption}]\nподтверждаю",
            now_ts=now,
        )
        assert res_fallback == ("browse", "app_a0967c92"), f"Nested-bracket fallback failed: {res_fallback}"

        # --- Swipe-Reply on Bounty card ---
        bounty_caption = (
            "💎 [BOUNTY PATCH READY | cb_CapSoftware_Cap_73]\n"
            "✅ Подтвердить: /bounty approve cb_CapSoftware_Cap_73"
        )
        res_bty = resolve(
            ws,
            f"[Reply to bot: {bounty_caption}]\nго",
            reply_to_text=bounty_caption,
            raw_user_text="го",
            last_chat_user_ts=now - 1.0,
            now_ts=now,
        )
        assert res_bty == ("bounty", "cb_CapSoftware_Cap_73"), f"Bounty swipe-reply failed: {res_bty}"

        # --- Explicit standalone target phrases (work anytime, even during active chat) ---
        assert resolve(ws, "подтверждаю анкету", last_chat_user_ts=now - 5.0, now_ts=now) == ("browse", "app_a0967c92")
        assert resolve(ws, "отправляй заявку!", last_chat_user_ts=now - 5.0, now_ts=now) == ("browse", "app_a0967c92")
        assert resolve(ws, "подтверждаю всё", last_chat_user_ts=now - 5.0, now_ts=now) == ("browse", "all")
        assert resolve(ws, "подтверждаю патч", last_chat_user_ts=now - 5.0, now_ts=now) == ("bounty", "cb_CapSoftware_Cap_73")
        assert resolve(ws, "подтверждаю app_a0967c92", last_chat_user_ts=now - 5.0, now_ts=now) == ("browse", "app_a0967c92")

        # --- Bare "подтверждаю" -> picks newest (bounty @ now-50 > ats @ now-100) when staged AFTER last chat ---
        assert resolve(ws, "подтверждаю", last_chat_user_ts=now - 300.0, now_ts=now) == ("bounty", "cb_CapSoftware_Cap_73")

        # --- Bare "подтверждаю" when assistant JUST showed STAGE READY ---
        assert resolve(
            ws,
            "подтверждаю",
            last_chat_user_ts=now - 10.0,
            last_assistant_text="🎯 [APPLICATION STAGED — LOCKED AWAITING APPROVAL: app_a0967c92]",
            now_ts=now,
        ) == ("bounty", "cb_CapSoftware_Cap_73")

        # --- STRICT ANTI-HIJACK GUARDS (MUST return None!) ---
        # 1. Bare "подтверждаю" during active unrelated chat (user chatted at now-10, cards are older, assistant talked about code)
        assert resolve(
            ws,
            "подтверждаю",
            last_chat_user_ts=now - 10.0,
            last_assistant_text="Хочешь, чтобы я удалил старую ветку git branch -D temp?",
            now_ts=now,
        ) is None, "HIJACK! Bare 'подтверждаю' must NOT hijack active unrelated conversation!"

        # 2. Multi-word phrases or bare 'да'/'ок' without swipe-reply MUST NEVER hijack!
        for chat_msg in ("Да делай подтверждаю", "подтверждаю план рефакторинга", "да", "ок", "👍", "го дальше"):
            assert resolve(ws, chat_msg, last_chat_user_ts=0.0, now_ts=now) is None, (
                f"HIJACK! Conversational message '{chat_msg}' must return None!"
            )


# ==============================================================================
# [ATS-7] Command Registration & Telegram Metadata Contract
# ==============================================================================
def test_command_registration_and_metadata() -> None:
    nb_builtin = _import_builtin()
    from nanobot.command.router import CommandRouter
    from nanobot.channels.telegram.runtime import TelegramChannel

    router = CommandRouter()
    nb_builtin.register_builtin_commands(router)
    assert "/approve" in router._exact and "/ok" in router._exact
    assert any(s.command == "/approve" for s in nb_builtin.BUILTIN_COMMAND_SPECS)

    # Verify Telegram _build_message_metadata captures both reply_to_text (up to 1024) and raw_user_text
    fake_reply = types.SimpleNamespace(
        message_id=42,
        text=None,
        caption="📝 [STAGE READY | app_a0967c92] " + ("x" * 600) + " /browse approve app_a0967c92",
    )
    fake_msg = types.SimpleNamespace(
        message_id=43,
        text="подтверждаю",
        caption=None,
        chat=types.SimpleNamespace(type="private", is_forum=False),
        message_thread_id=None,
        reply_to_message=fake_reply,
    )
    fake_user = types.SimpleNamespace(id=1, username="tester", first_name="Test")
    meta = TelegramChannel._build_message_metadata(fake_msg, fake_user)
    assert meta["raw_user_text"] == "подтверждаю"
    assert "/browse approve app_a0967c92" in meta["reply_to_text"], "reply_to_text truncated before app_id!"


# ==============================================================================
# [ATS-8] Live Sidecar Health, Selftest, 7-Day TTL & HTTP 410 Signature Verification
# ==============================================================================
def test_live_aegis_browser_and_ttl() -> None:
    bc = _load_browser_ctl()
    if ROOT and (ROOT / "browser_sandbox" / "browserd.py").is_file():
        bd_src = (ROOT / "browser_sandbox" / "browserd.py").read_text(encoding="utf-8")
        assert "604800" in bd_src, "browserd.py missing 7-day (604800s) approval TTL!"

    code_h, health = bc._rpc("GET", "/health", timeout=8)
    assert code_h == 200 and isinstance(health, dict) and health.get("status") == "ok", f"Health failed: {code_h} {health}"

    code_s, st = bc._rpc("POST", "/v1/selftest", {}, timeout=45)
    assert code_s == 200 and isinstance(st, dict) and st.get("session_id") == "_selftest", f"Selftest failed: {code_s} {st}"
    assert st.get("stealth", {}).get("webdriver") is False, f"Stealth failed: {st.get('stealth')}"
    assert any(el.get("submit_lock") is True for el in (st.get("elements") or [])), "Missing submit_lock on Submit button"

    # Stage the live _selftest page and assert 7-day (604800s) approval TTL
    code_st, staged = bc._rpc(
        "POST",
        "/v1/stage",
        {"session_id": "_selftest", "company": "SelftestCo", "role": "Test ATS"},
        timeout=30,
    )
    assert code_st == 200 and isinstance(staged, dict), f"Live stage failed: {code_st} {staged}"
    assert int(staged.get("expires_in_s") or 0) == 604800, f"Expected 604800s TTL, got {staged.get('expires_in_s')}"
    live_aid = str(staged["app_id"])
    live_tok = str(staged["approval_token"])

    # Verify HTTP 409 submit-lock enforcement when trying to click e6 via /v1/act
    code_lk, lk_res = bc._rpc("POST", "/v1/act", {"session_id": "_selftest", "actions": [{"op": "click", "ref": "e6"}]})
    assert code_lk == 409, f"Expected HTTP 409 SUBMIT_LOCK, got {code_lk}: {lk_res}"

    # Close tab (simulating idle hibernation) -> verify exact HTTP 410 signature our Auto-Rehydrate handles
    bc._rpc("POST", "/v1/close", {"session_id": "_selftest", "save_cookies": False})
    code_410, res_410 = bc._rpc("POST", "/v1/submit", {"app_id": live_aid, "approval_token": live_tok})
    assert code_410 == 410 and res_410.get("error") == "BROWSER_SESSION_CLOSED_RESTAGE_REQUIRED", (
        f"Expected HTTP 410 BROWSER_SESSION_CLOSED_RESTAGE_REQUIRED, got {code_410}: {res_410}"
    )

    # Clean teardown back to lazy standby (~30 MB RAM)
    bc._rpc("POST", "/v1/cancel", {"app_id": live_aid})
    bc._rpc("POST", "/v1/hibernate", {})


def main() -> int:
    live = "--live" in sys.argv
    print("🧪 [ATS AUTO-REHYDRATE, AUTO-SUBMIT & ZERO-TOKEN APPROVAL V&V SUITE]")
    check("[ATS-1] Auto-Rehydrate recovers HTTP 410 (closed/expired) & HTTP 404 seamlessly", test_auto_rehydrate_410_and_404)
    check("[ATS-2] Dead Job URL (?error=true, /404) filtering & vault pruning", test_dead_job_url_pruning)
    check("[ATS-3] Duplicate (company, role) reputation shield blocks double-apply", test_duplicate_company_role_shield)
    check("[ATS-4] ATS Auto-Submit Autopilot (clean=auto, missing=hold, off=hold) + ats_hunter", test_auto_submit_autopilot)
    check("[ATS-5/6] Zero-Token Swipe-Reply & Natural Approval ('подтверждаю') + Anti-Hijack", test_natural_approval_and_anti_hijack)
    check("[ATS-7] /approve & /ok registration + Telegram 1024-char reply_to_text metadata", test_command_registration_and_metadata)
    if live:
        check("[ATS-8] Live Aegis-Browser /health, /v1/selftest & 7-day TTL", test_live_aegis_browser_and_ttl)

    print(f"\n📊 RESULT: {passed} PASSED, {failed} FAILED")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
