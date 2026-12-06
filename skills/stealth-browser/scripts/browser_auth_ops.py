#!/usr/bin/env python3
"""
Modular Registration, CAPTCHA Handoff, VNC & Honest Proof Audit Helpers (`browser_auth_ops.py`).

Extracted from `browser_ctl.py` for clean modularity (<950 lines per module) with zero circular imports.
"""
from __future__ import annotations

import datetime
import json
import re
import secrets
import urllib.parse
from pathlib import Path
from typing import Any, Callable


def run_register(
    url: str,
    *,
    site_name: str,
    profile_json: Path,
    accounts_vault: Path,
    max_pending_age_s: int,
    rpc_fn: Callable[..., tuple[int, Any]],
    build_reg_fn: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]],
    load_vault_fn: Callable[[], dict[str, Any]],
    save_vault_fn: Callable[[dict[str, Any]], None],
    send_shot_fn: Callable[..., bool],
) -> int:
    profile = json.loads(profile_json.read_text(encoding="utf-8"))
    host = (urllib.parse.urlparse(url).hostname or "site").lower().lstrip("www.")
    sid = f"reg_{re.sub(r'[^a-z0-9]', '_', host)[:28]}"

    code, opened = rpc_fn("POST", "/v1/open", {"url": url, "session_id": sid, "profile": "auto"})
    if code != 200:
        print(f"❌ Не удалось открыть страницу регистрации (`HTTP {code}`): `{opened}`")
        return 1

    pw = f"Bs!{secrets.token_urlsafe(12)}9a"
    elements = opened.get("elements") or []
    actions, unanswered = build_reg_fn(elements, profile, password=pw)

    if actions:
        acode, ares = rpc_fn("POST", "/v1/act", {"session_id": sid, "actions": actions})
        if acode != 200:
            print(f"❌ Ошибка заполнения формы регистрации (`HTTP {acode}`): `{ares}`")
            return 1

    rpc_fn("POST", "/v1/captcha_check", {"session_id": sid, "try_solve": True, "auto_vnc": False})

    scode, staged = rpc_fn(
        "POST",
        "/v1/stage",
        {"session_id": sid, "company": site_name or host, "role": f"Account Registration ({host})"},
    )
    if scode != 200:
        print(f"❌ Ошибка фиксации STAGE регистрации (`HTTP {scode}`): `{staged}`")
        return 1

    app_id = str(staged.get("app_id") or "")
    vault = load_vault_fn()
    now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
    vault[app_id] = {
        "approval_token": staged.get("approval_token", ""),
        "session_id": sid,
        "url": staged.get("url", url),
        "company": site_name or host,
        "role": f"Account Registration ({host})",
        "screenshot_name": staged.get("screenshot_name", ""),
        "staged_at": now_ts,
        "expires_at": now_ts + max_pending_age_s,
        "submitted": False,
        "is_registration": True,
    }
    save_vault_fn(vault)

    acc_vault: dict[str, Any] = {}
    if accounts_vault.is_file():
        try:
            acc_vault = json.loads(accounts_vault.read_text(encoding="utf-8"))
        except Exception:
            acc_vault = {}
    acc_vault[host] = {
        "site": site_name or host,
        "url": url,
        "email": profile.get("personal", {}).get("email", "operator@example.com"),
        "password": pw,
        "profile_name": opened.get("profile", "auto"),
        "app_id": app_id,
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    accounts_vault.parent.mkdir(parents=True, exist_ok=True)
    accounts_vault.write_text(json.dumps(acc_vault, ensure_ascii=False, indent=2), encoding="utf-8")
    accounts_vault.chmod(0o600)

    btns = [
        [("✅ Завершить регистрацию", f"/browse approve {app_id}"), ("❌ Отменить", f"/browse cancel {app_id}")],
        [("🧩 Проверить капчу / VNC", f"/browse captcha {sid} --vnc")],
    ]
    send_shot_fn(
        staged.get("screenshot_name", ""),
        (
            f"🔐 [REGISTRATION STAGED | {app_id}] {host}\n"
            f"• Email: {acc_vault[host]['email']} | Пароль сохранён в локальный vault (0600)\n"
            f"• Заполнено полей: {len(actions)} | Незаполнено: {len(unanswered)}\n"
            "👉 Жми кнопку ниже для подтверждения или открой VNC, если есть визуальная капча."
        ),
        buttons=btns,
    )
    print(
        f"🔐 **[REGISTRATION STAGED | `{app_id}`]** для `{host}` "
        f"(email=`{acc_vault[host]['email']}`, filled=`{len(actions)}`, unanswered=`{len(unanswered)}`)."
    )
    return 0


def run_captcha(
    session_id: str,
    *,
    auto_vnc: bool,
    rpc_fn: Callable[..., tuple[int, Any]],
    send_shot_fn: Callable[..., bool],
) -> int:
    code, res = rpc_fn(
        "POST",
        "/v1/captcha_check",
        {"session_id": session_id, "try_solve": True, "auto_vnc": auto_vnc},
        timeout=30,
    )
    if code != 200 or not isinstance(res, dict):
        print(f"❌ CAPTCHA check failed (`HTTP {code}`): `{res}`")
        return 1
    cap = res.get("captcha") or {}
    if not cap.get("detected"):
        print(f"🟢 Капча на вкладке `{session_id}` отсутствует или успешно пройдена (`{res.get('url')}`)!")
        return 0
    vnc = res.get("vnc") or {}
    msg = (
        f"🧩 **[CAPTCHA DETECTED | `{session_id}`]**\n"
        f"• **Тип**: `{cap.get('kind')}` — {cap.get('detail')}\n"
        f"• **URL**: `{res.get('url')}`"
    )
    if vnc.get("vnc_password"):
        msg += f"\n• **noVNC OTP (10 мин)**: `{vnc['vnc_password']}`\n• `ssh -L 18797:127.0.0.1:18797 operator@100.64.0.10`"
    if res.get("screenshot_name"):
        send_shot_fn(res["screenshot_name"], msg)
    print(msg)
    return 0


def run_stats(
    *,
    sent_log_json: Path,
    pending_list: list[Any],
) -> int:
    rows = []
    if sent_log_json.is_file():
        try:
            rows = json.loads(sent_log_json.read_text(encoding="utf-8"))
        except Exception:
            rows = []
    verified = [r for r in rows if isinstance(r, dict) and r.get("verified") is True]
    legacy_unverified = [
        r for r in rows if isinstance(r, dict) and r.get("channel") == "aegis-browser-ats" and r.get("verified") is not True
    ]
    email_or_pkg = [r for r in rows if isinstance(r, dict) and r.get("channel") != "aegis-browser-ats"]
    print("📊 **[HONEST APPLICATION PROOF AUDIT]**")
    print(f"• ✅ **VERIFIED_SENT (подтверждено сервером + пруф + ATS-CV)**: `{len(verified)}`")
    print(f"• ⏳ **PENDING_STAGED (ждут подтверждения / VNC)**: `{len(pending_list)}`")
    print(f"• ⚠️ **LEGACY_UNVERIFIED (старые записи до фикса верификации)**: `{len(legacy_unverified)}`")
    print(f"• ✉️ **Email / Packaged (не браузерные)**: `{len(email_or_pkg)}`")
    if verified:
        print("\n✅ **Последние верифицированные отправки:**")
        for r in verified[-5:]:
            print(
                f"  - `{r.get('sent_at')}` | **{r.get('role')}** @ `{r.get('company')}` "
                f"| ATS=`{r.get('ats_score_pct', '?')}%` | proofs=`{r.get('proof_signals')}`"
            )
    return 0


def run_vnc(mode: str, *, rpc_fn: Callable[..., tuple[int, Any]]) -> int:
    enable = mode.lower() not in ("off", "0", "false", "stop")
    code, res = rpc_fn("POST", "/v1/vnc", {"enable": enable, "ttl_seconds": 600})
    if code != 200:
        print(f"❌ Ошибка управления noVNC (`HTTP {code}`): `{res}`")
        return 1
    if enable:
        print(
            "🖥️ **[AEGIS-BROWSER noVNC ВКЛЮЧЁН НА 10 МИНУТ (OTP PROTECTED)]**\n"
            f"• **Одноразовый пароль VNC**: `{res.get('vnc_password', '')}`\n"
            "• Привязан строго к `127.0.0.1:18797` на Fedora 44.\n"
            "• Проброс с телефона/ноутбука по Tailscale SSH:\n"
            "  `ssh -L 18797:127.0.0.1:18797 operator@100.64.0.10`\n"
            "• Открыть в браузере: `http://127.0.0.1:18797/vnc.html?autoconnect=true`"
        )
    else:
        print("🔒 **noVNC выключен.**")
    return 0
