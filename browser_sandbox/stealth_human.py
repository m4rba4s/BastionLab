"""Humanized behavioral biometrics for Patchright (Bezier mouse trajectories, Gaussian typing, cookie banners)."""
from __future__ import annotations

import asyncio
import json
import random
import urllib.request
from typing import Any


def detect_outbound_timezone(default_tz: str = "Europe/Remote") -> str:
    """Detect timezone matching outbound public IP once at startup so GeoIP == Intl timezone."""
    for url, key in (
        ("https://ipapi.co/json/", "timezone"),
        ("http://ip-api.com/json/?fields=timezone", "timezone"),
    ):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", "ignore"))
                tz = str(data.get(key) or "").strip()
                if "/" in tz and len(tz) < 48:
                    return tz
        except Exception:
            continue
    return default_tz


def _cubic_bezier(p0: tuple[float, float], p1: tuple[float, float], p2: tuple[float, float], p3: tuple[float, float], steps: int) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        u = 1.0 - t
        x = (u**3) * p0[0] + 3 * (u**2) * t * p1[0] + 3 * u * (t**2) * p2[0] + (t**3) * p3[0]
        y = (u**3) * p0[1] + 3 * (u**2) * t * p1[1] + 3 * u * (t**2) * p2[1] + (t**3) * p3[1]
        pts.append((x + random.uniform(-0.8, 0.8), y + random.uniform(-0.8, 0.8)))
    return pts


async def human_move_and_click(page: Any, locator: Any, cur_pos: list[float]) -> None:
    """Scroll into view, glide mouse along a cubic Bezier curve, and click naturally."""
    try:
        await locator.scroll_into_view_if_needed(timeout=4000)
    except Exception:
        pass
    await asyncio.sleep(random.uniform(0.05, 0.14))

    box = None
    try:
        box = await locator.bounding_box(timeout=3000)
    except Exception:
        box = None

    if box and box["width"] > 2 and box["height"] > 2:
        tx = box["x"] + box["width"] * random.uniform(0.32, 0.68)
        ty = box["y"] + box["height"] * random.uniform(0.32, 0.68)
        sx, sy = cur_pos[0], cur_pos[1]
        c1 = (sx + (tx - sx) * 0.3 + random.uniform(-40, 40), sy + (ty - sy) * 0.15 + random.uniform(-35, 35))
        c2 = (sx + (tx - sx) * 0.75 + random.uniform(-25, 25), sy + (ty - sy) * 0.85 + random.uniform(-25, 25))
        for px, py in _cubic_bezier((sx, sy), c1, c2, (tx, ty), steps=random.randint(9, 15)):
            await page.mouse.move(px, py)
            await asyncio.sleep(random.uniform(0.006, 0.016))
        cur_pos[0], cur_pos[1] = tx, ty
        await asyncio.sleep(random.uniform(0.04, 0.11))
        await page.mouse.click(tx, ty, delay=random.uniform(35, 85))
    else:
        await locator.click(timeout=5000)


async def human_fill(page: Any, locator: Any, value: str, cur_pos: list[float]) -> None:
    """Focus input and type short values with Gaussian keystroke cadence or chunked paste for essays."""
    await human_move_and_click(page, locator, cur_pos)
    try:
        await locator.fill("")
    except Exception:
        pass
    text = str(value)
    if len(text) <= 140:
        for ch in text:
            await page.keyboard.type(ch)
            delay_ms = max(18.0, min(115.0, random.gauss(48.0, 16.0)))
            await asyncio.sleep(delay_ms / 1000.0)
    else:
        await locator.fill(text)
    await asyncio.sleep(random.uniform(0.05, 0.15))


async def dismiss_cookie_banners(page: Any) -> None:
    """Best-effort dismissal of common EN/CZ/SK/PT/EU GDPR overlays so forms are unobstructed."""
    selectors = (
        "#onetrust-accept-btn-handler",
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
        'button:has-text("Accept all")',
        'button:has-text("Accept All")',
        'button:has-text("Allow all")',
        'button:has-text("Přijmout vše")',
        'button:has-text("Souhlasím")',
        'button:has-text("Prijať všetko")',
        'button:has-text("Súhlasím")',
        'button:has-text("Aceitar todos")',
        'button:has-text("Aceitar tudo")',
        'button:has-text("Concordo")',
        'button:has-text("Zaakceptuj")',
    )
    for sel in selectors:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=220):
                await loc.click(timeout=800)
                await asyncio.sleep(0.15)
                break
        except Exception:
            continue


async def detect_captcha_challenge(page: Any) -> dict[str, Any]:
    """Detect active Cloudflare Turnstile, reCAPTCHA, hCaptcha, Arkose, or bot-interstitial challenges."""
    try:
        info = await page.evaluate(
            """() => {
                const title = (document.title || "").toLowerCase();
                const bodyText = ((document.body && document.body.innerText) || "").slice(0, 2500).toLowerCase();
                const iframes = Array.from(document.querySelectorAll("iframe"));
                const out = { detected: false, kind: "", sitekey: "", iframe_src: "", detail: "", solved: false };

                // Check already-solved response tokens
                const cfResp = document.querySelector('input[name="cf-turnstile-response"]');
                const gResp = document.querySelector('textarea[name="g-recaptcha-response"]');
                const hResp = document.querySelector('textarea[name="h-captcha-response"]');
                const hasCfToken = !!(cfResp && String(cfResp.value || "").trim().length > 10);
                const hasGToken = !!(gResp && String(gResp.value || "").trim().length > 10);
                const hasHToken = !!(hResp && String(hResp.value || "").trim().length > 10);

                for (const fr of iframes) {
                    const src = String(fr.getAttribute("src") || "").toLowerCase();
                    const rect = fr.getBoundingClientRect();
                    const visible = rect.width > 10 && rect.height > 10;
                    if (src.includes("challenges.cloudflare.com") || src.includes("turnstile")) {
                        out.detected = !hasCfToken;
                        out.kind = "cloudflare_turnstile";
                        out.iframe_src = src.slice(0, 180);
                        out.solved = hasCfToken;
                        out.detail = visible ? "Visible Cloudflare Turnstile widget" : "Cloudflare Turnstile iframe";
                        break;
                    }
                    if (src.includes("hcaptcha.com")) {
                        out.detected = !hasHToken;
                        out.kind = "hcaptcha";
                        out.iframe_src = src.slice(0, 180);
                        out.solved = hasHToken;
                        out.detail = visible ? "Visible hCaptcha widget" : "hCaptcha iframe";
                        break;
                    }
                    if (src.includes("google.com/recaptcha") || src.includes("recaptcha.net")) {
                        // Ignore invisible v3 badges unless visible challenge bframe/anchor is present
                        if (src.includes("bframe") || (src.includes("anchor") && visible)) {
                            out.detected = !hasGToken;
                            out.kind = src.includes("bframe") ? "recaptcha_visual" : "recaptcha_checkbox";
                            out.iframe_src = src.slice(0, 180);
                            out.solved = hasGToken;
                            out.detail = "reCAPTCHA challenge";
                            break;
                        }
                    }
                    if (src.includes("arkoselabs") || src.includes("funcaptcha") || src.includes("captcha-delivery")) {
                        out.detected = true;
                        out.kind = src.includes("captcha-delivery") ? "datadome" : "arkose";
                        out.iframe_src = src.slice(0, 180);
                        out.detail = "Anti-bot interactive challenge";
                        break;
                    }
                }

                if (!out.kind) {
                    const skEl = document.querySelector("[data-sitekey]");
                    if (skEl) {
                        out.sitekey = String(skEl.getAttribute("data-sitekey") || "");
                        const cls = String(skEl.className || "").toLowerCase();
                        if (cls.includes("cf-turnstile") && !hasCfToken) {
                            out.detected = true; out.kind = "cloudflare_turnstile"; out.detail = "cf-turnstile container";
                        } else if (cls.includes("h-captcha") && !hasHToken) {
                            out.detected = true; out.kind = "hcaptcha"; out.detail = "h-captcha container";
                        } else if (cls.includes("g-recaptcha") && !hasGToken) {
                            out.detected = true; out.kind = "recaptcha_checkbox"; out.detail = "g-recaptcha container";
                        }
                    }
                }

                if (!out.detected) {
                    if (
                        title.includes("just a moment") ||
                        title.includes("attention required") ||
                        bodyText.includes("verify you are human") ||
                        bodyText.includes("checking your browser before accessing") ||
                        bodyText.includes("please complete the security check")
                    ) {
                        out.detected = true;
                        out.kind = "cloudflare_interstitial";
                        out.detail = "Interstitial human verification page";
                    }
                }
                return out;
            }"""
        )
        return info if isinstance(info, dict) else {"detected": False}
    except Exception:
        return {"detected": False}


async def attempt_native_captcha_click(page: Any, cur_pos: list[float], max_wait_s: float = 7.0) -> dict[str, Any]:
    """
    Attempt non-evasive native human-cadence checkbox click on Cloudflare Turnstile /
    reCAPTCHA / hCaptcha anchor widget in headful Patchright Chromium.
    Returns updated captcha status (honestly reports visual challenges that need human/VNC).
    """
    status = await detect_captcha_challenge(page)
    if not status.get("detected"):
        return {"solved": True, "kind": status.get("kind", ""), "detail": "No active CAPTCHA"}

    kind = str(status.get("kind") or "")
    # For Cloudflare interstitial, wait 3s first — headful Patchright often auto-passes JS challenge
    if kind == "cloudflare_interstitial":
        await asyncio.sleep(3.2)
        status = await detect_captcha_challenge(page)
        if not status.get("detected"):
            return {"solved": True, "kind": kind, "detail": "Interstitial auto-cleared"}

    # Try clicking Turnstile / checkbox iframe center with human Bezier trajectory
    iframe_selectors = (
        'iframe[src*="challenges.cloudflare.com"]',
        'iframe[src*="turnstile"]',
        'iframe[src*="recaptcha/api2/anchor"]',
        'iframe[src*="recaptcha/enterprise/anchor"]',
        'iframe[src*="hcaptcha.com/captcha"]',
        ".cf-turnstile",
    )
    clicked = False
    for sel in iframe_selectors:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=400):
                box = await loc.bounding_box(timeout=1000)
                if box and box["width"] > 20 and box["height"] > 20:
                    # Click near left checkbox region (~32px from left edge, vertical center)
                    tx = box["x"] + min(32.0, box["width"] * 0.25) + random.uniform(-3.0, 3.0)
                    ty = box["y"] + box["height"] * 0.5 + random.uniform(-3.0, 3.0)
                    sx, sy = cur_pos[0], cur_pos[1]
                    c1 = (sx + (tx - sx) * 0.35 + random.uniform(-30, 30), sy + (ty - sy) * 0.2 + random.uniform(-25, 25))
                    c2 = (sx + (tx - sx) * 0.72 + random.uniform(-20, 20), sy + (ty - sy) * 0.8 + random.uniform(-20, 20))
                    for px, py in _cubic_bezier((sx, sy), c1, c2, (tx, ty), steps=random.randint(10, 16)):
                        await page.mouse.move(px, py)
                        await asyncio.sleep(random.uniform(0.008, 0.018))
                    cur_pos[0], cur_pos[1] = tx, ty
                    await asyncio.sleep(random.uniform(0.08, 0.18))
                    await page.mouse.click(tx, ty, delay=random.uniform(45, 95))
                    clicked = True
                    break
        except Exception:
            continue

    deadline = asyncio.get_event_loop().time() + max(2.0, min(12.0, max_wait_s))
    while asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(1.0)
        after = await detect_captcha_challenge(page)
        if not after.get("detected") or after.get("solved"):
            return {"solved": True, "kind": kind, "clicked": clicked, "detail": "Native checkbox verified"}

    final_state = await detect_captcha_challenge(page)
    return {
        "solved": False,
        "kind": final_state.get("kind") or kind,
        "clicked": clicked,
        "sitekey": final_state.get("sitekey", ""),
        "detail": final_state.get("detail") or "Interactive visual CAPTCHA requires human VNC handoff",
    }
