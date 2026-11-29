"""Humanized behavioral biometrics for Patchright (Bezier mouse trajectories, Gaussian typing, cookie banners)."""
from __future__ import annotations

import asyncio
import json
import random
import urllib.request
from typing import Any


def detect_outbound_timezone(default_tz: str = "UTC") -> str:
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
    """Best-effort dismissal of common OneTrust / GDPR overlays so forms are unobstructed."""
    selectors = (
        "#onetrust-accept-btn-handler",
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
        'button:has-text("Accept all")',
        'button:has-text("Accept All")',
        'button:has-text("Allow all")',
    )
    for sel in selectors:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=250):
                await loc.click(timeout=800)
                await asyncio.sleep(0.15)
                break
        except Exception:
            continue
