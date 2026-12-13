#!/usr/bin/env python3
"""
Zero-Dependency Authenticated GitHub API CLI (`gh_api.py`) — Drop-In Companion for Jenny.

Eliminates `gh: command not found` errors by wrapping GitHub REST API v3 directly with
the existing `GITHUB_TOKEN` from `.secrets.env` (never prints secrets).

Usage:
  gh_api.py whoami
  gh_api.py prs [--state open|closed|all]
  gh_api.py pr <owner/repo#num>
  gh_api.py issue <owner/repo#num>
  gh_api.py checks <owner/repo#num>
  gh_api.py releases <owner/repo>
  gh_api.py create-release <owner/repo> <tag> <title> [--body "..."] [--draft]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    if SECRETS_FILE.is_file():
        for line in SECRETS_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith("GITHUB_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _req(method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 15) -> tuple[int, Any]:
    tok = _gh_token()
    if not tok:
        raise RuntimeError("GITHUB_TOKEN not found in env or .secrets.env")
    url = path if path.startswith("https://") else f"https://api.github.com{path}"
    headers = {
        "User-Agent": "Jenny-GH-API/1.0",
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {tok}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2_000_000).decode("utf-8", "ignore")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read(65536).decode("utf-8", "ignore")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"error": raw or f"HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 503, {"error": f"Network connection error: {exc}"}


def _parse_ref(ref: str) -> tuple[str, int]:
    s = ref.strip()
    m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:pull|issues)/(\d+)", s)
    if m:
        return m.group(1), int(m.group(2))
    m2 = re.match(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)$", s)
    if m2:
        return m2.group(1), int(m2.group(2))
    raise ValueError(f"Expected owner/repo#num or GitHub URL, got: {ref}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Authenticated GitHub API CLI for Jenny")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("whoami")

    p_prs = sub.add_parser("prs")
    p_prs.add_argument("--state", choices=["open", "closed", "all"], default="open")
    p_prs.add_argument("--limit", type=int, default=15)

    p_pr = sub.add_parser("pr")
    p_pr.add_argument("target")

    p_iss = sub.add_parser("issue")
    p_iss.add_argument("target")

    p_chk = sub.add_parser("checks")
    p_chk.add_argument("target")

    p_rels = sub.add_parser("releases")
    p_rels.add_argument("repo")

    p_crel = sub.add_parser("create-release")
    p_crel.add_argument("repo")
    p_crel.add_argument("tag")
    p_crel.add_argument("title")
    p_crel.add_argument("--body", default="")
    p_crel.add_argument("--draft", action="store_true", default=True, help="Create as draft by default for safety")
    p_crel.add_argument("--publish", action="store_true", help="Publish immediately (non-draft)")

    ns = ap.parse_args()
    if ns.cmd == "whoami":
        code, data = _req("GET", "/user")
        if code != 200:
            print(f"❌ Auth failed (HTTP {code}): {data}")
            return 1
        print(f"🟢 GitHub Authenticated: `{data.get('login')}` (public_repos={data.get('public_repos')})")
        return 0

    if ns.cmd == "prs":
        code, me = _req("GET", "/user")
        login = me.get("login", "m4rba4s") if code == 200 else "m4rba4s"
        q = f"is:pr author:{login}" + (f" is:{ns.state}" if ns.state != "all" else "")
        code, res = _req("GET", f"/search/issues?q={urllib.parse.quote(q)}&sort=updated&per_page={ns.limit}")
        if code != 200:
            print(f"❌ Search failed (HTTP {code}): {res}")
            return 1
        items = res.get("items") or []
        print(f"📋 **[GITHUB PRs for `{login}` | state=`{ns.state}` | count=`{len(items)}`]**")
        for it in items:
            repo = str(it.get("repository_url") or "").split("/repos/")[-1]
            st = "MERGED" if (it.get("pull_request") or {}).get("merged_at") else it.get("state", "?").upper()
            print(f"• [{st}] `{repo}#{it.get('number')}` — {str(it.get('title',''))[:68]} | {it.get('html_url')}")
        return 0

    if ns.cmd == "pr":
        repo, num = _parse_ref(ns.target)
        code, pr = _req("GET", f"/repos/{repo}/pulls/{num}")
        if code != 200:
            print(f"❌ PR fetch failed (HTTP {code}): {pr}")
            return 1
        _, rev = _req("GET", f"/repos/{repo}/pulls/{num}/reviews")
        _, com = _req("GET", f"/repos/{repo}/issues/{num}/comments?per_page=20")
        print(f"🔀 **[{repo}#{num}] {pr.get('title')}**")
        print(f"• State: `{pr.get('state')}` | Merged: `{pr.get('merged')}` | Mergeable: `{pr.get('mergeable_state')}`")
        print(f"• Branch: `{pr.get('head', {}).get('label')}` -> `{pr.get('base', {}).get('ref')}` | +{pr.get('additions')}/-{pr.get('deletions')} ({pr.get('changed_files')} files)")
        print(f"• Reviews: `{len(rev) if isinstance(rev, list) else 0}` | Comments: `{len(com) if isinstance(com, list) else 0}` | URL: {pr.get('html_url')}")
        return 0

    if ns.cmd == "issue":
        repo, num = _parse_ref(ns.target)
        code, iss = _req("GET", f"/repos/{repo}/issues/{num}")
        if code != 200:
            print(f"❌ Issue fetch failed (HTTP {code}): {iss}")
            return 1
        labels = [l.get("name") for l in (iss.get("labels") or []) if isinstance(l, dict)]
        print(f"🎯 **[{repo}#{num}] {iss.get('title')}**")
        print(f"• State: `{iss.get('state')}` | Labels: `{labels}` | Comments: `{iss.get('comments')}`")
        print(f"• URL: {iss.get('html_url')}")
        return 0

    if ns.cmd == "checks":
        repo, num = _parse_ref(ns.target)
        code, pr = _req("GET", f"/repos/{repo}/pulls/{num}")
        if code != 200:
            print(f"❌ PR fetch failed (HTTP {code}): {pr}")
            return 1
        sha = (pr.get("head") or {}).get("sha", "")
        _, cr = _req("GET", f"/repos/{repo}/commits/{sha}/check-runs")
        runs = cr.get("check_runs") if isinstance(cr, dict) else []
        print(f"🧪 **[CI CHECKS | {repo}#{num} | {sha[:8]}]** ({len(runs or [])} runs)")
        for r in (runs or [])[:20]:
            print(f"• `{r.get('name')}`: status=`{r.get('status')}` conclusion=`{r.get('conclusion')}`")
        return 0

    if ns.cmd == "releases":
        code, rels = _req("GET", f"/repos/{ns.repo}/releases?per_page=10")
        if code != 200:
            print(f"❌ Releases fetch failed (HTTP {code}): {rels}")
            return 1
        for r in rels if isinstance(rels, list) else []:
            print(f"• `{r.get('tag_name')}` ({'DRAFT' if r.get('draft') else 'LIVE'}): {r.get('name')} | {r.get('html_url')}")
        return 0

    if ns.cmd == "create-release":
        is_draft = not ns.publish
        code, rel = _req(
            "POST",
            f"/repos/{ns.repo}/releases",
            {"tag_name": ns.tag, "name": ns.title, "body": ns.body, "draft": is_draft},
        )
        if code not in (200, 201):
            print(f"❌ Create release failed (HTTP {code}): {rel}")
            return 1
        print(f"🚀 Release created (`draft={is_draft}`): {rel.get('html_url')}")
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
