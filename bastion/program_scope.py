#!/usr/bin/env python3
"""
Item 3 & 5 & 10: Fail-Closed Legal Program Scope-Guard, NDA LLM Lock & Disclosure Deduplicator
(`bastion/program_scope.py`).

Legal & operational safety layer enforced BEFORE any network probe, external submission,
or external LLM call on third-party/client targets:
  1. Program Policy Registry (`0600` JSON) for Immunefi, HackerOne, huntr, Cantina, and
     Direct Client Rules-of-Engagement (RoE):
     - `safe_harbor` (required True unless explicit signed `client_roe_ref`)
     - `in_scope_assets` (domains, URL prefixes, repos, contract addresses)
     - `out_of_scope_assets` (explicit exclusions override in-scope)
     - `deployed_only` (prevents reporting HEAD-only bugs when program scopes only deployed assets)
     - `prohibited_actions` (e.g., `dos`, `social_engineering`, `automated_scanning`)
     - `nda_no_external_llm` (blocks uploading client code/data to external LLM APIs without written consent)
     - `payout_table_usd` (`critical`, `high`, `medium`)
  2. Emergency Kill-Switch (`BASTION_KILL_SWITCH=1` or kill-switch file): immediately halts all
     external target actions fail-closed.
  3. Disclosure Deduplicator: checks candidate findings against known CVEs/GHSAs/prior disclosures
     before spending engineering hours.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

VALID_PLATFORMS = frozenset({"immunefi", "hackerone", "huntr", "cantina", "sherlock", "code4rena", "client_roe"})

DEFAULT_PROHIBITED_ACTIONS = (
    "dos",
    "ddos",
    "social_engineering",
    "phishing",
    "physical_access",
    "mass_data_exfiltration",
)


def is_kill_switch_active(kill_file: Path | None = None) -> tuple[bool, str]:
    """Check global emergency kill-switch (env var or sentinel file)."""
    if os.environ.get("BASTION_KILL_SWITCH", "").strip().lower() in ("1", "true", "yes", "on"):
        return True, "BASTION_KILL_SWITCH environment variable is active"
    if kill_file is not None and kill_file.exists():
        return True, f"Kill-switch sentinel file present: {kill_file}"
    return False, "inactive"


def _normalize_asset(raw: str) -> str:
    s = (raw or "").strip().lower().rstrip("/")
    if s.startswith(("http://", "https://")):
        p = urllib.parse.urlparse(s)
        host = (p.hostname or "").lower().rstrip(".")
        path = p.path.rstrip("/")
        return f"{host}{path}"
    return s


def _asset_matches(target: str, pattern: str) -> bool:
    t = _normalize_asset(target)
    p = _normalize_asset(pattern)
    if not t or not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        t_host = t.split("/", 1)[0]
        return t_host == base or t_host.endswith("." + base)
    if "/" in p:
        return t == p or t.startswith(p + "/")
    t_host = t.split("/", 1)[0]
    return t == p or t_host == p


class ProgramScopeGuard:
    """Fail-closed legal scope registry & pre-action gatekeeper."""

    def __init__(self, registry_path: Path | str, *, kill_file: Path | None = None) -> None:
        self.registry_path = Path(registry_path)
        self.kill_file = kill_file
        self._programs: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.registry_path.is_file():
            return
        try:
            data = json.loads(self.registry_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("programs"), dict):
                self._programs = data["programs"]
        except Exception:
            self._programs = {}

    def _save(self) -> None:
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "programs": self._programs,
        }
        fd, tmp = tempfile.mkstemp(dir=str(self.registry_path.parent), prefix=".psg_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.registry_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def register_program(
        self,
        *,
        program_id: str,
        platform: str,
        in_scope_assets: list[str],
        out_of_scope_assets: list[str] | None = None,
        safe_harbor: bool = True,
        client_roe_ref: str = "",
        deployed_only: bool = False,
        prohibited_actions: list[str] | None = None,
        nda_no_external_llm: bool = False,
        payout_table_usd: dict[str, float] | None = None,
        known_disclosures: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        pid = re.sub(r"[^a-zA-Z0-9._-]+", "_", program_id.strip()).strip("_").lower()
        if not pid:
            raise ValueError("program_id must be non-empty")
        plat = platform.strip().lower()
        if plat not in VALID_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}; expected {sorted(VALID_PLATFORMS)}")
        if not in_scope_assets:
            raise ValueError("in_scope_assets must contain at least one explicit asset")

        prohib = sorted({a.strip().lower() for a in (prohibited_actions or list(DEFAULT_PROHIBITED_ACTIONS)) if a.strip()})
        rec = {
            "program_id": pid,
            "platform": plat,
            "safe_harbor": bool(safe_harbor),
            "client_roe_ref": client_roe_ref.strip(),
            "deployed_only": bool(deployed_only),
            "in_scope_assets": [str(a).strip() for a in in_scope_assets if str(a).strip()],
            "out_of_scope_assets": [str(a).strip() for a in (out_of_scope_assets or []) if str(a).strip()],
            "prohibited_actions": prohib,
            "nda_no_external_llm": bool(nda_no_external_llm),
            "payout_table_usd": dict(payout_table_usd or {}),
            "known_disclosures": list(known_disclosures or []),
            "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._programs[pid] = rec
        self._save()
        return rec

    def list_programs(self) -> list[dict[str, Any]]:
        return [self._programs[k] for k in sorted(self._programs)]

    def assert_action_authorized(
        self,
        *,
        program_id: str,
        target: str,
        action: str = "passive_audit",
        target_is_deployed: bool = True,
        uses_external_llm: bool = False,
    ) -> dict[str, Any]:
        """
        Fail-closed pre-action legal & scope gate.
        Raises PermissionError on kill-switch, missing program, missing safe harbor/RoE,
        out-of-scope target, deployed-only violation, prohibited action, or NDA LLM violation.
        """
        killed, kill_reason = is_kill_switch_active(self.kill_file)
        if killed:
            raise PermissionError(f"KILL_SWITCH_ACTIVE: {kill_reason}")

        pid = program_id.strip().lower()
        prog = self._programs.get(pid)
        if prog is None:
            raise PermissionError(f"SCOPE_GUARD_BLOCK: unknown program '{program_id}' (register scope first)")

        if not prog.get("safe_harbor") and not prog.get("client_roe_ref"):
            raise PermissionError(
                f"SCOPE_GUARD_BLOCK: program '{pid}' has neither Safe Harbor nor signed client_roe_ref"
            )

        act = action.strip().lower()
        if act in set(prog.get("prohibited_actions") or []):
            raise PermissionError(f"SCOPE_GUARD_BLOCK: action '{act}' is explicitly prohibited by '{pid}'")

        if prog.get("nda_no_external_llm") and uses_external_llm:
            raise PermissionError(
                f"NDA_LLM_BLOCK: program '{pid}' forbids sending client data to external LLM APIs (use local-only mode)"
            )

        if prog.get("deployed_only") and not target_is_deployed:
            raise PermissionError(
                f"SCOPE_GUARD_BLOCK: program '{pid}' scopes deployed assets ONLY (unreleased branch/HEAD is out of scope)"
            )

        for oos in prog.get("out_of_scope_assets") or []:
            if _asset_matches(target, oos):
                raise PermissionError(f"SCOPE_GUARD_BLOCK: target '{target}' matches out_of_scope rule '{oos}'")

        matched_rule = ""
        for inc in prog.get("in_scope_assets") or []:
            if _asset_matches(target, inc):
                matched_rule = inc
                break
        if not matched_rule:
            raise PermissionError(f"SCOPE_GUARD_BLOCK: target '{target}' is NOT in in_scope_assets of '{pid}'")

        return {
            "authorized": True,
            "program_id": pid,
            "platform": prog["platform"],
            "matched_rule": matched_rule,
            "safe_harbor": prog["safe_harbor"],
            "client_roe_ref": prog["client_roe_ref"],
            "nda_no_external_llm": prog["nda_no_external_llm"],
        }

    def check_known_disclosure(
        self,
        *,
        program_id: str,
        cve_id: str = "",
        file_sink_key: str = "",
        summary: str = "",
    ) -> dict[str, Any]:
        """Check whether a candidate finding duplicates an already disclosed CVE/GHSA/advisory."""
        prog = self._programs.get(program_id.strip().lower())
        if prog is None:
            return {"duplicate": False, "matched": None}

        cve_norm = cve_id.strip().upper()
        fs_norm = file_sink_key.strip().lower()
        sum_hash = hashlib.sha256(re.sub(r"\s+", " ", summary.strip().lower()).encode("utf-8")).hexdigest()[:16] if summary.strip() else ""

        for item in prog.get("known_disclosures") or []:
            if cve_norm and str(item.get("cve_id") or "").strip().upper() == cve_norm:
                return {"duplicate": True, "matched": item, "reason": f"cve_match:{cve_norm}"}
            if fs_norm and str(item.get("file_sink_key") or "").strip().lower() == fs_norm:
                return {"duplicate": True, "matched": item, "reason": f"file_sink_match:{fs_norm}"}
            if sum_hash and str(item.get("summary_hash") or "") == sum_hash:
                return {"duplicate": True, "matched": item, "reason": "summary_hash_match"}
        return {"duplicate": False, "matched": None}
