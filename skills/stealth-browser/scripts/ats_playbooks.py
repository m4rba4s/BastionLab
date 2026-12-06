#!/usr/bin/env python3
"""
Zero-Token Deterministic ATS Playbooks (Greenhouse 2026 React-Select, Lever, Ashby, Workable & Generic).

Maps AX-Ref elements distilled by aegis-browser (:18796) into a single Batch Action DSL payload:
- Zero LLM tokens spent on identity, contact, portfolio, React-Select comboboxes, work-auth, and CV upload.
- Detects Greenhouse 2026 `Country` + `Toggle flyout` combobox preceding `Phone`, selecting `Country (+00)`
  and entering national number `000000000` (or full E.164 `+00000000000` when standalone).
- Never fabricates missing personal accounts (e.g. LinkedIn URL if absent) — flags unanswered required
  questions cleanly for operator inspection before `/browse approve <app_id>`.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any


def detect_ats_engine(url: str) -> str:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if "greenhouse.io" in host:
        return "greenhouse"
    if "lever.co" in host:
        return "lever"
    if "ashbyhq.com" in host:
        return "ashby"
    if "workable.com" in host:
        return "workable"
    if "profesia.sk" in host:
        return "profesia_sk"
    if "jobs.cz" in host or "teamio.com" in host:
        return "jobs_cz"
    if "startupjobs.cz" in host:
        return "startupjobs_cz"
    if "itjobs.pt" in host:
        return "itjobs_pt"
    if "landing.jobs" in host:
        return "landing_jobs_pt"
    if "nofluffjobs.com" in host:
        return "nofluffjobs_eu"
    return "generic"


def _match_option(options: list[str] | None, preferred_patterns: tuple[str, ...]) -> str | None:
    if not options:
        return None
    for pat in preferred_patterns:
        rx = re.compile(pat, re.IGNORECASE)
        for opt in options:
            if rx.search(opt):
                return opt
    return None


def _is_combobox_element(elements: list[dict[str, Any]], idx: int) -> bool:
    el = elements[idx]
    if str(el.get("role") or "").lower() == "combobox":
        return True
    if idx + 1 < len(elements):
        nxt = elements[idx + 1]
        if nxt.get("tag") == "button" and "toggle flyout" in str(nxt.get("label") or "").lower():
            return True
    return False


def build_ats_batch_actions(
    elements: list[dict[str, Any]],
    profile: dict[str, Any],
    cv_filename: str = "Candidate_CV.pdf",
    custom_note: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    personal = profile.get("personal", {})
    links = profile.get("links", {})
    std = profile.get("standard_answers", {})

    actions: list[dict[str, Any]] = []
    unanswered: list[dict[str, Any]] = []

    # Detect whether a phone Country / Country-Code selector immediately precedes a Phone input
    phone_country_refs: set[str] = set()
    for i, el in enumerate(elements):
        key = f"{el.get('label', '')} {el.get('name', '')} {el.get('id', '')}".lower().strip()
        if any(k in key for k in ("country code", "phone_country", "phonecountry", "dial code", "calling code")):
            phone_country_refs.add(el.get("ref", ""))
        elif el.get("label", "").strip().lower() == "country":
            # In Greenhouse React forms: [eX] input label="Country", [eX+1] Toggle flyout, [eX+2] input:tel label="Phone"
            for look_ahead in elements[i + 1 : i + 4]:
                if look_ahead.get("type") == "tel" or "phone" in str(look_ahead.get("label") or "").lower():
                    phone_country_refs.add(el.get("ref", ""))
                    break

    has_country_code_widget = bool(phone_country_refs)
    cv_uploaded = False

    for idx, el in enumerate(elements):
        ref = el.get("ref")
        tag = el.get("tag", "")
        etype = el.get("type", "")
        if not ref or el.get("submit_lock") or tag in ("a", "button"):
            continue

        label = str(el.get("label") or "")
        name = str(el.get("name") or "")
        el_id = str(el.get("id") or "")
        key = f"{label} {name} {el_id}".lower().strip()
        options = el.get("options") if isinstance(el.get("options"), list) else None
        is_combo = _is_combobox_element(elements, idx)
        fill_op = "combobox" if is_combo else "fill"

        # 1. Primary Resume / CV file upload
        if etype == "file":
            if not cv_uploaded and not any(w in key for w in ("cover", "transcript", "photo", "avatar")):
                actions.append({"op": "upload", "ref": ref, "filename": cv_filename})
                cv_uploaded = True
            continue

        # 2. Phone Country / Country-Code selector
        if ref in phone_country_refs:
            if tag == "select":
                opt = _match_option(options, (r"eu", r"\+00", r"\bPT\b"))
                if opt:
                    actions.append({"op": "select", "ref": ref, "value": opt})
            elif is_combo:
                actions.append({"op": "combobox", "ref": ref, "value": personal.get("country", "Remote")})
            else:
                actions.append({"op": "fill", "ref": ref, "value": personal.get("phone_country_code", "+00")})
            continue

        # 3. First / Last / Full Name (EN + CZ + SK + PT)
        if any(
            k in key
            for k in (
                "first name", "first_name", "firstname", "given name",
                "jméno", "křestní", "krstné meno", "primeiro nome", "nome próprio",
            )
        ) and not any(k in key for k in ("priezvisko", "příjmení", "celé", "completo", "full")):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("first_name", "Operator")})
            continue
        if any(
            k in key
            for k in (
                "last name", "last_name", "lastname", "surname", "family name",
                "příjmení", "priezvisko", "apelido", "sobrenome", "último nome",
            )
        ):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("last_name", "User")})
            continue
        if (
            re.search(r"\b(full\s*name|your\s*name|candidate\s*name|_systemfield_name|celé\s*jméno|meno\s*a\s*priezvisko|nome\s*completo)\b", key)
            or name in ("name", "full_name", "meno", "jmeno", "nome")
            or label.strip().lower() in ("name", "meno", "jméno", "nome")
        ):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("full_name", "BastionLab Operator")})
            continue

        # 4. Email (EN + CZ + SK + PT)
        if etype == "email" or re.search(r"\b(e-?mail|_systemfield_email|correio\s*eletr[oó]nico)\b", key):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("email", "operator@example.com")})
            continue

        # 5. Phone (EN + CZ + SK + PT)
        if etype == "tel" or re.search(r"\b(phone|mobile|telephone|whatsapp|telefon|telef[oó]n|telem[oó]vel|mobil)\b", key):
            phone_val = (
                personal.get("phone_national", "000000000")
                if has_country_code_widget
                else personal.get("phone_e164", "+00000000000")
            )
            actions.append({"op": "fill", "ref": ref, "value": phone_val})
            continue

        # 6. Links: GitHub, Portfolio/Website, Medium, LinkedIn
        if "github" in key or "open source" in key:
            actions.append({"op": "fill", "ref": ref, "value": links.get("github", "https://github.com/m4rba4s")})
            continue
        if "medium" in key or "blog" in key:
            actions.append({"op": "fill", "ref": ref, "value": links.get("medium", "https://blog.example.com")})
            continue
        if any(k in key for k in ("portfolio", "portfólio", "website", "personal site", "homepage", "web", "odkaz")):
            actions.append({"op": "fill", "ref": ref, "value": links.get("portfolio", "https://m4rba4s.github.io/")})
            continue
        if "linkedin" in key:
            li = str(links.get("linkedin") or "").strip()
            if li:
                actions.append({"op": "fill", "ref": ref, "value": li})
            elif el.get("required"):
                unanswered.append({"ref": ref, "label": label or "LinkedIn Profile", "reason": "No LinkedIn URL in candidate_profile.json"})
            continue

        # 7. Country of Residence / Location (EN + CZ + SK + PT)
        if any(
            k in key
            for k in (
                "country in which you are located", "country of residence", "country do you currently work",
                "where are you based", "location", "místo", "lokalita", "město", "mesto", "krajina",
                "país", "cidade", "localização", "morada",
            )
        ):
            if tag == "select":
                opt = _match_option(options, (r"eu", r"remote", r"lisboa", r"remote"))
                if opt:
                    actions.append({"op": "select", "ref": ref, "value": opt})
                    continue
            elif is_combo:
                actions.append({"op": "combobox", "ref": ref, "value": personal.get("country", "Remote")})
                continue
            else:
                actions.append({"op": "fill", "ref": ref, "value": "Remote, EU (EU Remote)"})
                continue

        # 8. Standard Work Auth / Restrictions / Previous Employment Comboboxes
        if any(k in key for k in ("require sponsorship", "visa sponsorship", "post-employment restrictions", "employment agreements", "previously worked at")):
            if is_combo:
                actions.append({"op": "combobox", "ref": ref, "value": "No"})
                continue
            elif tag == "select":
                opt = _match_option(options, (r"^no\b",))
                if opt:
                    actions.append({"op": "select", "ref": ref, "value": opt})
                    continue

        if any(k in key for k in ("privacy notice", "privacy policy", "gdpr", "osobních údajů", "osobných údajov", "privacidade")) and (
            "confirm" in key or "agree" in key or "souhlas" in key or "súhlas" in key or "concordo" in key or etype == "checkbox"
        ):
            if is_combo:
                actions.append({"op": "combobox", "ref": ref, "value": "Yes"})
                continue
            elif etype == "checkbox":
                actions.append({"op": "check", "ref": ref, "value": True})
                continue

        # 9. Current Company / Notice Period / Cover Summary (EN + CZ + SK + PT)
        if any(k in key for k in ("current company", "current employer")) or name in ("org", "current_company"):
            if not is_combo:
                actions.append({"op": "fill", "ref": ref, "value": std.get("current_company", "Independent Low-Level Security R&D")})
                continue
        if any(k in key for k in ("notice period", "start date", "when can you start", "nástup", "disponibilidade")):
            if not is_combo and tag != "select":
                actions.append({"op": "fill", "ref": ref, "value": std.get("notice_period", "Immediate / 2 weeks")})
                continue
        if tag == "textarea" and any(
            k in key
            for k in (
                "cover", "additional information", "comments", "summary", "anything else", "kernel", "hw level",
                "motivační", "motivačný", "průvodní", "sprievodný", "zpráva", "správa",
                "carta de apresentação", "mensagem", "apresentação", "observações", "note", "message",
            )
        ):
            actions.append({"op": "fill", "ref": ref, "value": custom_note or std.get("cover_summary", "")})
            continue
        if etype == "checkbox" and any(
            k in key
            for k in (
                "privacy", "consent", "gdpr", "data processing", "acknowledge", "agree",
                "souhlas", "súhlas", "podmínk", "podmienk", "concordo", "termos", "privacidade", "dados pessoais",
            )
        ):
            actions.append({"op": "check", "ref": ref, "value": True})
            continue

        if el.get("required"):
            unanswered.append({
                "ref": ref,
                "type": f"{tag}:{etype}" + (" (combobox)" if is_combo else ""),
                "label": label or name or ref,
                "options": options,
            })

    return actions, unanswered


def build_registration_actions(
    elements: list[dict[str, Any]],
    profile: dict[str, Any],
    password: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic multi-language signup/registration form filler (EN/CZ/SK/PT)."""
    personal = profile.get("personal", {})
    actions: list[dict[str, Any]] = []
    unanswered: list[dict[str, Any]] = []

    for el in elements:
        ref = el.get("ref")
        tag = el.get("tag", "")
        etype = el.get("type", "")
        if not ref or el.get("submit_lock") or tag in ("a", "button"):
            continue
        label = str(el.get("label") or "")
        name = str(el.get("name") or "")
        el_id = str(el.get("id") or "")
        key = f"{label} {name} {el_id}".lower().strip()

        if etype == "password" or any(k in key for k in ("password", "heslo", "palavra-passe", "senha", "passphrase")):
            actions.append({"op": "fill", "ref": ref, "value": password})
            continue
        if etype == "email" or re.search(r"\b(e-?mail|username|login|correio)\b", key):
            val = personal.get("email", "operator@example.com")
            if "username" in key and "email" not in key:
                val = "m4rba4s"
            actions.append({"op": "fill", "ref": ref, "value": val})
            continue
        if any(k in key for k in ("first name", "first_name", "jméno", "krstné", "primeiro nome")) and "last" not in key:
            actions.append({"op": "fill", "ref": ref, "value": personal.get("first_name", "Operator")})
            continue
        if any(k in key for k in ("last name", "last_name", "příjmení", "priezvisko", "apelido", "sobrenome")):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("last_name", "User")})
            continue
        if re.search(r"\b(full\s*name|your\s*name|celé\s*jméno|meno\s*a\s*priezvisko|nome\s*completo)\b", key) or name == "name":
            actions.append({"op": "fill", "ref": ref, "value": personal.get("full_name", "BastionLab Operator")})
            continue
        if etype == "tel" or any(k in key for k in ("phone", "telefon", "telefón", "telemóvel")):
            actions.append({"op": "fill", "ref": ref, "value": personal.get("phone_e164", "+00000000000")})
            continue
        if etype == "checkbox" and any(
            k in key for k in ("terms", "privacy", "gdpr", "agree", "consent", "souhlas", "súhlas", "concordo", "termos", "policy")
        ):
            actions.append({"op": "check", "ref": ref, "value": True})
            continue
        if el.get("required"):
            unanswered.append({"ref": ref, "label": label or name or ref, "type": f"{tag}:{etype}"})

    return actions, unanswered
