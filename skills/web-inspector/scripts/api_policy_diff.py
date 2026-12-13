#!/usr/bin/env python3
"""
Phase 4: Allowlist-Gated Differential API Policy Verifier (`api_policy_diff.py`).

Defensive QA & authorization-contract regression engine built on top of `aegis-browser`
proxy tap captures (`proxy_tap.py` + `inspector_ctl.py`) with zero new databases or containers:

  1. Strict Fail-Closed Allowlist Gate (`is_target_allowlisted`):
     Refuses any target URL/host not explicitly present in `memory/api_policy_allowlist.json`
     (`0600`) or an explicit caller allowlist. Private/loopback/internal hosts are blocked
     by default unless `allow_localhost_test=True` is set explicitly in local unit tests.
  2. Deterministic Response Normalizer (`normalize_http_response`):
     Masks dynamic JSON fields (`timestamp`, `nonce`, `request_id`, `trace_id`, UUIDs,
     ETags, ISO timestamps) and volatile HTTP headers so structural diffs stay noise-free.
  3. 4-Check Authorization Contract Verifier (`build_policy_check_requests` & `compare_policy_responses`):
     Verifies that an allowlisted protected API properly enforces:
       - `unauthenticated_check`: rejects missing credentials (401/403)
       - `role_boundary_check`: enforces role separation for secondary/lower-privilege tokens
       - `resource_isolation_check`: enforces tenant/owner isolation across adjacent resource IDs
       - `schema_strictness_check`: ignores/rejects read-only privilege fields on write endpoints
  4. BastionLab Ecosystem Integration:
     - Writes redacted `0600` regression reports (zero raw credentials/tokens stored).
     - Attaches deterministic `evidence_links` to `memory/semantic_memory.db` (Phase 1 `DedupEngine`).
     - Synthesizes defensive Sigma + Suricata monitoring rules via `detection_forge.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
ALLOWLIST_PATH = WORKSPACE / "memory" / "api_policy_allowlist.json"
REPORTS_DIR = WORKSPACE / "research" / "api_policy_reports"

for _p in (
    WORKSPACE / "skills" / "synapse-insight" / "scripts",
    WORKSPACE / "skills" / "purple-apt" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    from dedup_engine import DedupEngine
except Exception:
    DedupEngine = None  # type: ignore[assignment]

try:
    import detection_forge as _detection_forge
except Exception:
    _detection_forge = None  # type: ignore[assignment]

_AUTH_HEADER_NAMES = frozenset({
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "proxy-authorization",
})

_VOLATILE_HEADERS = frozenset({
    "date",
    "etag",
    "x-request-id",
    "x-correlation-id",
    "x-trace-id",
    "cf-ray",
    "age",
    "set-cookie",
    "x-runtime",
    "x-served-by",
})

_VOLATILE_JSON_KEYS = frozenset({
    "timestamp",
    "ts",
    "created_at",
    "updated_at",
    "expires_at",
    "nonce",
    "request_id",
    "trace_id",
    "correlation_id",
    "etag",
    "csrf_token",
    "session_id",
    "server_time",
})

_TENANT_IDENTITY_KEYS = frozenset({
    "id",
    "user_id",
    "owner_id",
    "account_id",
    "tenant_id",
    "email",
    "iban",
    "ssn",
    "balance",
    "api_key",
})

_FORBIDDEN_HOSTS = frozenset({
    "localhost",
    "host.docker.internal",
    "aegis-browser",
    "nanobot",
    "synapse-redis",
    "bounty-worker",
})
_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".gov", ".mil")
_UUID_RX = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_ISO_TS_RX = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_HEX_NONCE_RX = re.compile(r"\b[0-9a-fA-F]{24,64}\b")
_INT_SEG_RX = re.compile(r"^\d{1,18}$")
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _short_hash(val: str) -> str:
    return hashlib.sha256(str(val).encode("utf-8", errors="ignore")).hexdigest()[:10]


def _is_private_or_forbidden_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or h in _FORBIDDEN_HOSTS or any(h.endswith(s) for s in _FORBIDDEN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return (not ip.is_global) or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def load_allowlist(path: Path | None = None) -> list[str]:
    p = path or ALLOWLIST_PATH
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return [str(x).strip().lower() for x in (data.get("allowlist") or []) if str(x).strip()]
        if isinstance(data, list):
            return [str(x).strip().lower() for x in data if str(x).strip()]
    except Exception:
        return []
    return []


def save_allowlist(patterns: list[str], path: Path | None = None) -> None:
    p = path or ALLOWLIST_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    clean = sorted({str(x).strip().lower() for x in patterns if str(x).strip()})
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".apial_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"allowlist": clean, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, fh, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_target_allowlisted(
    url: str,
    allowlist: list[str] | tuple[str, ...] | None,
    *,
    allow_localhost_test: bool = False,
) -> tuple[bool, str]:
    """Fail-closed authorization gate: returns (True, matched_rule) ONLY when explicitly allowlisted."""
    raw = (url or "").strip()
    if not raw or "://" not in raw:
        return False, "invalid_url"
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"disallowed_scheme:{scheme}"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = parsed.path or "/"
    if not host:
        return False, "missing_host"
    if _is_private_or_forbidden_host(host) and not allow_localhost_test:
        return False, f"forbidden_internal_host:{host}"
    rules = [str(r).strip().lower() for r in (allowlist or []) if str(r).strip()]
    if not rules:
        return False, "empty_allowlist_fail_closed"

    for rule in rules:
        # Support either full prefix (`https://api.example.com/v1/`), wildcard (`*.example.com`), or exact host
        if "://" in rule:
            rp = urllib.parse.urlparse(rule)
            rhost = (rp.hostname or "").strip().lower().rstrip(".")
            rpath = rp.path or "/"
            if host == rhost and path.startswith(rpath):
                return True, rule
        elif rule.startswith("*."):
            base = rule[2:]
            if host == base or host.endswith("." + base):
                return True, rule
        elif "/" in rule:
            rhost, rpath_part = rule.split("/", 1)
            if host == rhost and path.startswith("/" + rpath_part):
                return True, rule
        elif host == rule:
            return True, rule
    return False, f"host_not_in_allowlist:{host}"


def _mask_volatile_value(val: Any, key_name: str = "") -> Any:
    klow = key_name.lower()
    if klow in _VOLATILE_JSON_KEYS:
        return "<MASKED_VOLATILE>"
    if isinstance(val, dict):
        return {str(k): _mask_volatile_value(v, str(k)) for k, v in sorted(val.items())}
    if isinstance(val, list):
        return [_mask_volatile_value(item) for item in val]
    if isinstance(val, str):
        s = _UUID_RX.sub("<UUID>", val)
        s = _ISO_TS_RX.sub("<ISO_TS>", s)
        s = _HEX_NONCE_RX.sub("<HEX_NONCE>", s)
        return s
    return val


def _flatten_json_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.add(full)
            keys.update(_flatten_json_keys(v, full))
    elif isinstance(obj, list) and obj:
        keys.update(_flatten_json_keys(obj[0], f"{prefix}[]"))
    return keys


def _extract_identity_fields(obj: Any) -> dict[str, Any]:
    found: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _TENANT_IDENTITY_KEYS and not isinstance(v, (dict, list)):
                found[kl] = v
            elif isinstance(v, dict):
                for sk, sv in _extract_identity_fields(v).items():
                    found.setdefault(sk, sv)
    return found


def normalize_http_response(
    status: int,
    headers: dict[str, str] | None,
    body: str,
) -> dict[str, Any]:
    """Normalize HTTP response by masking volatile timestamps/nonces/UUIDs/ETags for clean structural diffs."""
    norm_headers = {
        str(k).lower(): str(v)
        for k, v in (headers or {}).items()
        if str(k).lower() not in _VOLATILE_HEADERS
    }
    raw_body = str(body or "")
    parsed_json: Any = None
    norm_json: Any = None
    is_json = False
    try:
        parsed_json = json.loads(raw_body)
        if isinstance(parsed_json, (dict, list)):
            is_json = True
            norm_json = _mask_volatile_value(parsed_json)
    except Exception:
        parsed_json = None

    if is_json:
        canonical = json.dumps(norm_json, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        key_set = sorted(_flatten_json_keys(norm_json))
        identity_fields = _extract_identity_fields(parsed_json)
    else:
        canonical = _HEX_NONCE_RX.sub("<HEX_NONCE>", _ISO_TS_RX.sub("<ISO_TS>", _UUID_RX.sub("<UUID>", raw_body)))
        key_set = []
        identity_fields = {}

    return {
        "status": int(status),
        "headers": norm_headers,
        "is_json": is_json,
        "canonical_body": canonical,
        "canonical_len": len(canonical),
        "canonical_sha256": hashlib.sha256(canonical.encode("utf-8", errors="ignore")).hexdigest(),
        "json_keys": key_set,
        "identity_fields": identity_fields,
        "parsed_json": parsed_json,
    }


def _mutate_resource_url(url: str) -> tuple[str, bool]:
    """Derive an adjacent resource URL (numeric ID + 1 or swapped UUID) to verify tenant isolation."""
    parsed = urllib.parse.urlparse(url)
    changed = False
    segs = parsed.path.split("/")
    new_segs: list[str] = []
    for seg in segs:
        if not changed and _INT_SEG_RX.fullmatch(seg):
            new_segs.append(str(int(seg) + 1))
            changed = True
        elif not changed and _UUID_RX.fullmatch(seg):
            tail = "1" if not seg.endswith("1") else "2"
            new_segs.append(seg[:-1] + tail)
            changed = True
        else:
            new_segs.append(seg)
    new_path = "/".join(new_segs)

    qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    new_qs: list[tuple[str, str]] = []
    for k, v in qs:
        if not changed and ("id" in k.lower() or "account" in k.lower() or "user" in k.lower()):
            if _INT_SEG_RX.fullmatch(v):
                new_qs.append((k, str(int(v) + 1)))
                changed = True
                continue
            if _UUID_RX.fullmatch(v):
                tail = "1" if not v.endswith("1") else "2"
                new_qs.append((k, v[:-1] + tail))
                changed = True
                continue
        new_qs.append((k, v))

    mutated = urllib.parse.urlunparse(
        parsed._replace(path=new_path, query=urllib.parse.urlencode(new_qs))
    )
    return mutated, changed


def build_policy_check_requests(
    captured_req: dict[str, Any],
    *,
    secondary_headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic QA access-control verification variants from a captured request."""
    method = str(captured_req.get("method") or "GET").upper()
    url = str(captured_req.get("url") or "")
    base_headers = {str(k): str(v) for k, v in (captured_req.get("headers") or {}).items()}
    base_body = str(captured_req.get("body") or "")

    variants: list[dict[str, Any]] = []

    # 1. Unauthenticated check (credentials removed)
    no_auth_headers = {k: v for k, v in base_headers.items() if k.lower() not in _AUTH_HEADER_NAMES}
    variants.append({
        "check_name": "unauthenticated_check",
        "method": method,
        "url": url,
        "headers": no_auth_headers,
        "body": base_body,
    })

    # 2. Role boundary check (secondary/lower-privilege credentials)
    role_headers = dict(no_auth_headers)
    if secondary_headers:
        role_headers.update({str(k): str(v) for k, v in secondary_headers.items()})
    else:
        role_headers["Authorization"] = "Bearer qa_low_privilege_canary_token"
    variants.append({
        "check_name": "role_boundary_check",
        "method": method,
        "url": url,
        "headers": role_headers,
        "body": base_body,
    })

    # 3. Resource / tenant isolation check (adjacent numeric/UUID object reference)
    adj_url, mutated = _mutate_resource_url(url)
    if mutated:
        variants.append({
            "check_name": "resource_isolation_check",
            "method": method,
            "url": adj_url,
            "headers": dict(base_headers),
            "body": base_body,
        })

    # 4. Schema strictness check (for JSON write methods, ensure privileged fields are not accepted)
    if method in ("POST", "PUT", "PATCH") and base_body.strip().startswith("{"):
        try:
            obj = json.loads(base_body)
            if isinstance(obj, dict):
                cand = dict(obj)
                cand["role"] = "admin"
                cand["is_admin"] = True
                variants.append({
                    "check_name": "schema_strictness_check",
                    "method": method,
                    "url": url,
                    "headers": dict(base_headers),
                    "body": json.dumps(cand, ensure_ascii=False),
                })
        except Exception:
            pass

    return variants


def compare_policy_responses(
    baseline: dict[str, Any],
    check_name: str,
    variant: dict[str, Any],
) -> dict[str, Any]:
    """Compare normalized baseline vs. policy-check response and classify concrete regressions."""
    b_status = int(baseline["status"])
    v_status = int(variant["status"])
    b_keys = set(baseline.get("json_keys") or [])
    v_keys = set(variant.get("json_keys") or [])
    overlap = (len(b_keys & v_keys) / max(1, len(b_keys))) if b_keys else (1.0 if baseline["canonical_sha256"] == variant["canonical_sha256"] else 0.0)
    len_ratio = round(variant["canonical_len"] / max(1, baseline["canonical_len"]), 3)

    finding_type = ""
    severity = "NONE"
    summary = "Policy enforced cleanly."

    if 200 <= b_status < 300 and 200 <= v_status < 300:
        if check_name == "unauthenticated_check":
            if variant["canonical_sha256"] == baseline["canonical_sha256"] or (overlap >= 0.70 and len_ratio >= 0.5):
                finding_type = "MISSING_AUTH_ENFORCEMENT"
                severity = "CRITICAL"
                summary = f"Unauthenticated request returned HTTP {v_status} with {int(overlap * 100)}% schema overlap."

        elif check_name == "role_boundary_check":
            if variant["canonical_sha256"] == baseline["canonical_sha256"] or (overlap >= 0.80 and len_ratio >= 0.7):
                finding_type = "ROLE_BOUNDARY_GAP"
                severity = "HIGH"
                summary = f"Secondary/low-privilege token returned HTTP {v_status} matching baseline schema ({int(overlap * 100)}% overlap)."

        elif check_name == "resource_isolation_check":
            b_id = baseline.get("identity_fields") or {}
            v_id = variant.get("identity_fields") or {}
            changed_id_keys = [k for k in (set(b_id) & set(v_id)) if b_id[k] != v_id[k]]
            if changed_id_keys and overlap >= 0.60:
                finding_type = "TENANT_ISOLATION_GAP"
                severity = "CRITICAL"
                summary = (
                    f"Adjacent resource returned HTTP {v_status} exposing distinct identity fields "
                    f"({', '.join(sorted(changed_id_keys))}) without 403/404 enforcement."
                )

        elif check_name == "schema_strictness_check":
            v_obj = variant.get("parsed_json")
            b_obj = baseline.get("parsed_json")
            if isinstance(v_obj, dict):
                elevated_role = str(v_obj.get("role") or "").lower() == "admin" and (
                    not isinstance(b_obj, dict) or str(b_obj.get("role") or "").lower() != "admin"
                )
                elevated_flag = v_obj.get("is_admin") is True and (
                    not isinstance(b_obj, dict) or b_obj.get("is_admin") is not True
                )
                if elevated_role or elevated_flag:
                    finding_type = "UNEXPECTED_FIELD_MUTATION"
                    severity = "HIGH"
                    summary = f"Write endpoint returned HTTP {v_status} echoing elevated readonly privilege fields (role/is_admin)."

    return {
        "check_name": check_name,
        "anomaly": bool(finding_type),
        "finding_type": finding_type or "PASS",
        "severity": severity,
        "baseline_status": b_status,
        "variant_status": v_status,
        "schema_overlap": round(overlap, 3),
        "length_ratio": len_ratio,
        "summary": summary,
        "variant_sha256": variant["canonical_sha256"],
    }


def _redact_headers_for_report(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _AUTH_HEADER_NAMES or "token" in k.lower() or "secret" in k.lower():
            out[k] = f"[REDACTED:{_short_hash(v)}]"
        else:
            out[k] = str(v)[:256]
    return out


def _render_redacted_repro(req: dict[str, Any], diff_res: dict[str, Any]) -> str:
    safe_headers = _redact_headers_for_report(req.get("headers") or {})
    hdr_flags = " ".join(f"-H '{k}: {v}'" for k, v in sorted(safe_headers.items()))
    body_part = f" -d '{str(req.get('body') or '')[:400]}'" if req.get("body") else ""
    curl_cmd = f"curl -i -X {req['method']} {hdr_flags}{body_part} '{req['url']}'"
    py_snippet = (
        "import urllib.request\n"
        f"req = urllib.request.Request({req['url']!r}, headers={safe_headers!r}, method={req['method']!r})\n"
        "with urllib.request.urlopen(req, timeout=15) as r:\n"
        "    print(r.status, r.read(512))\n"
    )
    return (
        f"# API Authorization Policy Regression Report — {diff_res['finding_type']} ({diff_res['severity']})\n"
        f"- Check: `{diff_res['check_name']}`\n"
        f"- Summary: {diff_res['summary']}\n"
        f"- Baseline HTTP: `{diff_res['baseline_status']}` | Variant HTTP: `{diff_res['variant_status']}`\n"
        f"- Normalized Response SHA256: `{diff_res['variant_sha256']}`\n\n"
        "## Redacted Reproduction (curl)\n"
        f"```bash\n{curl_cmd}\n```\n\n"
        "## Redacted Reproduction (Python)\n"
        f"```python\n{py_snippet}```\n"
    )


def _default_http_executor(req: dict[str, Any]) -> dict[str, Any]:
    data = req["body"].encode("utf-8") if req.get("body") else None
    r = urllib.request.Request(
        req["url"],
        data=data,
        headers=dict(req.get("headers") or {}),
        method=req["method"],
    )
    try:
        with _DIRECT_OPENER.open(r, timeout=15) as resp:
            raw = resp.read(262_144).decode("utf-8", "replace")
            return {"status": int(resp.status), "headers": dict(resp.headers.items()), "body": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read(65_536).decode("utf-8", "replace")
        return {"status": int(exc.code), "headers": dict(exc.headers.items()), "body": raw}


def run_policy_diff_audit(
    captured_req: dict[str, Any],
    *,
    allowlist: list[str] | None = None,
    secondary_headers: dict[str, str] | None = None,
    http_executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    allow_localhost_test: bool = False,
    reports_dir: Path | None = None,
    db_path: Path | None = None,
    forge_detections: bool = True,
) -> dict[str, Any]:
    """
    Execute fail-closed allowlist-gated differential API policy verification on a captured request.
    Raises PermissionError if the target is not explicitly allowlisted.
    """
    url = str(captured_req.get("url") or "").strip()
    active_allowlist = allowlist if allowlist is not None else load_allowlist()
    allowed, rule_or_reason = is_target_allowlisted(
        url,
        active_allowlist,
        allow_localhost_test=allow_localhost_test,
    )
    if not allowed:
        raise PermissionError(f"ALLOWLIST_BLOCK: target '{url}' is not authorized ({rule_or_reason})")

    exec_fn = http_executor or _default_http_executor
    base_raw = exec_fn({
        "check_name": "baseline",
        "method": str(captured_req.get("method") or "GET").upper(),
        "url": url,
        "headers": dict(captured_req.get("headers") or {}),
        "body": str(captured_req.get("body") or ""),
    })
    baseline = normalize_http_response(
        int(base_raw.get("status") or 0),
        base_raw.get("headers") or {},
        str(base_raw.get("body") or ""),
    )

    variants = build_policy_check_requests(captured_req, secondary_headers=secondary_headers)
    results: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    out_dir = reports_dir or REPORTS_DIR

    for var_req in variants:
        v_raw = exec_fn(var_req)
        v_norm = normalize_http_response(
            int(v_raw.get("status") or 0),
            v_raw.get("headers") or {},
            str(v_raw.get("body") or ""),
        )
        diff_res = compare_policy_responses(baseline, var_req["check_name"], v_norm)
        results.append(diff_res)
        if not diff_res["anomaly"]:
            continue

        # 1. Persist redacted 0600 regression report
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        ev_id = _short_hash(f"{url}|{var_req['check_name']}|{diff_res['variant_sha256']}")
        repro_path = out_dir / f"policy_{diff_res['finding_type'].lower()}_{ev_id}.md"
        repro_md = _render_redacted_repro(var_req, diff_res)
        fd, tmp = tempfile.mkstemp(dir=str(out_dir), prefix=".pol_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(repro_md)
            os.chmod(tmp, 0o600)
            os.replace(tmp, repro_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

        # 2. Record deterministic evidence in Phase 1 semantic_memory.db
        evidence_ref = f"rpc_diff_sha256:{diff_res['variant_sha256'][:24]}"
        hypothesis_id = ""
        if DedupEngine is not None:
            eng = None
            try:
                eng = DedupEngine(db_path=db_path, use_redis=False)
                claim = f"{diff_res['finding_type']} on {urllib.parse.urlparse(url).netloc}{urllib.parse.urlparse(url).path}"
                hyp = eng.propose_hypothesis(claim, trust_tier="sandbox_proven")
                hypothesis_id = hyp["id"]
                eng.attach_evidence(
                    hypothesis_id,
                    artifact_kind="rpc_evidence_hash",
                    artifact_ref=evidence_ref,
                    summary=diff_res["summary"][:220],
                    trust_tier="sandbox_proven",
                )
                eng.transition_hypothesis(hypothesis_id, "tested")
                eng.transition_hypothesis(hypothesis_id, "verified")
            except Exception:
                hypothesis_id = ""
            finally:
                if eng is not None:
                    eng.close()

        # 3. Synthesize matching defensive Sigma + Suricata rules via detection_forge
        detection_pack: dict[str, Any] | None = None
        if forge_detections and _detection_forge is not None:
            try:
                subj = f"API_{diff_res['finding_type']}_{ev_id}"
                detection_pack = _detection_forge.forge_detection_pack(
                    subj,
                    detail=f"authorization permission cwe-863 {diff_res['summary']}",
                    persist=False,
                )
            except Exception:
                detection_pack = None

        anomalies.append({
            **diff_res,
            "report_path": str(repro_path),
            "evidence_ref": evidence_ref,
            "hypothesis_id": hypothesis_id,
            "detection_mitre": detection_pack["mitre_id"] if detection_pack else "",
            "suricata_sid": detection_pack["suricata_sid"] if detection_pack else 0,
            "suricata_rule": detection_pack["suricata_rule"].strip() if detection_pack else "",
            "sigma_yaml": detection_pack["sigma_yaml"].strip() if detection_pack else "",
        })

    return {
        "ok": True,
        "url": url,
        "matched_allowlist_rule": rule_or_reason,
        "baseline_status": baseline["status"],
        "baseline_sha256": baseline["canonical_sha256"],
        "checks_run": len(results),
        "anomaly_count": len(anomalies),
        "results": results,
        "anomalies": anomalies,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 4: Allowlist-Gated Differential API Policy Verifier")
    sub = ap.add_subparsers(dest="cmd")

    p_al = sub.add_parser("allowlist", help="Manage explicit authorized target allowlist")
    p_al.add_argument("action", nargs="?", default="show", choices=("show", "add", "remove", "clear"))
    p_al.add_argument("pattern", nargs="?", default="")

    p_ck = sub.add_parser("check", help="Run differential authorization policy audit on an allowlisted URL")
    p_ck.add_argument("url")
    p_ck.add_argument("--method", default="GET")
    p_ck.add_argument("--header", action="append", default=[])
    p_ck.add_argument("--body", default="")
    p_ck.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "allowlist":
        cur = load_allowlist()
        if args.action == "show":
            print(json.dumps({"allowlist": cur}, indent=2))
            return 0
        if args.action == "add" and args.pattern:
            if args.pattern.strip().lower() not in cur:
                cur.append(args.pattern.strip().lower())
            save_allowlist(cur)
            print(f"✅ Allowlist updated ({len(cur)} entries).")
            return 0
        if args.action == "remove" and args.pattern:
            cur = [x for x in cur if x != args.pattern.strip().lower()]
            save_allowlist(cur)
            print(f"✅ Allowlist updated ({len(cur)} entries).")
            return 0
        if args.action == "clear":
            save_allowlist([])
            print("🧹 Allowlist cleared (fail-closed).")
            return 0
        return 1

    if args.cmd == "check":
        hdrs: dict[str, str] = {}
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
        try:
            rep = run_policy_diff_audit({"method": args.method, "url": args.url, "headers": hdrs, "body": args.body})
        except PermissionError as exc:
            print(f"⛔ {exc}")
            return 1
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(
                f"🔍 **[API POLICY DIFF AUDIT]** `{rep['url']}` | Checks=`{rep['checks_run']}` | "
                f"Anomalies=`{rep['anomaly_count']}` (allowlist=`{rep['matched_allowlist_rule']}`)"
            )
            for a in rep["anomalies"]:
                print(
                    f"  • [{a['severity']} | {a['finding_type']}] {a['summary']} "
                    f"(report=`{a['report_path']}`, sid=`{a['suricata_sid']}`)"
                )
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
