#!/usr/bin/env python3
"""
3-Layer Biomimetic Deduplication & Semantic Merge Engine (`dedup_engine.py`).

Zero-LLM-token, zero-heavy-dependency pipeline backed by `synapse-redis` (Tier 1 O(1) fast gate)
and an embedded `0600` SQLite L2-normalized Sparse Vector DB (Tier 2 semantic cosine merge):

  Tier 1 — Fast O(1) Ingress Filter (Redis Sets + Canonical URL + Hard Anchors + 64-bit SimHash):
    - Strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `gh_src`, `ref`, `trk`, ...)
    - Extracts deterministic hard anchors:
        * `cve:CVE-YYYY-NNNNN` for exploits / advisories / news
        * `gh:owner/repo#num` or `gh:owner/repo` for GitHub issues/PRs/bounties/PoCs
        * `job:<norm_company>:<norm_role>` for non-generic employers
    - Computes 64-bit SimHash (4 x 16-bit LSH bands, Hamming distance <= 3)
    - Checks Redis Sets in O(1) (microseconds) with transparent SQLite fallback

  Tier 2 — Semantic Cosine Vector Gate (SQLite Signed-Feature-Hashing Sparse Vectors):
    - Hybrid word + char-3gram + entity-weighted signed feature hashing (4096-dim, L2-normalized)
    - Top-1 cosine similarity lookup within kind (`job`: 0.84, `exploit`/`news`: 0.82, `bounty`/`code`: 0.90, `memory`: 0.86)
    - Above threshold: DOES NOT create a duplicate — merges the fresh URL/source into the existing
      canonical record and increments `mentions` (`heat_score`) so trending topics stand out!
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DEFAULT_DB_PATH = WORKSPACE / "memory" / "semantic_memory.db"

CORE_SITE = Path("/home/nanobot/.local/lib/python3.12/site-packages")
LOCAL_CORE = WORKSPACE.parents[1] / "core"
for _p in (CORE_SITE, LOCAL_CORE.parent):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    from nanobot.agent.synapse_redis import get_synapse_client as _get_synapse_client
except Exception:
    try:
        sys.path.insert(0, str(LOCAL_CORE / "agent"))
        from synapse_redis import get_synapse_client as _get_synapse_client  # type: ignore
    except Exception:
        _get_synapse_client = None  # type: ignore[assignment]

VECTOR_DIM = 4096
SIMHASH_MAX_HAMMING = 3

COSINE_THRESHOLDS: dict[str, float] = {
    "job": 0.84,
    "exploit": 0.82,
    "cve": 0.82,
    "news": 0.82,
    "intel": 0.84,
    "bounty": 0.90,
    "code": 0.90,
    "memory": 0.86,
}

# Epistemic Trust-Tier Lattice (Data Tainting): owner_verified > sandbox_proven > external_untrusted
# Epistemic Data-Tainting Trust Lattice (strict total order; never escalates on merge/dream)
# Canonical v1.0 tiers: L0_EXTERNAL < L1_UNTRUSTED_REPO < L2_VERIFIED_BUILD < L3_OPERATOR
# Backwards-compatible aliases preserved for existing SQLite rows and V&V suites.
TRUST_RANK: dict[str, int] = {
    "external_untrusted": 0,
    "l0_external": 0,
    "l1_untrusted_repo": 1,
    "sandbox_proven": 2,
    "l2_verified_build": 2,
    "owner_verified": 3,
    "l3_operator": 3,
}
CANONICAL_SECURITY_TIER: dict[str, str] = {
    "external_untrusted": "L0_EXTERNAL",
    "l0_external": "L0_EXTERNAL",
    "l1_untrusted_repo": "L1_UNTRUSTED_REPO",
    "sandbox_proven": "L2_VERIFIED_BUILD",
    "l2_verified_build": "L2_VERIFIED_BUILD",
    "owner_verified": "L3_OPERATOR",
    "l3_operator": "L3_OPERATOR",
}
VALID_TRUST_TIERS: frozenset[str] = frozenset(TRUST_RANK.keys())


def to_security_tier(tier: str | None) -> str:
    """Map any trust tier label to canonical L0_EXTERNAL / L1_UNTRUSTED_REPO / L2_VERIFIED_BUILD / L3_OPERATOR."""
    return CANONICAL_SECURITY_TIER.get(normalize_trust_tier(tier), "L0_EXTERNAL")


def is_untrusted_tier(tier: str | None) -> bool:
    """Return True for L0_EXTERNAL, L1_UNTRUSTED_REPO, or external_untrusted (quarantined, read-only)."""
    return TRUST_RANK[normalize_trust_tier(tier)] < 2


def assert_not_tainted_memory_write(target_path: str | Path, trust_tier: str | None) -> None:
    """Fail-closed guard: L0/L1 tainted data MUST NEVER be promoted into MEMORY.md, prompts, or /evolve."""
    if not is_untrusted_tier(trust_tier):
        return
    p_str = str(target_path).replace("\\", "/").lower()
    if p_str.endswith("memory.md") or "/proposals/" in p_str or "evolve" in Path(p_str).name:
        raise PermissionError(
            f"DATA_TAINT_QUARANTINE: {to_security_tier(trust_tier)} data cannot be written to trusted store `{target_path}` (route to OBSERVATIONS.md instead)."
        )
VALID_POLARITIES: frozenset[str] = frozenset({"assert", "refute", "neutral"})
VALID_HYPOTHESIS_STATUSES: frozenset[str] = frozenset({"proposed", "tested", "verified", "refuted", "conflicted"})
VALID_ARTIFACT_KINDS: frozenset[str] = frozenset({
    "sandbox_exit_code",
    "z3_model",
    "diff_sha256",
    "ci_log_excerpt",
    "rpc_evidence_hash",
    "owner_attestation",
    "external_doc",
})
HYPOTHESIS_FSM: dict[str, frozenset[str]] = {
    "proposed": frozenset({"tested", "conflicted"}),
    "tested": frozenset({"verified", "refuted", "conflicted"}),
    "verified": frozenset({"conflicted", "refuted"}),
    "refuted": frozenset({"conflicted"}),
    "conflicted": frozenset({"tested", "verified", "refuted"}),
}


def normalize_trust_tier(tier: str | None) -> str:
    """Fail-closed trust tier normalization (unknown defaults to lowest tier `external_untrusted`)."""
    t = (tier or "").strip().lower()
    return t if t in VALID_TRUST_TIERS else "external_untrusted"


def min_trust_tier(*tiers: str | None) -> str:
    """Compute the lattice meet (minimum trust tier). Consolidation/merge NEVER escalates trust."""
    if not tiers:
        return "external_untrusted"
    normed = [normalize_trust_tier(t) for t in tiers]
    return min(normed, key=lambda x: TRUST_RANK[x])


def assert_mutation_allowed(
    trust_tier: str | None,
    *,
    has_sandbox_proof: bool = False,
    owner_approved: bool = False,
    action: str = "mutating_operation",
) -> None:
    """Fail-closed mutation guard: `external_untrusted` cannot trigger mutating ops without proof or owner approval."""
    tier = normalize_trust_tier(trust_tier)
    if tier == "owner_verified" or owner_approved:
        return
    if tier == "sandbox_proven" or has_sandbox_proof:
        return
    raise PermissionError(
        f"DATA_TAINT_BLOCK: `{action}` blocked for trust_tier=`{tier}` without deterministic sandbox proof or explicit owner approval."
    )

_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
    "ref", "referer", "referrer", "source", "src", "trk", "trkinfo", "referral",
    "gh_src", "gh_jid", "lever-origin", "lever-source", "ashby_jid", "s", "si",
    "share", "feature", "from", "campaign", "partner", "channel",
})

_GENERIC_EMPLOYERS = frozenset({
    "jobs.cz verified employer", "itjobs.pt employer", "landing.jobs employer",
    "nofluffjobs employer", "profesia employer", "confidential", "unknown", "",
})

_CVE_RX = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_GH_ISSUE_RX = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:issues|pull)/(\d+)", re.IGNORECASE
)
_GH_REPO_RX = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:[/?#]|$)", re.IGNORECASE
)
_SALARY_PARENS_RX = re.compile(r"\([^)]*(?:eur|usd|czk|pln|€|\$|k\b|remote|hybrid|m/f|f/m|w/m|full[- ]?time)[^)]*\)", re.I)
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "were", "will",
    "have", "has", "been", "into", "over", "under", "about", "your", "our", "via",
    "для", "или", "при", "что", "как", "это", "все", "его", "она", "они", "без", "под",
    "pre", "ako", "ale", "alebo", "podľa", "ktorý", "ktorá", "ktoré",
})


def canonicalize_url(url: str) -> str:
    """Normalize URL: lowercase host, strip www., strip fragment & tracking query params, sort remaining params."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except Exception:
        return raw.rstrip("/").lower()
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    port = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    path = re.sub(r"/{2,}", "/", parsed.path or "/").rstrip("/")
    if not path:
        path = "/"
    kept_q: list[tuple[str, str]] = []
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
        kl = k.lower()
        if kl in _TRACKING_PARAMS or kl.startswith("utm_"):
            continue
        kept_q.append((k, v))
    kept_q.sort()
    query = urllib.parse.urlencode(kept_q)
    scheme = (parsed.scheme or "https").lower()
    base = f"{scheme}://{host}{port}{path}" if host else path
    return f"{base}?{query}" if query else base


def _norm_job_text(text: str) -> str:
    cleaned = _SALARY_PARENS_RX.sub(" ", text or "")
    cleaned = re.sub(r"\b(?:remote|hybrid|onsite|on-site|eu|slovakia|bratislava|prague|czechia|eu|remote|m/f/d|f/m/d)\b", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"[^\w\s]", " ", cleaned.lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_hard_anchor(
    kind: str,
    *,
    url: str = "",
    title: str = "",
    text: str = "",
    company: str = "",
    explicit_anchor: str = "",
) -> str:
    """Extract deterministic O(1) hard anchor (CVE ID, GitHub owner/repo[#num], or normalized job key)."""
    if explicit_anchor.strip():
        return explicit_anchor.strip().lower()
    k = (kind or "intel").lower()
    blob = f"{title} {text} {url}"

    # 1. CVE anchor takes top priority for exploits / advisories / security news
    if k in ("exploit", "cve", "news", "intel"):
        m_cve = _CVE_RX.search(blob)
        if m_cve:
            return f"cve:{m_cve.group(1).upper()}"

    # 2. GitHub issue/PR or repository anchor
    m_iss = _GH_ISSUE_RX.search(url or blob)
    if m_iss:
        return f"gh:{m_iss.group(1).lower()}#{m_iss.group(2)}"
    if k in ("exploit", "bounty", "code"):
        m_repo = _GH_REPO_RX.search(url or blob)
        if m_repo:
            repo_slug = m_repo.group(1).lower().removesuffix(".git")
            if "/" in repo_slug and not repo_slug.startswith(("topics/", "search/", "orgs/")):
                return f"gh:{repo_slug}"

    # 3. Job employer + role anchor (only when company is a real named employer, not generic board placeholder)
    if k == "job":
        comp_norm = re.sub(
            r"(?i)\b(?:spol\.?\s*s\.?\s*r\.?\s*o\.?|s\.?\s*r\.?\s*o\.?|a\.?\s*s\.?|inc\.?|ltd\.?|llc\.?|gmbh|corp\.?|technologies|labs|group)\b",
            " ",
            (company or "").lower(),
        )
        comp_norm = re.sub(r"[^\w\s]", " ", comp_norm)
        comp_norm = re.sub(r"\s+", " ", comp_norm).strip()
        role_norm = _norm_job_text(title)
        if comp_norm and (company or "").strip().lower() not in _GENERIC_EMPLOYERS and len(role_norm) >= 4:
            return f"job:{comp_norm}:{role_norm[:80]}"

    # 4. Canonical URL hash fallback
    c_url = canonicalize_url(url)
    if c_url:
        return f"url:{hashlib.sha256(c_url.encode('utf-8')).hexdigest()[:20]}"
    return ""


def _tokenize_features(title: str, text: str, extra: str = "") -> list[tuple[str, float]]:
    """Build hybrid word + character 3-gram feature list (pure Python, multilingual).

    Note: CVE IDs are stripped from the Tier-2 semantic vector because Tier-1 handles exact CVE
    matching in O(1); keeping them out of the L2 vector prevents norm skew when merging a
    CVE-numbered advisory with an earlier unnumbered PoC writeup describing the same bug.
    """
    feats: list[tuple[str, float]] = []
    for part, weight in ((title or "", 2.0), (extra or "", 1.5), (text or "", 1.0)):
        low = _CVE_RX.sub(" ", part).lower()
        words = re.findall(r"[^\W_]{2,}", low, re.UNICODE)
        filtered = [w for w in words if w not in _STOPWORDS and len(w) >= 2]
        for w in filtered[:120]:
            feats.append((f"w:{w}", weight))
            if len(w) >= 5:
                feats.append((f"p:{w[:5]}", weight * 0.65))
        for i in range(min(len(filtered) - 1, 60)):
            feats.append((f"bg:{filtered[i]}_{filtered[i + 1]}", weight * 1.15))
        if weight >= 1.5:
            compact = re.sub(r"[^\w]", "", low)
            for i in range(0, min(len(compact) - 2, 70)):
                feats.append((f"c3:{compact[i:i + 3]}", 0.30))
    return feats


def compute_simhash64(title: str, text: str = "") -> int:
    """Compute 64-bit Charikar SimHash over tokenized text for fast near-duplicate detection."""
    feats = _tokenize_features(title, text)
    if not feats:
        return 0
    acc = [0.0] * 64
    for tok, w in feats:
        h = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            if (h >> bit) & 1:
                acc[bit] += w
            else:
                acc[bit] -= w
    sig = 0
    for bit in range(64):
        if acc[bit] >= 0.0:
            sig |= (1 << bit)
    return sig


def hamming_distance64(a: int, b: int) -> int:
    return (int(a) ^ int(b)).bit_count()


def compute_sparse_vector(title: str, text: str = "", extra: str = "") -> dict[int, float]:
    """L2-normalized signed feature-hashing sparse vector (Weinberger trick, 4096-dim, 0 external deps)."""
    feats = _tokenize_features(title, text, extra)
    if not feats:
        return {}
    vec: dict[int, float] = {}
    for tok, w in feats:
        dig = hashlib.blake2b(tok.encode("utf-8"), digest_size=4).digest()
        val = int.from_bytes(dig, "big")
        bucket = val & (VECTOR_DIM - 1)
        sign = 1.0 if ((val >> 16) & 1) else -1.0
        vec[bucket] = vec.get(bucket, 0.0) + sign * w
    # L2 normalize
    norm = math.sqrt(sum(v * v for v in vec.values()))
    if norm <= 1e-12:
        return {}
    inv = 1.0 / norm
    # Keep top-96 largest-magnitude dimensions for ultra-fast SQLite storage & dot products
    if len(vec) > 96:
        top_items = sorted(vec.items(), key=lambda kv: abs(kv[1]), reverse=True)[:96]
        norm2 = math.sqrt(sum(v * v for _, v in top_items)) or 1.0
        return {k: round(v / norm2, 5) for k, v in top_items}
    return {k: round(v * inv, 5) for k, v in vec.items() if abs(v * inv) >= 1e-4}


def cosine_similarity(v1: dict[int, float], v2: dict[int, float]) -> float:
    """Exact cosine similarity between two L2-normalized sparse vectors."""
    if not v1 or not v2:
        return 0.0
    if len(v1) > len(v2):
        v1, v2 = v2, v1
    dot = 0.0
    for k, val in v1.items():
        other = v2.get(k)
        if other is not None:
            dot += val * other
    return max(-1.0, min(1.0, dot))


def _serialize_vec(vec: dict[int, float]) -> str:
    return json.dumps([[k, v] for k, v in vec.items()], separators=(",", ":"))


def _deserialize_vec(raw: str) -> dict[int, float]:
    try:
        pairs = json.loads(raw)
        return {int(k): float(v) for k, v in pairs}
    except Exception:
        return {}


class DedupEngine:
    """Unified 3-tier deduplication, semantic merge & vector store for BastionLab."""

    def __init__(self, db_path: Path | None = None, *, use_redis: bool = True) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._use_redis = use_redis
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._init_schema()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                anchor TEXT NOT NULL,
                canonical_url TEXT NOT NULL,
                simhash TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                company TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                sources_json TEXT NOT NULL DEFAULT '[]',
                urls_json TEXT NOT NULL DEFAULT '[]',
                meta_json TEXT NOT NULL DEFAULT '{}',
                vec_json TEXT NOT NULL DEFAULT '[]',
                mentions INTEGER NOT NULL DEFAULT 1,
                consolidated INTEGER NOT NULL DEFAULT 0,
                trust_tier TEXT NOT NULL DEFAULT 'external_untrusted',
                polarity TEXT NOT NULL DEFAULT 'neutral',
                first_seen_ts REAL NOT NULL,
                last_seen_ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_items_kind_anchor ON items(kind, anchor);
            CREATE INDEX IF NOT EXISTS idx_items_kind_url ON items(kind, canonical_url);
            CREATE INDEX IF NOT EXISTS idx_items_kind_ts ON items(kind, last_seen_ts DESC);
            CREATE TABLE IF NOT EXISTS dream_clusters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_ts REAL NOT NULL,
                kind TEXT NOT NULL,
                label TEXT NOT NULL,
                member_ids_json TEXT NOT NULL,
                total_mentions INTEGER NOT NULL,
                bridge_projects_json TEXT NOT NULL DEFAULT '[]',
                digest TEXT NOT NULL,
                trust_tier TEXT NOT NULL DEFAULT 'external_untrusted',
                conflicted INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS hypotheses (
                id TEXT PRIMARY KEY,
                version INTEGER NOT NULL DEFAULT 1,
                parent_id TEXT REFERENCES hypotheses(id),
                claim TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('proposed', 'tested', 'verified', 'refuted', 'conflicted')) DEFAULT 'proposed',
                trust_tier TEXT NOT NULL CHECK (trust_tier IN ('owner_verified', 'sandbox_proven', 'external_untrusted')) DEFAULT 'external_untrusted',
                conflict_reason TEXT NOT NULL DEFAULT '',
                source_item_ids_json TEXT NOT NULL DEFAULT '[]',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_hyp_status_tier ON hypotheses(status, trust_tier);
            CREATE INDEX IF NOT EXISTS idx_hyp_parent ON hypotheses(parent_id);
            CREATE TABLE IF NOT EXISTS evidence_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
                artifact_kind TEXT NOT NULL CHECK (artifact_kind IN (
                    'sandbox_exit_code', 'z3_model', 'diff_sha256',
                    'ci_log_excerpt', 'rpc_evidence_hash', 'owner_attestation', 'external_doc'
                )),
                artifact_ref TEXT NOT NULL,
                polarity TEXT NOT NULL CHECK (polarity IN ('supports', 'refutes')) DEFAULT 'supports',
                trust_tier TEXT NOT NULL CHECK (trust_tier IN ('owner_verified', 'sandbox_proven', 'external_untrusted')),
                summary TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ev_hyp_polarity ON evidence_links(hypothesis_id, polarity);
            """
        )
        # Idempotent column migration for pre-existing semantic_memory.db tables
        item_cols = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(items)").fetchall()}
        if "trust_tier" not in item_cols:
            self._conn.execute("ALTER TABLE items ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'external_untrusted'")
        if "polarity" not in item_cols:
            self._conn.execute("ALTER TABLE items ADD COLUMN polarity TEXT NOT NULL DEFAULT 'neutral'")
        cl_cols = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(dream_clusters)").fetchall()}
        if "trust_tier" not in cl_cols:
            self._conn.execute("ALTER TABLE dream_clusters ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'external_untrusted'")
        if "conflicted" not in cl_cols:
            self._conn.execute("ALTER TABLE dream_clusters ADD COLUMN conflicted INTEGER NOT NULL DEFAULT 0")
        self._conn.commit()

    def _redis(self) -> Any:
        if not self._use_redis or _get_synapse_client is None:
            return None
        try:
            return _get_synapse_client()
        except Exception:
            return None

    def _redis_mark_seen(self, kind: str, anchor: str, canon_url: str, simhash_hex: str) -> tuple[bool, str]:
        """Tier 1 O(1) Redis Set check & register. Returns (already_seen, match_type)."""
        syn = self._redis()
        if syn is None:
            return False, ""
        try:
            cmds: list[tuple[object, ...]] = []
            if anchor:
                cmds.append(("SADD", f"synapse:dedup:{kind}:anchors", anchor))
                cmds.append(("EXPIRE", f"synapse:dedup:{kind}:anchors", 2592000))
            if canon_url:
                cmds.append(("SADD", f"synapse:dedup:{kind}:urls", canon_url))
                cmds.append(("EXPIRE", f"synapse:dedup:{kind}:urls", 2592000))
            if simhash_hex and simhash_hex != "0":
                cmds.append(("SADD", f"synapse:dedup:{kind}:simhash", simhash_hex))
                cmds.append(("EXPIRE", f"synapse:dedup:{kind}:simhash", 2592000))
            if not cmds:
                return False, ""
            res = syn.pipeline(cmds)
            idx = 0
            if anchor:
                if res[idx] == 0:
                    return True, "redis_anchor"
                idx += 2
            if canon_url:
                if res[idx] == 0:
                    return True, "redis_url"
                idx += 2
            if simhash_hex and simhash_hex != "0":
                if res[idx] == 0:
                    return True, "redis_simhash"
            return False, ""
        except Exception:
            return False, ""

    def _merge_record(
        self,
        row: sqlite3.Row,
        *,
        canon_url: str,
        source: str,
        meta: dict[str, Any] | None,
        action: str,
        similarity: float,
        trust_tier: str = "external_untrusted",
    ) -> dict[str, Any]:
        now = time.time()
        sources = json.loads(row["sources_json"] or "[]")
        if source and source not in sources:
            sources.append(source)
        urls = json.loads(row["urls_json"] or "[]")
        if canon_url and canon_url not in urls:
            urls.append(canon_url)
        merged_meta = json.loads(row["meta_json"] or "{}")
        if isinstance(meta, dict):
            for mk, mv in meta.items():
                if mk not in merged_meta or (mk == "score" and isinstance(mv, (int, float)) and mv > float(merged_meta.get("score") or 0)):
                    merged_meta[mk] = mv
        new_mentions = int(row["mentions"]) + 1
        existing_tier = str(row["trust_tier"]) if "trust_tier" in row.keys() else "external_untrusted"
        merged_tier = min_trust_tier(existing_tier, trust_tier)
        self._conn.execute(
            "UPDATE items SET sources_json=?, urls_json=?, meta_json=?, mentions=?, trust_tier=?, last_seen_ts=? WHERE id=?",
            (
                json.dumps(sources[-12:], ensure_ascii=False),
                json.dumps(urls[-12:], ensure_ascii=False),
                json.dumps(merged_meta, ensure_ascii=False),
                new_mentions,
                merged_tier,
                now,
                int(row["id"]),
            ),
        )
        self._conn.commit()
        return {
            "action": action,
            "is_duplicate": True,
            "record_id": int(row["id"]),
            "kind": str(row["kind"]),
            "anchor": str(row["anchor"]),
            "title": str(row["title"]),
            "mentions": new_mentions,
            "trust_tier": merged_tier,
            "sources": sources,
            "urls": urls,
            "similarity": round(similarity, 4),
            "trending": new_mentions >= 2,
        }

    def ingest(
        self,
        kind: str,
        *,
        title: str,
        text: str = "",
        url: str = "",
        company: str = "",
        source: str = "",
        explicit_anchor: str = "",
        meta: dict[str, Any] | None = None,
        cosine_threshold: float | None = None,
        window_days: int = 45,
        trust_tier: str = "external_untrusted",
        polarity: str = "neutral",
    ) -> dict[str, Any]:
        """
        Run full Tier 1 (Redis O(1) Anchor/URL/SimHash) -> Tier 2 (Cosine Vector Semantic Merge) pipeline.
        Never creates duplicate entries; merges fresh URL/source and increments `mentions` instead.
        """
        k = (kind or "intel").strip().lower()
        clean_tier = normalize_trust_tier(trust_tier)
        clean_pol = (polarity or "neutral").strip().lower()
        if clean_pol not in VALID_POLARITIES:
            clean_pol = "neutral"
        canon_url = canonicalize_url(url)
        anchor = extract_hard_anchor(
            k, url=url, title=title, text=text, company=company, explicit_anchor=explicit_anchor
        )
        sh_int = compute_simhash64(title, text)
        sh_hex = f"{sh_int:016x}"
        vec = compute_sparse_vector(title, text, extra=company)
        thresh = cosine_threshold if cosine_threshold is not None else COSINE_THRESHOLDS.get(k, 0.85)
        cutoff = time.time() - (window_days * 86400)

        # Tier 1a: O(1) Redis Set check (microsecond fast path)
        redis_hit, redis_reason = self._redis_mark_seen(k, anchor, canon_url, sh_hex)

        # Tier 1b: Exact SQLite lookup by anchor or canonical URL (handles Redis restart or warm merge)
        row = None
        if anchor:
            row = self._conn.execute(
                "SELECT * FROM items WHERE kind=? AND anchor=? ORDER BY id ASC LIMIT 1", (k, anchor)
            ).fetchone()
        if row is None and canon_url:
            row = self._conn.execute(
                "SELECT * FROM items WHERE kind=? AND canonical_url=? ORDER BY id ASC LIMIT 1", (k, canon_url)
            ).fetchone()
        if row is not None:
            return self._merge_record(
                row, canon_url=canon_url, source=source, meta=meta,
                action="MERGED_EXACT", similarity=1.0, trust_tier=clean_tier,
            )

        # Tier 1c + Tier 2: SimHash Hamming <= 3 AND Top-1 Semantic Cosine Gate across recent items of same kind
        recent_rows = self._conn.execute(
            "SELECT * FROM items WHERE kind=? AND last_seen_ts >= ? ORDER BY last_seen_ts DESC LIMIT 400",
            (k, cutoff),
        ).fetchall()

        best_row = None
        best_sim = 0.0
        for cand in recent_rows:
            # Fast integer Hamming check before float dot product
            try:
                cand_sh = int(cand["simhash"], 16)
                if sh_int and cand_sh and hamming_distance64(sh_int, cand_sh) <= SIMHASH_MAX_HAMMING:
                    return self._merge_record(
                        cand, canon_url=canon_url, source=source, meta=meta,
                        action="MERGED_SIMHASH", similarity=0.96, trust_tier=clean_tier,
                    )
            except Exception:
                pass
            cand_vec = _deserialize_vec(cand["vec_json"])
            sim = cosine_similarity(vec, cand_vec)
            if sim > best_sim:
                best_sim = sim
                best_row = cand

        if best_row is not None and best_sim >= thresh:
            return self._merge_record(
                best_row, canon_url=canon_url, source=source, meta=meta,
                action="MERGED_SEMANTIC", similarity=best_sim, trust_tier=clean_tier,
            )

        # If Redis flagged a seen hit even after SQLite wipe, still record cleanly with mentions=2
        now = time.time()
        init_mentions = 2 if redis_hit else 1
        sources = [source] if source else []
        urls = [canon_url] if canon_url else []
        cur = self._conn.execute(
            """
            INSERT INTO items (
                kind, anchor, canonical_url, simhash, title, summary, company, source,
                sources_json, urls_json, meta_json, vec_json, mentions, consolidated,
                trust_tier, polarity, first_seen_ts, last_seen_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
            """,
            (
                k, anchor or f"sh:{sh_hex}", canon_url, sh_hex, (title or "")[:240],
                (text or "")[:800], (company or "")[:120], source or "",
                json.dumps(sources, ensure_ascii=False),
                json.dumps(urls, ensure_ascii=False),
                json.dumps(meta or {}, ensure_ascii=False),
                _serialize_vec(vec),
                init_mentions,
                clean_tier,
                clean_pol,
                now,
                now,
            ),
        )
        self._conn.commit()
        return {
            "action": "MERGED_REDIS_REHYDRATED" if redis_hit else "INSERTED",
            "is_duplicate": bool(redis_hit),
            "redis_match": redis_reason,
            "record_id": int(cur.lastrowid or 0),
            "kind": k,
            "anchor": anchor,
            "title": (title or "")[:240],
            "mentions": init_mentions,
            "trust_tier": clean_tier,
            "polarity": clean_pol,
            "sources": sources,
            "urls": urls,
            "similarity": round(best_sim, 4),
            "trending": init_mentions >= 2,
        }

    def query_similar(self, text: str, *, kind: str = "", top_k: int = 5) -> list[dict[str, Any]]:
        """Top-K cosine similarity search over the SQLite sparse vector store."""
        q_vec = compute_sparse_vector(text, text)
        if kind:
            rows = self._conn.execute(
                "SELECT * FROM items WHERE kind=? ORDER BY last_seen_ts DESC LIMIT 500", (kind.lower(),)
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM items ORDER BY last_seen_ts DESC LIMIT 500").fetchall()
        scored: list[tuple[float, sqlite3.Row]] = []
        for r in rows:
            sim = cosine_similarity(q_vec, _deserialize_vec(r["vec_json"]))
            if sim > 0.05:
                scored.append((sim, r))
        scored.sort(key=lambda x: x[0], reverse=True)
        out: list[dict[str, Any]] = []
        for sim, r in scored[:top_k]:
            out.append({
                "id": int(r["id"]),
                "kind": str(r["kind"]),
                "title": str(r["title"]),
                "anchor": str(r["anchor"]),
                "mentions": int(r["mentions"]),
                "similarity": round(sim, 4),
                "urls": json.loads(r["urls_json"] or "[]"),
                "sources": json.loads(r["sources_json"] or "[]"),
            })
        return out

    def stats(self) -> dict[str, Any]:
        rows = self._conn.execute(
            "SELECT kind, COUNT(*) AS cnt, SUM(mentions) AS total_m, SUM(CASE WHEN mentions >= 2 THEN 1 ELSE 0 END) AS merged "
            "FROM items GROUP BY kind"
        ).fetchall()
        by_kind = {
            str(r["kind"]): {
                "unique_items": int(r["cnt"]),
                "total_mentions": int(r["total_m"] or 0),
                "duplicates_absorbed": max(0, int(r["total_m"] or 0) - int(r["cnt"])),
                "trending_items": int(r["merged"] or 0),
            }
            for r in rows
        }
        clusters = self._conn.execute("SELECT COUNT(*) FROM dream_clusters").fetchone()[0]
        syn_ok = False
        syn = self._redis()
        if syn is not None:
            try:
                syn_ok = bool(syn.ping())
            except Exception:
                syn_ok = False
        return {
            "db_path": str(self.db_path),
            "redis_fast_gate": "ONLINE" if syn_ok else "SQLITE_FALLBACK",
            "dream_clusters": int(clusters),
            "by_kind": by_kind,
        }

    def prune_noise(self, *, max_age_days: int = 21) -> int:
        """Prune single-mention old noise while preserving trending (mentions >= 2) and memory items."""
        cutoff = time.time() - (max_age_days * 86400)
        cur = self._conn.execute(
            "DELETE FROM items WHERE mentions <= 1 AND kind NOT IN ('memory') AND last_seen_ts < ?",
            (cutoff,),
        )
        self._conn.commit()
        return int(cur.rowcount or 0)

    # ── Epistemic Truth Layer: Hypothesis FSM & Deterministic Evidence Links ──

    def propose_hypothesis(
        self,
        claim: str,
        *,
        hypothesis_id: str = "",
        trust_tier: str = "external_untrusted",
        parent_id: str | None = None,
        source_item_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Create a versioned hypothesis node starting strictly at `proposed`."""
        clean_claim = (claim or "").strip()[:500]
        if not clean_claim:
            raise ValueError("Hypothesis claim must be non-empty")
        tier = normalize_trust_tier(trust_tier)
        version = 1
        if parent_id:
            prow = self._conn.execute("SELECT version FROM hypotheses WHERE id=?", (parent_id,)).fetchone()
            if prow is None:
                raise KeyError(f"Parent hypothesis not found: {parent_id}")
            version = int(prow["version"]) + 1
        seed = f"{clean_claim}|{version}|{parent_id or ''}"
        hid = (hypothesis_id or "").strip() or f"hyp_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"
        now = time.time()
        self._conn.execute(
            """
            INSERT INTO hypotheses (id, version, parent_id, claim, status, trust_tier, conflict_reason, source_item_ids_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'proposed', ?, '', ?, ?, ?)
            """,
            (hid, version, parent_id, clean_claim, tier, json.dumps(source_item_ids or []), now, now),
        )
        self._conn.commit()
        return self.get_hypothesis(hid) or {}

    def get_hypothesis(self, hypothesis_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM hypotheses WHERE id=?", (hypothesis_id,)).fetchone()
        if row is None:
            return None
        ev_rows = self._conn.execute(
            "SELECT * FROM evidence_links WHERE hypothesis_id=? ORDER BY id ASC", (hypothesis_id,)
        ).fetchall()
        out = dict(row)
        out["source_item_ids"] = json.loads(out.pop("source_item_ids_json", "[]") or "[]")
        out["evidence_links"] = [dict(e) for e in ev_rows]
        return out

    def attach_evidence(
        self,
        hypothesis_id: str,
        *,
        artifact_kind: str,
        artifact_ref: str,
        polarity: str = "supports",
        trust_tier: str = "sandbox_proven",
        summary: str = "",
    ) -> dict[str, Any]:
        """Link a deterministic artifact to a hypothesis; refuting counterexample triggers `conflicted`."""
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            raise KeyError(f"Hypothesis not found: {hypothesis_id}")
        kind = (artifact_kind or "").strip().lower()
        if kind not in VALID_ARTIFACT_KINDS:
            raise ValueError(f"Invalid artifact_kind {artifact_kind!r}")
        pol = (polarity or "supports").strip().lower()
        if pol not in ("supports", "refutes"):
            raise ValueError(f"Invalid evidence polarity {polarity!r}")
        tier = normalize_trust_tier(trust_tier)
        ref = (artifact_ref or "").strip()[:240]
        if not ref:
            raise ValueError("artifact_ref must be non-empty")
        now = time.time()
        self._conn.execute(
            """
            INSERT INTO evidence_links (hypothesis_id, artifact_kind, artifact_ref, polarity, trust_tier, summary, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (hypothesis_id, kind, ref, pol, tier, (summary or "")[:300], now),
        )
        # If opposing evidence arrives (supports + refutes) or verified hypothesis is refuted -> mark conflicted!
        existing_pols = {e["polarity"] for e in hyp["evidence_links"]}
        if (pol == "refutes" and ("supports" in existing_pols or hyp["status"] == "verified")) or (
            pol == "supports" and ("refutes" in existing_pols or hyp["status"] == "refuted")
        ):
            reason = f"Counterexample ({kind}:{ref}, {tier}): {summary or 'opposing evidence'}"[:240]
            self._conn.execute(
                "UPDATE hypotheses SET status='conflicted', version=version+1, conflict_reason=?, updated_at=? WHERE id=?",
                (reason, now, hypothesis_id),
            )
        else:
            self._conn.execute("UPDATE hypotheses SET updated_at=? WHERE id=?", (now, hypothesis_id))
        self._conn.commit()
        return self.get_hypothesis(hypothesis_id) or {}

    def transition_hypothesis(
        self,
        hypothesis_id: str,
        new_status: str,
        *,
        conflict_reason: str = "",
    ) -> dict[str, Any]:
        """Enforce strict FSM: proposed -> tested -> verified | refuted | conflicted (fail-closed)."""
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            raise KeyError(f"Hypothesis not found: {hypothesis_id}")
        target = (new_status or "").strip().lower()
        if target not in VALID_HYPOTHESIS_STATUSES:
            raise ValueError(f"Invalid hypothesis status {new_status!r}")
        cur_status = str(hyp["status"])
        if target not in HYPOTHESIS_FSM.get(cur_status, frozenset()):
            raise ValueError(f"Illegal FSM transition: {cur_status} -> {target}")

        new_tier = str(hyp["trust_tier"])
        if target == "verified":
            proven_links = [
                e for e in hyp["evidence_links"]
                if e["polarity"] == "supports" and TRUST_RANK.get(e["trust_tier"], 0) >= TRUST_RANK["sandbox_proven"]
            ]
            if not proven_links:
                raise ValueError("Cannot verify hypothesis without deterministic sandbox_proven or owner_verified supporting evidence")
            best_ev_tier = max((e["trust_tier"] for e in proven_links), key=lambda t: TRUST_RANK[t])
            new_tier = best_ev_tier

        now = time.time()
        reason = (conflict_reason or hyp.get("conflict_reason") or "")[:240] if target == "conflicted" else ""
        self._conn.execute(
            "UPDATE hypotheses SET status=?, trust_tier=?, version=version+1, conflict_reason=?, updated_at=? WHERE id=?",
            (target, new_tier, reason, now, hypothesis_id),
        )
        self._conn.commit()
        return self.get_hypothesis(hypothesis_id) or {}

    def list_conflicted_hypotheses(self, limit: int = 5) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, version, claim, status, trust_tier, conflict_reason, updated_at "
            "FROM hypotheses WHERE status='conflicted' ORDER BY updated_at DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
        return [dict(r) for r in rows]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="3-Layer Redis + Cosine Semantic Deduplication Engine")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("stats", help="Show deduplication & semantic vector store statistics")

    p_ing = sub.add_parser("ingest", help="Ingest & deduplicate a single item")
    p_ing.add_argument("--kind", required=True, choices=sorted(COSINE_THRESHOLDS.keys()))
    p_ing.add_argument("--title", required=True)
    p_ing.add_argument("--text", default="")
    p_ing.add_argument("--url", default="")
    p_ing.add_argument("--company", default="")
    p_ing.add_argument("--source", default="cli")

    p_srch = sub.add_parser("search", help="Cosine similarity vector search")
    p_srch.add_argument("query", nargs="+")
    p_srch.add_argument("--kind", default="")
    p_srch.add_argument("--top", type=int, default=5)

    p_pr = sub.add_parser("prune", help="Prune stale single-mention noise")
    p_pr.add_argument("--days", type=int, default=21)

    ns = ap.parse_args(argv)
    eng = DedupEngine()
    try:
        if not ns.cmd or ns.cmd == "stats":
            st = eng.stats()
            lines = [
                f"🧠 **[DEDUP & SEMANTIC VECTOR ENGINE | Redis Gate: `{st['redis_fast_gate']}` | Dream Clusters: `{st['dream_clusters']}`]**"
            ]
            if not st["by_kind"]:
                lines.append("• Хранилище пока пусто — поступающие вакансии, CVE/PoC, баунти и сигналы будут автоматически дедуплицироваться.")
            else:
                for k, v in sorted(st["by_kind"].items()):
                    lines.append(
                        f"• **`{k}`**: уникальных `{v['unique_items']}` | всего упоминаний `{v['total_mentions']}` | "
                        f"поглощено дублей `{v['duplicates_absorbed']}` | 🔥 trending `{v['trending_items']}`"
                    )
            print("\n".join(lines))
            return 0
        if ns.cmd == "ingest":
            res = eng.ingest(ns.kind, title=ns.title, text=ns.text, url=ns.url, company=ns.company, source=ns.source)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if ns.cmd == "search":
            hits = eng.query_similar(" ".join(ns.query), kind=ns.kind, top_k=ns.top)
            if not hits:
                print("ℹ️ Похожих векторов не найдено.")
                return 0
            for idx, h in enumerate(hits, 1):
                print(f"{idx}. [{h['kind']} | sim={h['similarity']} | x{h['mentions']}] {h['title']} (`{h['anchor']}`)")
            return 0
        if ns.cmd == "prune":
            removed = eng.prune_noise(max_age_days=ns.days)
            print(f"🧹 Удалено `{removed}` устаревших одиночных записей старше `{ns.days}` дней.")
            return 0
        return 0
    finally:
        eng.close()


if __name__ == "__main__":
    raise SystemExit(main())
