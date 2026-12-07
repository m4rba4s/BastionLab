#!/usr/bin/env python3
"""
Hippocampal Dream Consolidation & Boredom-Driven Serendipity Engine (`dream_consolidator.py`).

Biomimetic sleep-cycle memory consolidation (0 LLM tokens — runs before Dream LLM synthesis
and during idle boredom spikes):
  1. Vector Clustering (Cosine Single-Linkage, threshold=0.58) over fresh 48h items in `semantic_memory.db`
     -> collapses scattered echoes/re-posts into compressed thematic clusters with aggregated mention heat.
  2. Long-Term Memory Bridging -> matches fresh clusters against `memory/MEMORY.md` sections and
     the operator's R&D portfolio (`PORTFOLIO_PROJECTS`) to surface non-obvious cross-domain links.
  3. Noise Pruning -> evicts single-mention stale artifacts older than 21 days.
  4. Boredom-Driven Topic Seeder -> reads live `boredom` & `idle_hours` from `synapse-redis` / `AFFECT.json`:
     when idle (`boredom >= 0.45`), automatically proposes concrete novel research/bounty topics
     at the intersection of trending clusters and long-term skills.
  5. Writes compact `0600` digest `memory/dream_digest.md` injected into `MemoryStore.build_dream_prompt()`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DREAM_DIGEST_MD = WORKSPACE / "memory" / "dream_digest.md"
MEMORY_MD = WORKSPACE / "memory" / "MEMORY.md"
AFFECT_JSON = WORKSPACE / "AFFECT.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dedup_engine import (  # noqa: E402
    DedupEngine,
    _deserialize_vec,
    compute_sparse_vector,
    cosine_similarity,
)

# Canonical engineering domains used for long-term cross-memory bridging
LONG_TERM_DOMAINS: dict[str, str] = {
    "eBPF & Linux Kernel Defense": "ebpf xdp linux kernel netfilter firewall telemetry ringbuf kprobe syscall",
    "Rust & Systems Security / DFIR": "rust cargo memory safety dfir scanner secrets forensics cli binary elf",
    "Static Analysis & AST Auditing": "tree-sitter ast static analysis vulnerability audit solidity smart contract invariant",
    "Offensive RE & Formal Verification": "reverse engineering elf pe64 disassembly capstone unicorn z3 smt rop exploit cve",
    "AI Agent Architecture & Cognitive Systems": "llm agent mcp rag biomimicry criticality redis vector deduplication memory",
    "Slovak & EU Legal / Compliance": "slovakia slov-lex ustava gdpr nis2 cybersecurity compliance contract residency",
}


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".drm_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def read_boredom_state(workspace: Path = WORKSPACE) -> dict[str, Any]:
    """Read live boredom & idle hours from AFFECT.json (synced by Synapse-Redis Lua decay)."""
    aff_path = workspace / "AFFECT.json"
    if aff_path.is_file():
        try:
            data = json.loads(aff_path.read_text(encoding="utf-8"))
            em = data.get("emotions") or {}
            boredom = float(em.get("boredom", 0.0))
            idle_h = float(data.get("idle_hours", 0.0))
            return {
                "boredom": round(max(0.0, min(1.0, boredom)), 4),
                "idle_hours": round(max(0.0, idle_h), 2),
                "dominant_state": str(data.get("dominant_state") or "HOMEOSTATIC_PRECISION"),
                "serendipity_active": boredom >= 0.45,
            }
        except Exception:
            pass
    return {"boredom": 0.0, "idle_hours": 0.0, "dominant_state": "HOMEOSTATIC_PRECISION", "serendipity_active": False}


def _load_long_term_anchors(workspace: Path = WORKSPACE) -> list[tuple[str, dict[int, float]]]:
    """Vectorize long-term memory headings (`MEMORY.md`) + canonical R&D domains for hippocampal bridging."""
    anchors: list[tuple[str, dict[int, float]]] = [
        (name, compute_sparse_vector(name, desc)) for name, desc in LONG_TERM_DOMAINS.items()
    ]
    mem_file = workspace / "memory" / "MEMORY.md"
    if mem_file.is_file():
        try:
            raw = mem_file.read_text(encoding="utf-8", errors="ignore")
            sections = re.split(r"(?m)^##+\s+", raw)
            for sec in sections[1:16]:
                lines = [ln.strip() for ln in sec.splitlines() if ln.strip()]
                if not lines:
                    continue
                head = lines[0][:70]
                body = " ".join(lines[1:6])[:400]
                vec = compute_sparse_vector(head, body)
                if vec:
                    anchors.append((f"MEMORY:{head}", vec))
        except Exception:
            pass
    return anchors


def cluster_recent_vectors(
    items: list[dict[str, Any]],
    *,
    cluster_threshold: float = 0.56,
) -> list[list[dict[str, Any]]]:
    """Single-linkage cosine clustering of fresh items within the same domain kind."""
    n = len(items)
    if n == 0:
        return []
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        vi = items[i]["vec"]
        ki = items[i]["kind"]
        for j in range(i + 1, n):
            if items[j]["kind"] != ki:
                continue
            if cosine_similarity(vi, items[j]["vec"]) >= cluster_threshold:
                union(i, j)

    groups: dict[int, list[dict[str, Any]]] = {}
    for idx in range(n):
        groups.setdefault(find(idx), []).append(items[idx])
    clusters = list(groups.values())
    clusters.sort(key=lambda cl: (sum(x["mentions"] for x in cl), len(cl)), reverse=True)
    return clusters


def consolidate_hippocampus(
    *,
    db_path: Path | None = None,
    workspace: Path = WORKSPACE,
    hours: int = 48,
    cluster_threshold: float = 0.56,
    boredom_override: float | None = None,
    persist_digest: bool = True,
) -> dict[str, Any]:
    """
    Run full zero-token Hippocampal Dream Consolidation:
      1. Cluster fresh 48h semantic vectors -> collapse echoes into compressed insights
      2. Bridge clusters with long-term memory (`MEMORY.md` + R&D portfolio)
      3. Prune stale single-mention noise (>21d)
      4. If `boredom >= 0.45`, synthesize self-proposed serendipity research topics
    """
    eng = DedupEngine(db_path=db_path)
    try:
        cutoff = time.time() - (hours * 3600)
        rows = eng._conn.execute(
            "SELECT * FROM items WHERE last_seen_ts >= ? ORDER BY mentions DESC, last_seen_ts DESC LIMIT 250",
            (cutoff,),
        ).fetchall()

        parsed_items: list[dict[str, Any]] = []
        for r in rows:
            parsed_items.append({
                "id": int(r["id"]),
                "kind": str(r["kind"]),
                "anchor": str(r["anchor"]),
                "title": str(r["title"]),
                "summary": str(r["summary"]),
                "mentions": int(r["mentions"]),
                "sources": json.loads(r["sources_json"] or "[]"),
                "urls": json.loads(r["urls_json"] or "[]"),
                "vec": _deserialize_vec(r["vec_json"]),
            })

        clusters = cluster_recent_vectors(parsed_items, cluster_threshold=cluster_threshold)
        ltm_anchors = _load_long_term_anchors(workspace)

        consolidated_clusters: list[dict[str, Any]] = []
        now = time.time()
        for cl in clusters[:12]:
            # Representative = highest-mention item in the cluster
            rep = max(cl, key=lambda x: x["mentions"])
            total_m = sum(x["mentions"] for x in cl)
            all_sources = sorted({s for x in cl for s in x["sources"] if s})
            all_urls = []
            for x in cl:
                for u in x["urls"]:
                    if u and u not in all_urls:
                        all_urls.append(u)

            # Compute centroid vector across cluster members
            centroid: dict[int, float] = {}
            for x in cl:
                w = float(x["mentions"])
                for dim, val in x["vec"].items():
                    centroid[dim] = centroid.get(dim, 0.0) + val * w
            cnorm = sum(v * v for v in centroid.values()) ** 0.5 or 1.0
            centroid = {d: v / cnorm for d, v in centroid.items()}

            # Bridge cluster against long-term memory & R&D portfolio
            bridges: list[tuple[float, str]] = []
            for aname, avec in ltm_anchors:
                s = cosine_similarity(centroid, avec)
                if s >= 0.14:
                    bridges.append((s, aname))
            bridges.sort(key=lambda x: x[0], reverse=True)
            top_bridges = [f"{name} ({sim:.2f})" for sim, name in bridges[:3]]

            rec_cluster = {
                "kind": rep["kind"],
                "label": rep["title"][:110],
                "member_count": len(cl),
                "member_ids": [x["id"] for x in cl],
                "total_mentions": total_m,
                "sources": all_sources[:6],
                "urls": all_urls[:4],
                "bridges": top_bridges,
            }
            consolidated_clusters.append(rec_cluster)

            # Persist multi-member or trending clusters into dream_clusters table
            if len(cl) >= 2 or total_m >= 2:
                eng._conn.execute(
                    "INSERT INTO dream_clusters (created_ts, kind, label, member_ids_json, total_mentions, bridge_projects_json, digest) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        now,
                        rec_cluster["kind"],
                        rec_cluster["label"],
                        json.dumps(rec_cluster["member_ids"]),
                        total_m,
                        json.dumps(top_bridges, ensure_ascii=False),
                        f"[{rec_cluster['kind']}] {rec_cluster['label']} (members={len(cl)}, mentions={total_m})",
                    ),
                )
            for m_id in rec_cluster["member_ids"]:
                eng._conn.execute("UPDATE items SET consolidated=1 WHERE id=?", (m_id,))

        eng._conn.commit()
        pruned_noise = eng.prune_noise(max_age_days=21)

        affect_info = read_boredom_state(workspace)
        boredom = affect_info["boredom"] if boredom_override is None else float(boredom_override)
        serendipity_seeds: list[str] = []
        if boredom >= 0.45:
            # Generate boredom-driven exploratory topics bridging fresh clusters & long-term memory
            for cl in consolidated_clusters[:4]:
                if cl["bridges"]:
                    serendipity_seeds.append(
                        f"Исследуй связку [{cl['kind']}] «{cl['label'][:75]}» (x{cl['total_mentions']}) <-> `{cl['bridges'][0]}`: "
                        "можно ли превратить это в автоматизированный детектор, баунти-патч или микро-инструмент?"
                    )
            if not serendipity_seeds:
                serendipity_seeds.append(
                    "Простой при низком входящем шуме: проверь свежие CISA KEV / Sherlock USDC контесты (`/purple contests`) "
                    "и прогони cross-domain мост `/insight serendipity` по портфелю (Aegis-eBPF, AST-Hunter, Credential-Hunter)."
                )

        # Render compact Hippocampal Dream Digest for Dream LLM & operator visibility
        md_lines = [
            f"# Hippocampal Dream Consolidation Digest ({time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())})",
            f"- Fresh items analyzed (`{hours}h`): `{len(parsed_items)}` -> Compressed clusters: `{len(consolidated_clusters)}` | Noise pruned: `{pruned_noise}`",
            f"- Affective Drive: `boredom={int(round(boredom * 100))}%` (`idle={affect_info['idle_hours']}h`, state=`{affect_info['dominant_state']}`)",
            "",
            "## Compressed Thematic Clusters & Long-Term Memory Bridges",
        ]
        if not consolidated_clusters:
            md_lines.append("- (No fresh semantic vectors in the last 48h window.)")
        else:
            for idx, cl in enumerate(consolidated_clusters[:8], 1):
                br = ", ".join(cl["bridges"]) if cl["bridges"] else "standalone signal"
                src_s = ", ".join(cl["sources"]) if cl["sources"] else "direct"
                md_lines.append(
                    f"{idx}. **[{cl['kind'].upper()} | x{cl['total_mentions']} mentions | {cl['member_count']} merged]** "
                    f"{cl['label']} _(sources: {src_s} | LTM bridges: {br})_"
                )
        if serendipity_seeds:
            md_lines.append("\n## Boredom-Driven Serendipity Seeds (Self-Proposed Topics)")
            for s in serendipity_seeds[:3]:
                md_lines.append(f"- {s}")

        digest_md = "\n".join(md_lines) + "\n"
        if persist_digest:
            _atomic_write_text(workspace / "memory" / "dream_digest.md", digest_md)

        return {
            "items_analyzed": len(parsed_items),
            "clusters_count": len(consolidated_clusters),
            "clusters": consolidated_clusters,
            "pruned_noise": pruned_noise,
            "boredom": boredom,
            "serendipity_seeds": serendipity_seeds,
            "digest_md": digest_md,
        }
    finally:
        eng.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Hippocampal Dream Consolidation & Boredom-Driven Serendipity")
    sub = ap.add_subparsers(dest="cmd")

    p_con = sub.add_parser("consolidate", help="Run zero-token hippocampal clustering, bridging & boredom seeding")
    p_con.add_argument("--hours", type=int, default=48)
    p_con.add_argument("--quiet", action="store_true")

    sub.add_parser("status", help="Show latest Hippocampal Dream Digest & boredom state")

    ns = ap.parse_args(argv)
    if ns.cmd == "status":
        aff = read_boredom_state()
        print(f"🌙 **[HIPPOCAMPAL DREAM STATUS | boredom={int(aff['boredom']*100)}% | idle={aff['idle_hours']}h]**")
        if DREAM_DIGEST_MD.is_file():
            print(DREAM_DIGEST_MD.read_text(encoding="utf-8", errors="ignore")[:2500])
        else:
            print("ℹ️ Дайджест сна ещё не сформирован — запусти `dream_consolidator.py consolidate`.")
        return 0

    res = consolidate_hippocampus(hours=getattr(ns, "hours", 48))
    if not getattr(ns, "quiet", False):
        print(res["digest_md"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
