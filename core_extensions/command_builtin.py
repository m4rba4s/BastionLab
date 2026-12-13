"""Built-in slash command handlers."""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
import sys
import time
from contextlib import suppress
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Literal, cast

from loguru import logger

from nanobot import __version__
from nanobot.bus.events import INBOUND_META_USER_SHELL, OutboundMessage
from nanobot.command.router import CommandContext, CommandRouter, normalize_command_text
from nanobot.providers.base import LLMUsage
from nanobot.utils.helpers import build_status_content
from nanobot.utils.restart import set_restart_notice_to_env
from nanobot.utils.workspace_prompts import initialize_workspace_prompt

if TYPE_CHECKING:
    from nanobot.agent.loop import AgentLoop
    from nanobot.session.manager import Session
    from nanobot.utils.gitstore import CommitInfo

# WebUI protocol contract for how a slash command participates in turn state:
# - side_channel: returns control text without starting or ending an agent turn.
# - finalize_active_turn: side-channel command that also closes the active UI turn.
# - stop_active_turn: cancels the active turn; WebUI may intercept exact submits.
# - agent_turn: always enters the normal agent path.
# - agent_turn_with_args: no args is side-channel usage; args enter the agent path.
CommandLifecycle = Literal[
    "side_channel",
    "finalize_active_turn",
    "stop_active_turn",
    "agent_turn",
    "agent_turn_with_args",
]

USER_SHELL_COMMAND = "/__shell"


@dataclass(frozen=True)
class BuiltinCommandSpec:
    command: str
    title: str
    description: str
    icon: str
    arg_hint: str = ""
    lifecycle: CommandLifecycle = "side_channel"
    accepts_args: bool = False

    def as_dict(self) -> dict[str, str | bool]:
        return {
            "command": self.command,
            "title": self.title,
            "description": self.description,
            "icon": self.icon,
            "arg_hint": self.arg_hint,
            "lifecycle": self.lifecycle,
            "accepts_args": self.accepts_args,
        }


BUILTIN_COMMAND_SPECS: tuple[BuiltinCommandSpec, ...] = (
    BuiltinCommandSpec(
        "/new",
        "New chat",
        "Reset this chat and start a fresh conversation.",
        "square-pen",
        lifecycle="finalize_active_turn",
    ),
    BuiltinCommandSpec(
        "/compact",
        "Compact context",
        "Compact this chat's context and continue the conversation.",
        "archive",
    ),
    BuiltinCommandSpec(
        "/stop",
        "Stop current task",
        "Cancel the active agent turn for this chat.",
        "square",
        lifecycle="stop_active_turn",
    ),
    BuiltinCommandSpec(
        "/restart",
        "Restart nanobot",
        "Restart the bot process.",
        "rotate-cw",
    ),
    BuiltinCommandSpec(
        "/status",
        "Show status",
        "Display runtime, provider, and channel status.",
        "activity",
    ),
    BuiltinCommandSpec(
        "/pulse",
        "Cyber-Affective & System Pulse",
        "Instant zero-token telemetry: neuro-affective state, active preset, host/container resources, and Git core integrity.",
        "zap",
    ),
    BuiltinCommandSpec(
        "/leads",
        "Job & Bounty Leads (Zero-Token)",
        "Show saved job/bounty leads from income/LEADS.md or run a fresh scan with `/leads scan`.",
        "briefcase",
        "[scan]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/research",
        "R&D & CVE Radar (Zero-Token)",
        "Show recent scientific/CVE reports or run an instant arXiv scan with `/research <query>`.",
        "book-open",
        "[query]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/cv",
        "Forge CV & Send to Telegram (Zero-Token)",
        "Generate a tailored CV + pitch and send the file to Telegram (`/cv [Role | Company]`).",
        "file-text",
        "[Role | Company]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/shot",
        "Fedora Host Screenshot (Zero-Token)",
        "Capture Fedora 44 desktop screenshot over SSH and send it to Telegram.",
        "camera",
    ),
    BuiltinCommandSpec(
        "/brief",
        "Executive Briefing & State Backup (Zero-Token)",
        "Run rolling 7-day state backup and display executive briefing.",
        "sparkles",
    ),
    BuiltinCommandSpec(
        "/audit",
        "Static Code & Secret Auditor (Zero-Token)",
        "Audit a Git repository URL or local path for security sinks and secrets (`/audit <url_or_path>`).",
        "shield",
        "<url_or_path>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/elf",
        "ELF Binary Reverse Triage (Zero-Token)",
        "Inspect ELF hardening (PIE/NX/RELRO/Canary), dangerous imports, and embedded strings (`/elf <path>`).",
        "zap",
        "<path>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/ids",
        "Suricata IDS Watch & Firewalld Mitigation (Zero-Token)",
        "Check Suricata alerts, block/unblock IPs, or auto-mitigate (`/ids [block <IP> | unblock <IP> | mitigate | reload]`).",
        "shield",
        "[block|unblock|mitigate|reload]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/root",
        "Lethe Break-Glass Privileged Root Gateway (Zero-Token)",
        "Token-gated root access on Fedora 44 host: unlock window, audit, sync AIDE, or exec commands (`/root [unlock <TOKEN>|audit|exec <cmd>]`).",
        "key",
        "[unlock|audit|aide-sync|read|exec]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/net",
        "Fedora Port & Socket Sentinel (Zero-Token)",
        "Inspect Fedora 44 listening ports vs baseline and established connections (`/net [reset]`).",
        "activity",
        "[reset]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/note",
        "Quick Vault Note (Zero-Token)",
        "Save a timestamped note into memory/NOTES.md and SQLite FTS5 vault (`/note <text>`).",
        "square-pen",
        "<text>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/find",
        "Instant Workspace & Vault Search (Zero-Token)",
        "Full-text search across all notes, leads, CVE/arXiv reports, and memory (`/find <query>`).",
        "book-open",
        "<query>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/doctor",
        "Lab Self-Diagnostic & Auto-Healer (Zero-Token)",
        "Verify syntax, permissions, backups, and Git integrity across Lethe & Jenny (`/doctor` or `/lab`).",
        "wrench",
    ),
    BuiltinCommandSpec(
        "/harvest",
        "Email & Job Harvester with MX Check (Zero-Token)",
        "Extract & MX-verify direct hiring emails from HN, websites, or GitHub (`/harvest [hn|url <domain>|github <org>|list]`).",
        "briefcase",
        "[hn|url <domain>|github <org>|list]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/apply",
        "Send Targeted CV & Pitch via Email (Zero-Token)",
        "Forge tailored CV, attach it, verify MX, and email it (`/apply <email> [| Role | Company | Keywords]` or `/apply sent`).",
        "file-text",
        "<email> [| Role | Company | Keywords]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/osint",
        "Multi-Vector Passive OSINT Investigator (Zero-Token)",
        "Run passive OSINT on IP, domain, username, or email (`/osint [ip|domain|user|email] <target>`).",
        "shield",
        "[ip|domain|user|email] <target>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/kernel",
        "Fedora 44 Kernel, AKMODs & Reboot Readiness Monitor (Zero-Token)",
        "Check running vs installed kernel, NVIDIA/VirtualBox kmods, initramfs, and SSH reboot commands (`/kernel [test]`).",
        "cpu",
        "[test]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/deep",
        "Deep Research, Contributor Miner & Anti-Bot Crawler (Zero-Token)",
        "Mine GitHub contributors/commits, self-hosted bug bounties, security.txt, and anti-bot portals (`/deep [contributors|bounty|jobs|crawl] <query>`).",
        "globe",
        "[contributors|bounty|jobs|crawl] <query>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/re",
        "RE Workbench: Assembler, Unicorn CPU Emulator, Z3 SMT, Compiler & Telemetry Profiler (Zero-Token)",
        "Assemble/disassemble x64/ARM64, emulate in Unicorn CPU, deobfuscate MBA/solve Z3 constraints, compile ELF/PE64, or profile sliding-window entropy (`/re [asm|disasm|emu|smt|mba|compile|profile] ...`).",
        "cpu",
        "[asm|disasm|emu|smt|mba|compile|profile] <args>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/ast",
        "Custom Tree-Sitter AST Parser & 0-Day Vulnerability Pattern Engine (Zero-Token)",
        "Parse C/C++/Rust/Python/Go/JS into concrete syntax trees to hunt 0-day patterns (unchecked pointers, UAF/Double-Free, integer overflow in allocators) or dump ASTs (`/ast [hunt|dump|query] <target>`).",
        "code",
        "[hunt|dump|query] <path_or_code>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/recon",
        "100% Passive Attack-Surface & Origin-IP Recon (Zero-Token)",
        "Zero-packet passive subdomain & historical DNS enumeration (AlienVault OTX, HackerTarget, crt.sh), SPF origin leaks, Shodan InternetDB & Wayback CDX (`/recon [active] <domain.com>`).",
        "globe",
        "[active] <domain.com>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/ebpf",
        "Linux Kernel, eBPF & Ring-Buffer Process/Network Telemetry (Zero-Token)",
        "Monitor live kernel/eBPF sysctls, memfd/fileless execution, ptrace attachments, and bounded 500-event ringbuf (`/ebpf [live|ringbuf|anomalies]`).",
        "activity",
        "[live|ringbuf|anomalies]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/graph",
        "NetworkX Semantic Knowledge Graph over memory/ & research/ (Zero-Token)",
        "Build and query the semantic R&D knowledge graph: PageRank pillars, betweenness bridges, 2-hop hypotheses, and shortest semantic paths (`/graph [status | query <topic> | path <A> <B>]`).",
        "share-2",
        "[status | query <topic> | path <A> <B>]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/evolve",
        "Bastion Approval-Gated Self-Evolution Manager (Zero-Token)",
        "Review, diff, approve, reject, or rollback Jenny's staged self-improvement proposals (`/evolve [list|diff|approve|reject|rollback] [id]`).",
        "shield",
        "[list|diff|approve|reject|rollback] [id]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/shannon",
        "Shannon Autonomous AI Pentester x Gemini 4 (Zero-Token)",
        "Control Keygraph Shannon v3.6.0 on Fedora 44 with Gemini 4 Hydrogen, Neon, or Carbon (`/shannon [status|model <hydrogen|neon|carbon>|test|start <url> <repo>|scans|logs|stop]`).",
        "shield",
        "[status|model|test|start|scans|logs|stop]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/browse",
        "Aegis-Browser Sandboxed Anti-Detect Career & ATS Engine (Zero-Token)",
        "Control isolated Patchright+Xvfb browser sandbox for job hunting & two-phase ATS applications (`/browse [status|stage <url>|approve <id>|cancel <id>|open <url>|shot <url>|vnc|hibernate]`).",
        "globe",
        "[status|stage|approve|cancel|open|shot|vnc|hibernate]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/bounty",
        "Night Harvester: Dual Code & OSS Bug-Bounty Engine (Zero-Token)",
        "Control 24/7 paid GitHub/Algora code bounties & OSS security sink scanner (`/bounty [status|inbox|study|claim|ci|code|stage|package|approve|cancel|sweep|roi]`).",
        "trophy",
        "[status|inbox|study|claim|ci|code|stage|package|approve|roi]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/roi",
        "Unit-Economics & Revenue Pipeline Ledger (Zero-Token)",
        "Show 7d/30d net profit, win-rate per channel (`OSS_BOUNTY`, `MICRO_AUDIT`, `AUDIT_CONTEST`), payout rails & zero-conversion demotion signals (`/roi [7|30|backfill|mark-paid <id> <usd>]`).",
        "trending-up",
        "[7|30|backfill|mark-paid <id> <usd>]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/gh",
        "Smart GitHub Real-Time Inbox, Deep Study, Claim & CI Error Engine (Zero-Token)",
        "Real-time GitHub `/notifications`, deep issue & repo-tree study, first-mover claim & exact CI compiler/test error logs (`/gh [inbox|study <ref>|claim <ref>|ci <pr>|reply <ref>]`).",
        "git-branch",
        "[inbox|study|claim|ci|reply]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/legal",
        "Elite Slovak & EU Legal Counsel — Live Slov-Lex/Ústava SR Lookup & Anti-Slop Gate (Zero-Token)",
        "Fetch live Slovak statutes & Constitution (`460/1992 Zb.`), search codes, and run SK/RU/EN legal Anti-Slop checks (`/legal [catalog|constitution <čl.>|law <num/year> --para <§>|search <q>|slopcheck]`).",
        "scale",
        "[catalog|constitution|law|search|slopcheck]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/dedup",
        "3-Layer Redis/Cosine Deduplication & Hippocampal Dream Consolidation (Zero-Token)",
        "Inspect absorbed duplicates, run semantic cosine search, prune stale noise, or trigger hippocampal Dream clustering (`/dedup [stats|search <q>|prune|dream|consolidate]`).",
        "layers",
        "[stats|search|prune|dream|consolidate]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/purple",
        "Purple-APT Triad: Web3/Systems Audit, CISA KEV & Sigma/YARA/eBPF Forge (Zero-Token)",
        "Run authorized Web3/Systems SAST, Sherlock/Code4rena USDC contest radar, CISA KEV intel & Sigma/YARA/Suricata/eBPF rule forge (`/purple [status|contests|kev|audit <repo>|detect <cve>|chain <repo>]`).",
        "shield",
        "[status|contests|kev|audit|detect|chain]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/worker",
        "Fedora 44 Bounty-Builder Sandbox Bridge (Zero-Token)",
        "Control isolated Fedora 44 compiler/test container (`bounty-builder-sandbox`: Rust/Cargo, Clang/GCC, Go, Node, Python) via `/worker [status|list|clone <url>|exec <ws> <cmd>|diff <ws>|clean <ws>]`.",
        "cpu",
        "[status|list|clone|exec|diff|clean]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/segfault",
        "Opt-In Ephemeral Segfault SSH & Loopback SOCKS5 Bridge (Zero-Token)",
        "Worker-isolated ephemeral `segfault.net` rootbox & loopback SOCKS5 tunnel strictly for PoC runs and perimeter checks (`/segfault [status|tunnel-start|tunnel-stop|exec <cmd>|proxy-fetch <url>|teardown]`).",
        "terminal",
        "[status|tunnel-start|tunnel-stop|exec|proxy-fetch|teardown]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/insight",
        "Synapse Cognitive & Serendipity Engine (Redis + NetworkX)",
        "Run associative L0->L1->L2 discovery, Swanson ABC bridges & Affect PID status (`/insight [status|scan|serendipity|deep]`).",
        "sparkles",
        "[status|scan|serendipity|deep]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/model",
        "Smart 3-Model Menu & Free/Paid Key Switch",
        "Show the smart 3-model menu, switch preset, restore auto-scaling, or switch API billing tier (`/model [preset|auto|free|paid]`).",
        "brain",
        "[preset|auto|free|paid]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/key",
        "API Key Tier Switcher: Free Tier <-> Paid (€) (Zero-Token)",
        "Switch or probe Gemini API keys on the fly without restart (`/key [status|free|paid|set <free|paid> <key>]`).",
        "key",
        "[status|free|paid|set]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/deep_research",
        "Deep Analysis Lock (Neon Exclusive)",
        "Toggle exclusive Deep Analysis mode locked to gemini-4-neon xhigh (`/deep_research [on|off|status]`).",
        "compass",
        "[on|off|status]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/history",
        "Show conversation history",
        "Print the last N persisted conversation messages.",
        "history",
        "[n]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/goal",
        "Start long-running goal",
        "Tell the agent to treat the request as a long-running goal.",
        "activity",
        "<goal>",
        lifecycle="agent_turn_with_args",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/trigger",
        "Create named local trigger",
        "Create a named CLI trigger bound to this chat session.",
        "zap",
        "<name>",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/dream",
        "Run Dream",
        "Manually trigger memory consolidation.",
        "sparkles",
    ),
    BuiltinCommandSpec(
        "/dream-log",
        "Show Dream log",
        "Show what the last Dream consolidation changed.",
        "book-open",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/dream-restore",
        "Restore memory",
        "Revert memory to a previous Dream snapshot.",
        "undo-2",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/dream-prompt",
        "Dream memory",
        "Tell Dream how to organize this workspace's memory.",
        "file-text",
        "[init]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/evaluator-prompt",
        "Heartbeat evaluator",
        "Customize the heartbeat notification gate prompt for this workspace.",
        "file-text",
        "[init]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/skill",
        "List skills",
        "List all enabled skills available to the agent.",
        "wrench",
    ),
    BuiltinCommandSpec(
        "/help",
        "Show help",
        "List available slash commands.",
        "circle-help",
    ),
    BuiltinCommandSpec(
        "/pairing",
        "Manage pairing",
        "List, approve, deny or revoke pairing requests.",
        "shield",
        "[list|approve <code>|deny <code>|revoke <user_id>]",
        accepts_args=True,
    ),
    BuiltinCommandSpec(
        "/approve",
        "Zero-token approval dispatcher",
        "Approve a pending ATS application or bounty patch (`/approve [id|last|all]`).",
        "check-circle",
        "[id|last|all]",
        accepts_args=True,
    ),
)


def builtin_command_palette() -> list[dict[str, str | bool]]:
    """Return structured command metadata for UI command palettes."""
    return [spec.as_dict() for spec in BUILTIN_COMMAND_SPECS]


def builtin_command_starts_agent_turn(text: str) -> bool:
    """Return whether WebUI ingress should expect a normal agent lifecycle."""
    normalized = normalize_command_text(text)
    command, separator, args = normalized.partition(" ")
    spec = next(
        (item for item in BUILTIN_COMMAND_SPECS if item.command == command.lower()),
        None,
    )
    if spec is None or (separator and not spec.accepts_args):
        return True
    if spec.lifecycle == "agent_turn":
        return True
    return spec.lifecycle == "agent_turn_with_args" and bool(args.strip())


async def cmd_stop(ctx: CommandContext) -> OutboundMessage:
    """Cancel all active tasks and subagents for the session."""
    loop = ctx.loop
    msg = ctx.msg
    total = await loop._cancel_active_tasks(ctx.key)  # pyright: ignore[reportPrivateUsage]
    # Also drain pending queue to prevent mid-turn injection deadlock
    pending = loop._pending_queues.pop(ctx.key, None)  # pyright: ignore[reportPrivateUsage]
    if pending is not None:
        while not pending.empty():
            try:
                pending.get_nowait()
                total += 1
            except Exception:
                break
    content = f"Stopped {total} task(s)." if total else "No active task to stop."
    return OutboundMessage(
        channel=msg.channel, chat_id=msg.chat_id, content=content,
        metadata=dict(msg.metadata or {})
    )


async def cmd_restart(ctx: CommandContext) -> OutboundMessage:
    """Restart the process."""
    msg = ctx.msg
    set_restart_notice_to_env(
        channel=msg.channel,
        chat_id=msg.chat_id,
        metadata=dict(msg.metadata or {}),
    )

    async def _do_restart():
        await asyncio.sleep(1)
        argv = [sys.executable, "-m", "nanobot"] + sys.argv[1:]
        mode = ctx.loop.restart_mode or "auto"
        if mode == "auto":
            mode = "spawn" if sys.platform == "win32" else "exec"
        if mode == "exec":
            os.execv(sys.executable, argv)
            return
        if mode == "spawn":
            kwargs: dict[str, Any] = {}
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            subprocess.Popen(argv, **kwargs)
        os._exit(0)

    asyncio.create_task(_do_restart())
    return OutboundMessage(
        channel=msg.channel, chat_id=msg.chat_id, content="Restarting...",
        metadata=dict(msg.metadata or {})
    )


async def cmd_status(ctx: CommandContext) -> OutboundMessage:
    """Build an outbound status message for a session."""
    loop = ctx.loop
    session = ctx.session or loop.sessions.get_or_create(ctx.key)
    runtime = ctx.runtime or loop.runtime_for_session(session)
    ctx_est = 0
    with suppress(Exception):
        ctx_est, _ = loop.consolidator.estimate_session_prompt_tokens(
            session,
            runtime=runtime,
        )
    last_usage = LLMUsage.from_dict(session.metadata.get("_last_usage"))
    if ctx_est <= 0:
        ctx_est = last_usage.input_tokens if last_usage is not None else 0

    # Fetch web search provider usage (best-effort, never blocks the response)
    search_usage_text: str | None = None
    # Never let usage fetch break /status
    with suppress(Exception):
        from nanobot.utils.searchusage import fetch_search_usage
        search_cfg = loop.web_config.search
        usage = await fetch_search_usage(
            provider=search_cfg.provider,
            api_key=search_cfg.api_key or None,
        )
        search_usage_text = usage.format()
    active_tasks = loop._active_tasks.get(ctx.key, [])  # pyright: ignore[reportPrivateUsage]
    task_count = sum(1 for t in active_tasks if not t.done())
    with suppress(Exception):
        task_count += loop.subagents.get_running_count_by_session(ctx.key)
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=build_status_content(
            version=__version__, model=runtime.model,
            start_time=loop._start_time, last_usage=last_usage,  # pyright: ignore[reportPrivateUsage]
            context_window_tokens=runtime.context_window_tokens,
            session_msg_count=len(session.get_history(max_messages=0)),
            context_tokens_estimate=ctx_est,
            search_usage_text=search_usage_text,
            active_task_count=task_count,
            max_completion_tokens=runtime.generation.max_tokens,
        ),
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_new(ctx: CommandContext) -> OutboundMessage:
    """Stop active task and start a fresh session."""
    loop = ctx.loop
    await loop._cancel_active_tasks(ctx.key)  # pyright: ignore[reportPrivateUsage]
    loop.discard_session_file_state(ctx.key)
    session = ctx.session or loop.sessions.get_or_create(ctx.key)
    snapshot = list(session.messages)
    archive_snapshot = None
    runtime = None
    if session.last_archived < len(snapshot):
        runtime = ctx.runtime or loop.runtime_for_session(session)
        archive_snapshot = replace(
            session,
            messages=snapshot,
            metadata=dict(session.metadata),
            provider_state=None,
        )
    session.clear()
    loop.sessions.save(session)
    loop.sessions.invalidate(session.key)
    if archive_snapshot is not None and runtime is not None:
        loop.schedule_background(
            loop.consolidator.archive_session(  # pyright: ignore[reportUnknownMemberType]
                archive_snapshot,
                archive_end=len(snapshot),
                runtime=runtime,
            )
        )
    return OutboundMessage(
        channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
        content="New session started.",
        metadata=dict(ctx.msg.metadata or {})
    )


async def cmd_compact(ctx: CommandContext) -> None:
    """Compact the current session without resetting the conversation."""
    loop = ctx.loop
    session = ctx.session or loop.sessions.get_or_create(ctx.key)
    _resolve_compact = getattr(loop, "_compaction_runtime_for_session", loop.runtime_for_session)
    runtime = ctx.runtime or _resolve_compact(session)
    delivery = loop.turn_delivery_factory.create(ctx.msg, ctx.key)

    try:
        summary = await loop.consolidator.compact_idle_session(
            ctx.key,
            runtime=runtime,
            events=delivery.events,
        )
    except Exception:
        logger.exception("Manual context compaction failed for {}", ctx.key)
        return

    if summary:
        refreshed = loop.sessions.get_or_create(ctx.key)
        refreshed.provider_state = None
        loop.sessions.save(refreshed)


def _format_preset_names(names: list[str]) -> str:
    return ", ".join(f"`{name}`" for name in names) if names else "(none configured)"


def _model_preset_names(loop: AgentLoop) -> list[str]:
    names = {n for n in loop.model_presets if not n.startswith("emergency_fallback")}
    names.add("default")
    return ["default", *sorted(name for name in names if name != "default")]


def _command_error_message(exc: Exception) -> str:
    return str(exc.args[0]) if isinstance(exc, KeyError) and exc.args else str(exc)


def _model_command_status(loop: AgentLoop, session: Session) -> str:
    presets = loop.model_presets
    names = _model_preset_names(loop)
    try:
        runtime = loop.runtime_for_session(session, recover_removed=True)
    except (KeyError, ValueError) as exc:
        return "\n".join([
            "## Smart 3-Model Menu",
            f"- Current selection error: {_command_error_message(exc)}",
            f"- Available presets: {_format_preset_names(names)}",
            "- Switch with `/model <preset>` or `/model auto`.",
        ])
    active = runtime.model_preset or "main"
    effort = runtime.generation.reasoning_effort or "medium"
    from nanobot.session.model_selection import is_session_preset_locked
    locked = is_session_preset_locked(session.metadata)
    mode_badge = "LOCKED (manual/exclusive)" if locked else "AUTO-SCALING (adaptive 3-tier)"

    h_list = [p for p in ("hydrogen_low", "main", "hydrogen", "hydrogen_high", "hydrogen_extra") if p in presets]
    n_list = [p for p in ("neon_low", "neon", "neon_high", "neon_extra", "deep_research") if p in presets]
    c_list = [p for p in ("carbon_low", "carbon", "carbon_high", "carbon_extra") if p in presets]

    from nanobot.providers.key_tier import (
        load_key_vault,
        mask_key,
    )
    kv = load_key_vault()
    cur_tier = str(kv.get("active_tier") or "free").lower()
    kmap = kv.get("keys") if isinstance(kv.get("keys"), dict) else {}
    tier_badge = (
        f"💳 PAID TIER (`{mask_key(kmap.get('paid'))}` — Hydrogen/Neon/Carbon unlocked)"
        if cur_tier == "paid"
        else f"🆓 FREE TIER (`{mask_key(kmap.get('free'))}` — 0.00€ spend)"
    )

    return "\n".join([
        "## Smart 3-Model Menu",
        f"- Active model: `{runtime.model}` (`{active}`, effort=`{effort}`)",
        f"- Routing mode: **{mode_badge}**",
        f"- 🔑 API Key Tier: **{tier_badge}**",
        "",
        f"1. **Hydrogen** (`gemini-4-hydrogen` — Default + Context Auto-Scaling): {_format_preset_names(h_list)}",
        f"2. **Neon** (`gemini-4-neon` — Deep Analysis & Research): {_format_preset_names(n_list)}",
        f"3. **Carbon** (`gemini-4-carbon` — Hardcore Code, RE & Architecture): {_format_preset_names(c_list)}",
        "",
        "- Switch model: `/model <preset>` | Auto-routing: `/model auto`",
        "- Switch API key: `/model free` (0€) | `/model paid` (€€€) | Check balance: `/key`",
    ])


async def cmd_key(ctx: CommandContext) -> OutboundMessage:
    """Zero-token hot-switcher & live health probe for Free Tier <-> Paid Gemini API keys."""
    import shlex
    from nanobot.providers.key_tier import (
        load_key_vault,
        mask_key,
        probe_key_health,
        set_active_tier,
        update_tier_key,
    )

    metadata = {**dict(ctx.msg.metadata or {}), "render_as": "text"}
    parts = shlex.split(ctx.args.strip()) if ctx.args.strip() else []
    sub = parts[0].lower() if parts else "status"

    if sub in ("free", "бесплатный", "0"):
        try:
            kv = set_active_tier("free")
            kmap = kv.get("keys") or {}
            msg = (
                "🆓 **[API КОНТУР ПЕРЕКЛЮЧЁН: FREE TIER (0.00€)]**\n"
                f"• Активный ключ: `{mask_key(kmap.get('free'))}`\n"
                "• Платный ключ полностью отключён от трат.\n"
                "• Активные модели: `Hydrogen` + авто-парашюты `flash-lite` / `3-flash-preview` (переключение без рестарта!)."
            )
        except Exception as exc:
            msg = f"❌ Не удалось переключить на Free Tier: {exc}"
        return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)

    if sub in ("paid", "pro", "платный", "euro"):
        try:
            kv = set_active_tier("paid")
            kmap = kv.get("keys") or {}
            paid_key = str(kmap.get("paid") or "")
            h_state, n_state = await asyncio.gather(
                asyncio.to_thread(probe_key_health, paid_key, "gemini-4-hydrogen"),
                asyncio.to_thread(probe_key_health, paid_key, "gemini-4-neon"),
            )
            msg = (
                "💳 **[API КОНТУР ПЕРЕКЛЮЧЁН: PAID TIER]**\n"
                f"• Активный ключ: `{mask_key(paid_key)}` (кулдауны квот сброшены!)\n"
                f"• Проверка `Hydrogen`: {h_state}\n"
                f"• Проверка `Neon/Carbon`: {n_state}\n"
                "• 🛡️ **Auto-Shield ВКЛЮЧЁН**: если на платном ключе кончится баланс (`HTTP 402`), Дженни сама переключится обратно на `Free Tier` без падения!"
            )
        except Exception as exc:
            msg = f"❌ Не удалось переключить на Paid Tier: {exc}"
        return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)

    if sub in ("auto", "авто"):
        from nanobot.providers.key_tier import auto_promote_paid_if_recovered, set_auto_tier_switch

        mode = parts[1].lower() if len(parts) >= 2 else "probe"
        if mode in ("on", "1", "true", "вкл"):
            set_auto_tier_switch(True)
            msg = (
                "🤖 **[AUTO KEY SWITCH (`Paid <-> Free <-> Paid`): 🟢 ВКЛЮЧЁН]**\n"
                "• При истощении Paid (`HTTP 402`) -> мгновенный откат на `Free Tier`.\n"
                "• При появлении кредитов на Paid (`HTTP 200` на `neon`) -> автоматический возврат на `Paid Tier` (проверка каждые 4ч за `0` токенов + при `429` на Free)."
            )
            return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)
        if mode in ("off", "0", "false", "выкл"):
            set_auto_tier_switch(False)
            msg = "🔒 **[AUTO KEY SWITCH (`Paid <-> Free <-> Paid`): 🔴 ВЫКЛЮЧЁН]** — переключение только вручную через `/key free` или `/key paid`."
            return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)
        promoted, p_status = await asyncio.to_thread(auto_promote_paid_if_recovered, force=True)
        if promoted:
            msg = (
                "💳 **[AUTO KEY SWITCH | FREE -> PAID АКТИВИРОВАН!]**\n"
                f"• Платный ключ ответил: {p_status}\n"
                "• `gemini-4-neon` и `gemini-4-carbon` снова разблокированы!"
            )
        else:
            msg = (
                "🔎 **[AUTO KEY SWITCH | ПРОВЕРКА PAID]**\n"
                f"• Результат пробы `Paid`: {p_status}\n"
                "• 💡 Лайфхак AI Studio: ежемесячные кредиты Google AI Pro активируются, как только на prepay-балансе в `ai.studio/projects` есть хотя бы `$5` — затем сначала тратятся бесплатные месячные кредиты!"
            )
        return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)

    if sub == "set" and len(parts) >= 3:
        tier_arg, new_k = parts[1].lower(), parts[2]
        try:
            kv = update_tier_key(tier_arg, new_k, activate=True)
            state = await asyncio.to_thread(probe_key_health, new_k, "gemini-4-hydrogen")
            msg = (
                f"✅ **Ключ `{tier_arg.upper()}` обновлён и активирован (`{mask_key(new_k)}`)!**\n"
                f"• Статус: {state}"
            )
        except Exception as exc:
            msg = f"❌ Ошибка сохранения ключа: {exc}"
        return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=msg, metadata=metadata)

    kv = load_key_vault()
    cur_tier = str(kv.get("active_tier") or "free").lower()
    kmap = kv.get("keys") if isinstance(kv.get("keys"), dict) else {}
    free_k = str(kmap.get("free") or "")
    paid_k = str(kmap.get("paid") or "")
    free_state, paid_state = await asyncio.gather(
        asyncio.to_thread(probe_key_health, free_k, "gemini-4-hydrogen"),
        asyncio.to_thread(probe_key_health, paid_k, "gemini-4-neon"),
    )
    active_label = "💳 PAID TIER" if cur_tier == "paid" else "🆓 FREE TIER"
    auto_on = bool(kv.get("auto_failover_to_free", True) and kv.get("auto_promote_to_paid", True))
    demote_note = kv.get("last_auto_demote_reason")
    lines = [
        "🔑 **[GEMINI DUAL-KEY BILLING SWITCHER | ZERO-TOKEN]**",
        f"• **Сейчас активен**: **{active_label}**",
        f"• **1. Free Tier (`{mask_key(free_k)}`)**: {free_state}",
        f"• **2. Paid Tier (`{mask_key(paid_k)}`)**: {paid_state}",
        f"• **Auto-Switch (`Paid <-> Free <-> Paid`)**: `{'🟢 ВКЛЮЧЁН' if auto_on else '🔴 ВЫКЛЮЧЁН'}`",
    ]
    if demote_note:
        lines.append(f"• ℹ️ *Последний авто-откат*: `{demote_note}`")
    lines.extend([
        "",
        "⚡ **Быстрое переключение на лету (без рестарта):**",
        "• `/key free` — строго бесплатный режим (`0.00€`)",
        "• `/key paid` — платный ключ (`Hydrogen` + `Neon` + `Carbon`)",
        "• `/key auto [on|off|probe]` — авто-переключение `Paid <-> Free <-> Paid` + проба Paid",
        "• `/key set paid <ключ>` / `/key set free <ключ>` — заменить ключ с телефона",
    ])
    return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content="\n".join(lines), metadata=metadata)


async def cmd_model(ctx: CommandContext) -> OutboundMessage:
    """Show the Smart 3-Model Menu or switch/unlock model presets."""
    loop = ctx.loop
    args = ctx.args.strip()
    metadata = {**dict(ctx.msg.metadata or {}), "render_as": "text"}

    if not args:
        session = ctx.session or loop.sessions.get_or_create(ctx.key)
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=_model_command_status(loop, session),
            metadata=metadata,
        )

    lowered = args.lower()
    if lowered in ("free", "paid", "key", "keys", "billing", "бесплатный", "платный"):
        sub_arg = "status" if lowered in ("key", "keys", "billing") else lowered
        return await cmd_key(CommandContext(msg=ctx.msg, session=ctx.session, key=ctx.key, raw=ctx.raw, args=sub_arg, loop=loop))

    if lowered in ("auto", "unlock", "reset", "default", "main"):
        target = "main" if "main" in loop.model_presets else "default"
        runtime = loop.set_session_model_preset(ctx.key, target, locked=False)
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="\n".join([
                f"Restored adaptive 3-model auto-routing (`{runtime.model_preset}`).",
                "- Scope: current session (AUTO-SCALING unlocked)",
                f"- Default model: `{runtime.model}` (effort=`{runtime.generation.reasoning_effort or 'medium'}`)",
                "- Tiers: `Hydrogen` (default/context-scaled) -> `Neon` (deep analysis) -> `Carbon` (hardcore)",
            ]),
            metadata=metadata,
        )

    name = lowered
    try:
        runtime = loop.set_session_model_preset(ctx.key, name, locked=True)
    except (KeyError, ValueError) as exc:
        names = _model_preset_names(loop)
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                f"Could not switch model preset: {_command_error_message(exc)}\n\n"
                f"Available presets (Hydrogen / Neon / Carbon only): {_format_preset_names(names)}\n"
                "Tip: use `/model auto` to restore adaptive routing."
            ),
            metadata=metadata,
        )

    max_tokens = runtime.generation.max_tokens
    lines = [
        f"Switched model preset to `{runtime.model_preset}` (locked).",
        "- Scope: current session (send `/model auto` to re-enable auto-scaling)",
        f"- Model: `{runtime.model}` (effort=`{runtime.generation.reasoning_effort or 'medium'}`)",
        f"- Context window: {runtime.context_window_tokens}",
        f"- Max output tokens: {max_tokens}",
    ]
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content="\n".join(lines),
        metadata=metadata,
    )


async def cmd_deep_research(ctx: CommandContext) -> OutboundMessage:
    """Toggle or control exclusive Deep Analysis mode locked strictly to Neon (xhigh)."""
    from nanobot.session.model_selection import is_session_preset_locked, model_preset_from_metadata

    loop = ctx.loop
    session = ctx.session or loop.sessions.get_or_create(ctx.key)
    metadata = {**dict(ctx.msg.metadata or {}), "render_as": "text"}
    arg = (ctx.args or "").strip()
    lowered = arg.lower()

    cur_preset = model_preset_from_metadata(session.metadata) or loop.model_preset
    cur_locked = is_session_preset_locked(session.metadata)
    currently_active = (cur_preset == "deep_research") and cur_locked

    if lowered in ("status", "статус"):
        rt = loop.runtime_for_session(session)
        state_str = "ВКЛЮЧЁН (Neon exclusive, без fallback и авто-роутинга)" if currently_active else "ВЫКЛЮЧЕН (адаптивный 3-model режим)"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                f"🔬 **Режим Deep Analysis**: {state_str}\n"
                f"• Текущий пресет: `{rt.model_preset}` (`{rt.model}`, effort=`{rt.generation.reasoning_effort}`)\n"
                "• Управление: `/deep_research` (перекл.), `/deep_research on`, `/deep_research off`"
            ),
            metadata=metadata,
        )

    turn_off = lowered in ("off", "выкл", "disable", "auto", "exit", "0", "false")
    if not lowered and currently_active:
        turn_off = True

    if turn_off:
        target = "main" if "main" in loop.model_presets else "default"
        runtime = loop.set_session_model_preset(ctx.key, target, locked=False)
        content = (
            "🔄 **Режим Deep Analysis ВЫКЛЮЧЕН.**\n"
            f"• Возвращён адаптивный 3-model роутинг (дефолт `{runtime.model_preset}` -> `{runtime.model}`, effort=`{runtime.generation.reasoning_effort}`)."
        )
    else:
        target = "deep_research" if "deep_research" in loop.model_presets else "neon_extra"
        runtime = loop.set_session_model_preset(ctx.key, target, locked=True)
        content = (
            "🔬 **Режим Deep Analysis ВКЛЮЧЁН (Neon Exclusive).**\n"
            f"• Модель: `{runtime.model}` (`preset={runtime.model_preset}`, reasoning_effort=`{runtime.generation.reasoning_effort}`)\n"
            "• Изоляция: авто-переключение моделей и fallback на другие модели **отключены** — все запросы идут исключительно на `gemini-4-neon` (`xhigh`).\n"
            "• Отключить: отправь `/deep_research` ещё раз или `/deep_research off`."
        )
        if arg and lowered not in ("on", "вкл", "enable", "1", "true"):
            content += "\n\n💬 Режим активирован — отправь текст запроса следующим сообщением для запуска глубокого анализа на Neon."

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata=metadata,
    )


async def cmd_dream(ctx: CommandContext) -> OutboundMessage:
    """Manually trigger a Dream consolidation run."""
    import time

    loop = ctx.loop
    msg = ctx.msg

    async def _run_dream():
        from nanobot.agent.memory import MemoryStore

        async def _silent(*_args: Any, **_kwargs: Any) -> None:
            pass

        dream_session_key = MemoryStore.dream_session_key
        build_dream_commit_message = MemoryStore.build_dream_commit_message
        prune_dream_sessions = MemoryStore.prune_dream_sessions

        store = loop.context.memory
        content = ""
        resp = None
        diff_body = ""
        t0 = time.monotonic()
        try:
            result = store.build_dream_prompt()
            if result is None:
                await loop.bus.publish_outbound(OutboundMessage(
                    channel=msg.channel, chat_id=msg.chat_id,
                    content=_format_dream_no_input_message(),
                    metadata={"render_as": "text"},
                ))
                return
            prompt, last_cursor = result
            key = dream_session_key()
            dream_runtime = loop.dream_runtime()
            resp = await loop.process_direct(
                prompt,
                session_key=key,
                ephemeral=True,
                tools=store.build_dream_tools(),
                on_progress=_silent,
                runtime=dream_runtime,
            )
            elapsed = time.monotonic() - t0
            # The real file delta grounds the audit record; normal completion
            # decides whether this history batch has finished processing.
            diff_body = store.dream_content_diff()
            completed = MemoryStore.dream_run_completed(resp)
            if completed:
                store.set_last_dream_cursor(last_cursor)
                if diff_body:
                    content = f"Dream completed in {elapsed:.1f}s."
                else:
                    content = f"Dream completed in {elapsed:.1f}s; no memory changes."
            else:
                reason = MemoryStore.dream_incompletion_reason(resp)
                content = (
                    f"Dream did not complete after {elapsed:.1f}s ({reason}); "
                    "memory cursor was not advanced."
                )
        except Exception as e:
            elapsed = time.monotonic() - t0
            content = f"Dream failed after {elapsed:.1f}s: {e}"
        finally:
            if store.git.is_initialized():
                commit_msg = build_dream_commit_message("dream: manual run", diff_body)
                sha = store.git.auto_commit(commit_msg)
                if sha:
                    content += f" (commit {sha})"
            store.compact_history()
            prune_dream_sessions(loop.sessions)
        await loop.bus.publish_outbound(OutboundMessage(
            channel=msg.channel, chat_id=msg.chat_id, content=content,
        ))

    asyncio.create_task(_run_dream())
    return OutboundMessage(
        channel=msg.channel, chat_id=msg.chat_id, content="Dreaming...",
    )


async def cmd_dream_prompt(ctx: CommandContext) -> OutboundMessage:
    """Show or set up the workspace Dream memory instructions."""
    store = ctx.loop.context.memory
    path = store.dream_prompt_file
    display_path = path.relative_to(store.workspace).as_posix()
    args = ctx.args.strip().lower()

    if args == "init":
        if not initialize_workspace_prompt(path, store.default_dream_prompt()):
            content = (
                f"Dream memory instructions already exist at `{display_path}`.\n\n"
                "Edit that file, or delete/empty it to return to nanobot's default."
            )
        else:
            content = (
                f"Created Dream memory instructions at `{display_path}`.\n\n"
                "Edit that file to teach Dream how to organize memory. "
                "This fully replaces nanobot's default Dream guide for this workspace. "
                "Delete or empty it to return to nanobot's default."
            )
    elif args:
        content = "Usage: /dream-prompt [init]"
    elif store.has_dream_prompt_override():
        content = (
            "Dream memory instructions: custom for this workspace\n\n"
            f"- Path: `{display_path}`\n"
            "- Delete or empty this file to return to nanobot's default."
        )
    else:
        content = (
            "Dream memory instructions: nanobot default\n\n"
            f"- Editable file: `{display_path}`\n"
            "- Run `/dream-prompt init` to create an editable copy."
        )

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_evaluator_prompt(ctx: CommandContext) -> OutboundMessage:
    """Show or set up the workspace heartbeat evaluator prompt."""
    from nanobot.utils.evaluator import (
        default_evaluator_prompt,
        evaluator_prompt_file,
        has_evaluator_prompt_override,
    )

    workspace = ctx.loop.context.memory.workspace
    path = evaluator_prompt_file(workspace)
    display_path = path.relative_to(workspace).as_posix()
    args = ctx.args.strip().lower()

    if args == "init":
        if not initialize_workspace_prompt(path, default_evaluator_prompt()):
            content = (
                f"Heartbeat evaluator prompt already exists at `{display_path}`.\n\n"
                "Edit that file, or delete/empty it to return to nanobot's default."
            )
        else:
            content = (
                f"Created heartbeat evaluator prompt at `{display_path}`.\n\n"
                "Edit that file to control when the heartbeat notification gate speaks. "
                "It must still instruct the model to call the `evaluate_notification` tool, "
                "otherwise the gate fails closed and stays silent. "
                "Delete or empty it to return to nanobot's default."
            )
    elif args:
        content = "Usage: /evaluator-prompt [init]"
    elif has_evaluator_prompt_override(workspace):
        content = (
            "Heartbeat evaluator prompt: custom for this workspace\n\n"
            f"- Path: `{display_path}`\n"
            "- Delete or empty this file to return to nanobot's default."
        )
    else:
        content = (
            "Heartbeat evaluator prompt: nanobot default\n\n"
            f"- Editable file: `{display_path}`\n"
            "- Run `/evaluator-prompt init` to create an editable copy."
        )

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


def _format_dream_no_input_message() -> str:
    return "\n".join([
        "Dream has no conversation history to process yet.",
        "",
        "Dream reads new entries from `memory/history.jsonl` after the current Dream cursor.",
        (
            "Short chats only reach that file after token compaction or idle auto-compact, "
            "so a fresh or short WebUI chat may leave Dream with no input."
        ),
        "",
        "Next steps:",
        "- Enable `agents.defaults.idleCompactAfterMinutes` so completed chats become Dream input automatically.",
        "- Compact the current chat into memory once that manual action is available.",
        "- If you expected history to exist, check whether `memory/history.jsonl` has new entries after the Dream cursor.",
        "- Use `/dream-prompt` to see or change how Dream organizes memory.",
    ])


def _extract_changed_files(diff: str) -> list[str]:
    """Extract changed file paths from a unified diff."""
    files: list[str] = []
    seen: set[str] = set()
    for line in diff.splitlines():
        if not line.startswith("diff --git "):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        path = parts[3]
        if path.startswith("b/"):
            path = path[2:]
        if path in seen:
            continue
        seen.add(path)
        files.append(path)
    return files


def _format_changed_files(diff: str) -> str:
    files = _extract_changed_files(diff)
    if not files:
        return "No tracked memory files changed."
    return ", ".join(f"`{path}`" for path in files)


_DREAM_COMMIT_PREFIX = "dream:"


def _format_dream_log_content(
    commit: CommitInfo,
    diff: str,
    *,
    requested_sha: str | None = None,
) -> str:
    files_line = _format_changed_files(diff)
    lines = [
        "## Dream Update",
        "",
        "Here is the selected Dream memory change." if requested_sha else "Here is the latest Dream memory change.",
        "",
        f"- Commit: `{commit.sha}`",
        f"- Time: {commit.timestamp}",
        f"- Changed files: {files_line}",
    ]
    if diff:
        lines.extend([
            "",
            f"Use `/dream-restore {commit.sha}` to undo this change.",
            "",
            "```diff",
            diff.rstrip(),
            "```",
        ])
    else:
        lines.extend([
            "",
            "Dream recorded this version, but there is no file diff to display.",
        ])
    return "\n".join(lines)


def _format_dream_restore_list(commits: list[CommitInfo]) -> str:
    lines = [
        "## Dream Restore",
        "",
        "Choose a Dream memory version to restore. Latest first:",
        "",
    ]
    for c in commits:
        lines.append(f"- `{c.sha}` {c.timestamp} - {c.subject()}")
    lines.extend([
        "",
        "Preview a version with `/dream-log <sha>` before restoring it.",
        "Restore a version with `/dream-restore <sha>`.",
    ])
    return "\n".join(lines)


async def cmd_dream_log(ctx: CommandContext) -> OutboundMessage:
    """Show what the last Dream changed.

    Default: diff of the latest Dream commit versus its parent.
    With /dream-log <sha>: diff of that specific commit.
    """
    store = ctx.loop.consolidator.store
    git = store.git

    if not git.is_initialized():
        if store.get_last_dream_cursor() == 0:
            msg = (
                "Dream has not run yet. Run `/dream`, or wait for the next scheduled Dream cycle.\n\n"
                "Use `/dream-prompt` to see or change how Dream organizes memory."
            )
        else:
            msg = "Dream history is not available because memory versioning is not initialized."
        return OutboundMessage(
            channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
            content=msg, metadata={"render_as": "text"},
        )

    args = ctx.args.strip()

    if args:
        # Show diff of a specific commit
        sha = args.split()[0]
        result = git.show_commit_diff(sha)
        if not result:
            content = (
                f"Couldn't find Dream change `{sha}`.\n\n"
                "Use `/dream-restore` to list recent versions, "
                "or `/dream-log` to inspect the latest one."
            )
        else:
            commit, diff = result
            content = _format_dream_log_content(commit, diff, requested_sha=sha)
    else:
        # Default: show the latest Dream commit's diff
        commits = git.log(max_entries=1, message_prefix=_DREAM_COMMIT_PREFIX)
        result = (
            git.show_commit_diff(
                commits[0].sha,
                max_entries=1,
                message_prefix=_DREAM_COMMIT_PREFIX,
            )
            if commits else None
        )
        if result:
            commit, diff = result
            content = _format_dream_log_content(commit, diff)
        else:
            content = (
                "Dream memory has no saved versions yet.\n\n"
                "Use `/dream-prompt` to see or change how Dream organizes memory."
            )

    return OutboundMessage(
        channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
        content=content, metadata={"render_as": "text"},
    )


async def cmd_dream_restore(ctx: CommandContext) -> OutboundMessage:
    """Restore memory files from a previous dream commit.

    Usage:
        /dream-restore          — list recent commits
        /dream-restore <sha>    — revert a specific commit
    """
    store = ctx.loop.consolidator.store
    git = store.git
    if not git.is_initialized():
        return OutboundMessage(
            channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
            content="Dream history is not available because memory versioning is not initialized.",
        )

    args = ctx.args.strip()
    if not args:
        # Show recent Dream commits for the user to pick
        commits = git.log(max_entries=10, message_prefix=_DREAM_COMMIT_PREFIX)
        if not commits:
            content = "Dream memory has no saved versions to restore yet."
        else:
            content = _format_dream_restore_list(commits)
    else:
        sha = args.split()[0]
        result = git.show_commit_diff(sha, message_prefix=_DREAM_COMMIT_PREFIX)
        if not result:
            content = (
                f"Couldn't restore Dream change `{sha}`.\n\n"
                "Only Dream memory versions can be restored. "
                "Use `/dream-restore` to list recent versions."
            )
        else:
            changed_files = _format_changed_files(result[1])
            new_sha = git.revert(sha, message_prefix=_DREAM_COMMIT_PREFIX)
            if new_sha:
                content = (
                    f"Restored Dream memory to the state before `{sha}`.\n\n"
                    f"- New safety commit: `{new_sha}`\n"
                    f"- Restored files: {changed_files}\n\n"
                    f"Use `/dream-log {new_sha}` to inspect the restore diff."
                )
            else:
                content = (
                    f"Couldn't restore Dream change `{sha}`.\n\n"
                    "It may be the first saved version with no earlier state to restore."
                )
    return OutboundMessage(
        channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
        content=content, metadata={"render_as": "text"},
    )


_HISTORY_DEFAULT_COUNT = 10
_HISTORY_MAX_COUNT = 50
_HISTORY_MAX_CONTENT_CHARS = 200


def _format_history_message(msg: dict[str, Any]) -> str | None:
    """Format a single history message for display. Returns None to skip."""
    role = msg.get("role")
    if role not in ("user", "assistant"):
        return None
    content = msg.get("content") or ""
    if isinstance(content, list):
        parts = [
            text
            for block in cast(list[object], content)
            if (item := cast(dict[str, Any], block) if isinstance(block, dict) else None)
            and item.get("type") == "text"
            and isinstance(text := item.get("text"), str)
        ]
        content = " ".join(parts)
    content = str(content).strip()
    if not content:
        return None
    if len(content) > _HISTORY_MAX_CONTENT_CHARS:
        content = content[:_HISTORY_MAX_CONTENT_CHARS] + "…"
    label = "👤 You" if role == "user" else "🤖 Bot"
    return f"{label}: {content}"


async def cmd_history(ctx: CommandContext) -> OutboundMessage:
    """Show the last N messages of the current session (default 10, max 50).

    Usage: /history [count]
    """
    count = _HISTORY_DEFAULT_COUNT
    if ctx.args.strip():
        try:
            count = max(1, min(int(ctx.args.strip()), _HISTORY_MAX_COUNT))
        except ValueError:
            return OutboundMessage(
                channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
                content="Usage: /history [count] — e.g. /history 5 (default: 10, max: 50)",
                metadata=dict(ctx.msg.metadata or {}),
            )

    session = ctx.session or ctx.loop.sessions.get_or_create(ctx.key)
    history = session.get_history(max_messages=0, include_runtime_context=False)
    visible = [_format_history_message(m) for m in history]
    visible = [m for m in visible if m is not None]
    recent = visible[-count:]

    if not recent:
        return OutboundMessage(
            channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
            content="No conversation history yet.",
            metadata=dict(ctx.msg.metadata or {}),
        )

    header = f"Last {len(recent)} message(s):\n"
    return OutboundMessage(
        channel=ctx.msg.channel, chat_id=ctx.msg.chat_id,
        content=header + "\n".join(recent),
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_goal(ctx: CommandContext) -> OutboundMessage | None:
    """Mark this turn as an explicit sustained-goal request."""
    from nanobot.agent.goal_permission import goal_mutation_permission

    goal = ctx.args.strip()
    if not goal:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Usage: /goal <long-running task description>",
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )
    if ctx.session is None:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "A task is already running for this chat. "
                "Use `/stop` first, then send `/goal <long-running task description>` again."
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )
    if not ctx.is_user_turn:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Goal mode can only be started by a user `/goal <task>` command.",
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    ctx.turn_scopes.append(goal_mutation_permission(True))
    ctx.msg.metadata = {
        **dict(ctx.msg.metadata or {}),
        "original_command": "/goal",
        "original_content": ctx.raw,
        "goal_requested": True,
        "goal_started_at": time.time(),
    }
    ctx.msg.content = ctx.raw
    return None


async def cmd_pairing(ctx: CommandContext) -> OutboundMessage:
    """List, approve, deny or revoke pairing requests."""
    from nanobot.pairing import PAIRING_COMMAND_META_KEY, handle_pairing_command

    reply = handle_pairing_command(ctx.msg.channel, ctx.args)
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=reply,
        metadata={PAIRING_COMMAND_META_KEY: True},
    )


async def cmd_skill(ctx: CommandContext) -> OutboundMessage:
    """List all enabled skills (name and description only)."""
    loop = ctx.loop
    skills = loop.context.skills.list_skills(filter_unavailable=False)
    if not skills:
        content = "No skills available."
    else:
        lines = [f"Available skills ({len(skills)}):", ""]
        for entry in skills:
            desc = loop.context.skills.get_skill_description(entry["name"])
            lines.append(f"- **{entry['name']}** — {desc}")
        content = "\n".join(lines)
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata=dict(ctx.msg.metadata or {}),
    )


async def cmd_trigger(ctx: CommandContext) -> OutboundMessage:
    """Create a local trigger bound to the current session."""
    name = ctx.args.strip()
    if not name:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "Usage: /trigger <name>\n\n"
                "Create a named local trigger bound to this chat session."
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    from nanobot.triggers.local_store import LocalTriggerStore

    loop = ctx.loop
    store = loop.local_trigger_store
    if store is None:
        store = LocalTriggerStore(loop.workspace)

    from nanobot.session.keys import UNIFIED_SESSION_KEY

    session_key = (
        ctx.msg.session_key
        if ctx.key == UNIFIED_SESSION_KEY
        else ctx.key
    )
    trigger = store.create(
        name=name,
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        session_key=session_key,
        sender_id="trigger",
        origin_metadata=dict(ctx.msg.metadata or {}),
    )
    command = f'nanobot trigger {trigger.id} "message"'
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=(
            f"Trigger created: {trigger.name}\n"
            f"ID: {trigger.id}\n\n"
            f"Command:\n{command}"
        ),
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )

async def cmd_help(ctx: CommandContext) -> OutboundMessage:
    """Return available slash commands."""
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=build_help_text(),
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_user_shell(ctx: CommandContext) -> OutboundMessage:
    """Run a trusted local ``!command`` through nanobot's exec policy."""
    metadata = dict(ctx.msg.metadata or {})
    if (
        ctx.msg.channel != "websocket"
        or metadata.get("webui") is not True
        or metadata.get(INBOUND_META_USER_SHELL) is not True
    ):
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Shell commands are only available from a trusted local client.",
            metadata={**metadata, "render_as": "text"},
        )
    if not ctx.args.strip():
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Type a command after `!`, for example `!pwd`.",
            metadata={**metadata, "render_as": "text"},
        )
    return await ctx.loop.execute_user_shell_command(ctx)


def build_help_text() -> str:
    """Build canonical help text shared across channels."""
    lines = ["🐈 nanobot commands:"]
    for spec in BUILTIN_COMMAND_SPECS:
        command = spec.command
        if spec.arg_hint:
            command = f"{command} {spec.arg_hint}"
        lines.append(f"{command} — {spec.description}")
    return "\n".join(lines)


async def cmd_pulse(ctx: CommandContext) -> OutboundMessage:
    """Return zero-token Cyber-Affective & System telemetry dashboard."""
    import json
    import shutil
    from pathlib import Path

    workspace = ctx.loop.workspace
    affect_path = workspace / "AFFECT.json"
    dominant = "CAUTIOUS_PRECISION"
    doubt, boredom, rage, drive, idle_h = 45, 0, 10, 45, 0.0
    if affect_path.exists():
        try:
            adata = json.loads(affect_path.read_text(encoding="utf-8"))
            dominant = adata.get("dominant_state", dominant)
            metrics = adata.get("metrics", {})
            doubt = metrics.get("doubt", doubt)
            boredom = metrics.get("boredom", boredom)
            rage = metrics.get("rage", rage)
            drive = metrics.get("drive", drive)
            idle_h = adata.get("idle_hours", idle_h)
        except Exception:
            pass

    # Active preset & model
    preset = ctx.session.metadata.get("_nanobot_model_preset") or ctx.loop.defaults.model_preset or "default"
    resolved_rt = ctx.loop.runtime_resolver.resolve_for_session(ctx.session)
    model = resolved_rt.model
    effort = resolved_rt.generation.reasoning_effort or "default"

    # Disk & RAM telemetry
    disk = shutil.disk_usage(str(workspace))
    disk_free_gb = disk.free / (1024 ** 3)
    disk_total_gb = disk.total / (1024 ** 3)

    mem_info = "N/A"
    try:
        mem_lines = Path("/proc/meminfo").read_text().splitlines()
        mem_map = {}
        for line in mem_lines[:6]:
            k, v = line.split(":", 1)
            mem_map[k.strip()] = int(v.strip().split()[0]) // 1024
        if "MemTotal" in mem_map and "MemAvailable" in mem_map:
            used = mem_map["MemTotal"] - mem_map["MemAvailable"]
            mem_info = f"{used} MB / {mem_map['MemTotal']} MB"
    except Exception:
        pass

    # Git core status
    core_dir = Path("/home/nanobot/.local/lib/python3.12/site-packages/nanobot")
    git_head = "unknown"
    try:
        res = subprocess.run(
            ["git", "log", "-n", "1", "--oneline"],
            cwd=str(core_dir),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            git_head = res.stdout.strip()
    except Exception:
        pass

    # Background Cron & Career Pipeline Telemetry (100% disk truth, zero hallucination)
    cron_lines = []
    cron_file = workspace / "cron" / "jobs.json"
    if cron_file.is_file():
        try:
            cdata = json.loads(cron_file.read_text(encoding="utf-8"))
            for j in cdata.get("jobs", []):
                if not j.get("enabled"):
                    continue
                jname = j.get("name", j.get("id", "?"))
                sched = j.get("schedule", {}).get("expr") or f"every {int((j.get('schedule', {}).get('everyMs') or 0) / 3600000)}h"
                st = j.get("state", {})
                last_st = st.get("lastStatus") or "scheduled"
                cron_lines.append(f"  • `{jname}` ({sched}): `{last_st}`")
        except Exception:
            pass

    sent_total, sent_browser = 0, 0
    sent_file = workspace / "income" / "sent_applications.json"
    if sent_file.is_file():
        try:
            slist = json.loads(sent_file.read_text(encoding="utf-8"))
            sent_total = len(slist)
            sent_browser = sum(1 for x in slist if isinstance(x, dict) and x.get("channel") == "aegis-browser-ats")
        except Exception:
            pass

    staged_pending = 0
    vault_file = workspace / "memory" / "browser_staged_tokens.json"
    if vault_file.is_file():
        try:
            import time as _t
            vmap = json.loads(vault_file.read_text(encoding="utf-8"))
            staged_pending = sum(
                1 for v in vmap.values()
                if isinstance(v, dict) and not v.get("submitted") and float(v.get("expires_at", 0)) > _t.time()
            )
        except Exception:
            pass

    cv_info = "missing"
    for cv_cand in (
        workspace / "income" / "generated_cvs" / "Candidate_Latest_CV.pdf",
        workspace / "income" / "generated_cvs" / "Candidate_CV.pdf",
    ):
        if cv_cand.is_file():
            cv_info = f"{cv_cand.name} ({cv_cand.stat().st_size // 1024} KB)"
            break

    bounty_code_cnt, bounty_usd, bounty_bug_cnt, bounty_ready_cnt = 0, 0, 0, 0
    try:
        cb_file = workspace / "income" / "live_code_bounties.json"
        if cb_file.is_file():
            cb_list = json.loads(cb_file.read_text(encoding="utf-8"))
            if isinstance(cb_list, list):
                bounty_code_cnt = len(cb_list)
                bounty_usd = sum(int(x.get("usd") or 0) for x in cb_list if isinstance(x, dict))
        bb_file = workspace / "income" / "bug_bounty_leads.json"
        if bb_file.is_file():
            bb_list = json.loads(bb_file.read_text(encoding="utf-8"))
            if isinstance(bb_list, list):
                bounty_bug_cnt = len(bb_list)
        bs_dir = workspace / "income" / "bounty_staged"
        if bs_dir.is_dir():
            for f in bs_dir.glob("*.json"):
                r = json.loads(f.read_text(encoding="utf-8"))
                if isinstance(r, dict) and r.get("status") in ("PATCH_PACKAGED", "POC_PACKAGED"):
                    bounty_ready_cnt += 1
    except Exception:
        pass

    syn_status = "FALLBACK (JSON)"
    try:
        from nanobot.agent.synapse_redis import get_synapse_client
        sc = get_synapse_client()
        if sc.ping():
            hyps_cnt = len(sc.zrevrange("synapse:hypotheses", 0, 19))
            syn_status = f"🟢 ONLINE (`keys={sc.execute('DBSIZE')}`, гипотез в ZSET: `{hyps_cnt}`)"
    except Exception:
        pass

    key_tier_label = "FREE TIER"
    try:
        from nanobot.providers.key_tier import get_active_tier
        key_tier_label = "💳 PAID TIER" if get_active_tier() == "paid" else "🆓 FREE TIER (0€)"
    except Exception:
        pass

    from nanobot.session.model_selection import is_session_preset_locked
    lock_tag = "LOCKED" if is_session_preset_locked(ctx.session.metadata) else "AUTO-SCALING"
    cron_block = "\n".join(cron_lines) if cron_lines else "  • (нет активных кронов)"

    report = (
        "⚡ [JENNY CYBER-PULSE TELEMETRY | ZERO-TOKEN]\n\n"
        f"🧠 Доминанта: {dominant}\n"
        f"📊 Эмоции & Сомнение: Excitement/Drive {drive}% | Boredom {boredom}% ({idle_h}ч) | Anger {rage}% | Doubt {doubt}%\n"
        f"🔗 Synapse-Redis (`/insight`): {syn_status}\n\n"
        f"🤖 Рантайм:\n"
        f"  • Активный пресет: `{preset}` ({model} | effort={effort} | {lock_tag})\n"
        f"  • Тариф API (`/key`): {key_tier_label}\n"
        f"  • Ядро (Git HEAD): {git_head}\n\n"
        f"⏱️ Фоновые задачи (`cron/jobs.json`):\n"
        f"{cron_block}\n\n"
        f"💼 Карьерный конвейер & Aegis-Browser:\n"
        f"  • Боевое резюме: `{cv_info}`\n"
        f"  • Отправлено заявок: `{sent_total}` (Email: `{sent_total - sent_browser}`, Browser ATS: `{sent_browser}`)\n"
        f"  • Ждут твоего `/browse approve`: `{staged_pending}`\n\n"
        f"🏴‍☠️ Night Harvester (`/bounty`):\n"
        f"  • Paid Code Bounties: `{bounty_code_cnt}` (пул `${bounty_usd}`) | Bug-Bounty Sinks: `{bounty_bug_cnt}` | Ждут `/bounty approve`: `{bounty_ready_cnt}`\n\n"
        f"🖥️ Железо:\n"
        f"  • RAM: {mem_info} | Диск свободно: {disk_free_gb:.1f} / {disk_total_gb:.1f} GB"
    )
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=report,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_leads(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Job & Bug Bounty leads viewer and scanner."""
    workspace = ctx.loop.workspace
    args = ctx.args.strip().lower()
    leads_file = workspace / "income" / "LEADS.md"
    recon_script = workspace / "skills" / "bounty-career-hunter" / "scripts" / "recon_jobs.py"

    if args in ("scan", "jobs", "bounty"):
        mode = "bounty" if args == "bounty" else "jobs"
        try:
            proc = await asyncio.create_subprocess_exec(
                "python3", str(recon_script), mode,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
            text = out.decode("utf-8", errors="replace").strip()
            content = f"🎯 [ZERO-TOKEN RECON: {mode.upper()}]\n\n{text[:3500]}"
        except Exception as e:
            content = f"⚠️ Ошибка сканирования: {e}"
    else:
        if leads_file.exists():
            raw = leads_file.read_text(encoding="utf-8", errors="replace").strip()
            content = f"💼 [SAVED LEADS | ZERO-TOKEN]\n\n{raw[-3500:]}\n\n💡 Запусти `/leads scan` или `/leads bounty` для свежего поиска без траты токенов."
        else:
            content = "База `income/LEADS.md` пока пуста. Запусти `/leads scan`."

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_research(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Scientific & CVE Radar viewer and scanner."""
    workspace = ctx.loop.workspace
    query = ctx.args.strip()
    research_dir = workspace / "research"
    radar_script = workspace / "skills" / "sci-researcher" / "scripts" / "research_radar.py"

    if query:
        parts = query.split(maxsplit=1)
        first = parts[0].lower()
        if first in ("auto", "arxiv", "scholar", "papers", "cve", "poc") and len(parts) > 1:
            mode = first
            q_clean = parts[1].strip()
        else:
            mode = "auto"
            q_clean = query
        try:
            proc = await asyncio.create_subprocess_exec(
                "python3", str(radar_script), mode, q_clean,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=35)
            text = out.decode("utf-8", errors="replace").strip()
            content = text[:3700]
        except Exception as e:
            content = f"⚠️ Ошибка радара: {e}"
    else:
        research_dir.mkdir(parents=True, exist_ok=True)
        files = sorted(research_dir.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not files:
            content = (
                "🔬 В `research/` пока нет сохранённых отчётов.\n"
                "Запусти без траты токенов:\n"
                "• `/research LLM offensive security`\n"
                "• `/research cve Linux kernel`"
            )
        else:
            latest = files[0].read_text(encoding="utf-8", errors="replace").strip()
            file_list = "\n".join(f"• `{f.name}`" for f in files[:5])
            content = f"🔬 [R&D ARCHIVE | ZERO-TOKEN]\nФайлы:\n{file_list}\n\n--- Последний отчёт ({files[0].name}) ---\n{latest[:3000]}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_cv(ctx: CommandContext) -> OutboundMessage:
    """Zero-token CV & Pitch generator with direct Telegram file delivery."""
    workspace = ctx.loop.workspace
    forge_script = workspace / "skills" / "resume-forger" / "scripts" / "forge_cv.py"
    raw_args = ctx.args.strip()
    role = "Senior Security & Autonomous AI Engineer"
    company = "Remote"
    lang = "en"

    if raw_args:
        parts = [p.strip() for p in raw_args.split("|")]
        if parts[0]:
            role = parts[0]
        if len(parts) > 1 and parts[1]:
            company = parts[1]
        if len(parts) > 2 and parts[2].lower() in ("ru", "en"):
            lang = parts[2].lower()

    try:
        proc = await asyncio.create_subprocess_exec(
            "python3", str(forge_script),
            "--role", role,
            "--company", company,
            "--lang", lang,
            "--send-tg",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"📄 [ZERO-TOKEN CV FORGER]\n{text[:3000]}"
    except Exception as e:
        content = f"⚠️ Ошибка генерации CV: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_shot(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Fedora 44 desktop screenshot to Telegram."""
    workspace = ctx.loop.workspace
    shot_script = workspace / "skills" / "host-ops" / "scripts" / "host_screenshot.sh"
    try:
        proc = await asyncio.create_subprocess_exec(
            str(shot_script), "📸 Zero-Token Screenshot (Fedora 44)",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"📸 [ZERO-TOKEN SCREENSHOT]\n{text}"
    except Exception as e:
        content = f"⚠️ Не удалось снять скриншот: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_brief(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Executive Briefing & Rolling 7-Day State Backup."""
    workspace = ctx.loop.workspace
    maint_script = workspace / "skills" / "host-ops" / "scripts" / "daily_maintenance.py"
    try:
        proc = await asyncio.create_subprocess_exec(
            "python3", str(maint_script),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        content = out.decode("utf-8", errors="replace").strip()
    except Exception as e:
        content = f"⚠️ Ошибка сборки брифинга: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_audit(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Static Security & Secret Auditor."""
    workspace = ctx.loop.workspace
    target = ctx.args.strip()
    audit_script = workspace / "skills" / "code-auditor" / "scripts" / "audit_repo.py"
    if not target:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Usage: `/audit <https://github.com/org/repo.git | /local/path>`",
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )
    try:
        proc = await asyncio.create_subprocess_exec(
            "python3", str(audit_script), target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🛡️ [ZERO-TOKEN STATIC CODE AUDITOR]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка аудита: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_elf(ctx: CommandContext) -> OutboundMessage:
    """Zero-token ELF Binary Reverse-Engineering Triage."""
    workspace = ctx.loop.workspace
    target = ctx.args.strip()
    elf_script = workspace / "skills" / "elf-reverser" / "scripts" / "triage_binary.py"
    if not target:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Usage: `/elf </path/to/binary>` (например `/elf /usr/bin/nmap`)",
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )
    try:
        proc = await asyncio.create_subprocess_exec(
            "python3", str(elf_script), target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🧬 [ZERO-TOKEN ELF REVERSER]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка триажа бинаря: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_ids(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Suricata IDS status, alert viewer, and firewalld IP mitigation controller."""
    workspace = ctx.loop.workspace
    ids_script = workspace / "skills" / "suricata-watch" / "scripts" / "check_suricata.sh"
    raw_text = ctx.args.strip()
    try:
        raw_args = shlex.split(raw_text) if raw_text else []
    except ValueError:
        raw_args = raw_text.split() if raw_text else []

    cmd_args = [str(ids_script)]
    if raw_args:
        sub = raw_args[0].lower()
        if sub in ("block", "--block-ip") and len(raw_args) >= 2:
            cmd_args.extend(["--block-ip", raw_args[1]])
        elif sub in ("unblock", "--unblock-ip") and len(raw_args) >= 2:
            cmd_args.extend(["--unblock-ip", raw_args[1]])
        elif sub in ("mitigate", "auto", "--auto-mitigate"):
            cmd_args.append("--auto-mitigate")
        elif sub in ("reload", "--reload"):
            cmd_args.append("--reload")
        else:
            cmd_args.extend(raw_args)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=35)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🛡️ [ZERO-TOKEN SURICATA IDS WATCH]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка проверки Suricata: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_root(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Lethe Break-Glass Privileged Root Gateway on Fedora 44 host."""
    workspace = ctx.loop.workspace
    bg_script = workspace / "skills" / "host-ops" / "scripts" / "breakglass_ops.py"
    raw_text = ctx.args.strip()
    try:
        raw_args = shlex.split(raw_text) if raw_text else []
    except ValueError:
        raw_args = raw_text.split() if raw_text else []

    cmd_args = [sys.executable, str(bg_script)] + raw_args
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800] if text else "✅ Команда root выполнена без вывода."
    except asyncio.TimeoutExpired:
        content = "⚠️ Таймаут ожидания выполнения команды root (45s)."
    except Exception as e:
        content = f"⚠️ Ошибка Break-Glass Root шлюза: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )



async def cmd_net(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Fedora 44 port baseline & active socket sentinel."""
    workspace = ctx.loop.workspace
    net_script = workspace / "skills" / "host-ops" / "scripts" / "net_sentinel.sh"
    mode = "reset" if ctx.args.strip().lower() == "reset" else "check"
    try:
        proc = await asyncio.create_subprocess_exec(
            str(net_script), mode,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🌐 [ZERO-TOKEN NET SENTINEL | FEDORA 44]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка сетевого часового: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_note(ctx: CommandContext) -> OutboundMessage:
    """Zero-token instant note vault (saves to memory/NOTES.md and SQLite FTS5)."""
    import sqlite3

    workspace = ctx.loop.workspace
    text = ctx.args.strip()
    mem_dir = workspace / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    notes_file = mem_dir / "NOTES.md"
    db_file = mem_dir / "vault.db"

    if not text:
        if notes_file.exists():
            raw = notes_file.read_text(encoding="utf-8", errors="replace").strip()
            content = f"🗄️ [VAULT NOTES | ZERO-TOKEN]\n\n{raw[-3000:]}\n\n💡 Добавь запись: `/note <текст>`"
        else:
            content = "🗄️ Сейф заметок пуст. Запиши мысль: `/note <текст>`"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content,
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    entry = f"- **[{ts}]** {text}\n"
    with open(notes_file, "a", encoding="utf-8") as f:
        f.write(entry)

    try:
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(ts, body)")
        conn.execute("INSERT INTO notes_fts(ts, body) VALUES (?, ?)", (ts, text))
        conn.commit()
        conn.close()
    except Exception:
        pass

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=f"✅ Записано в сейф (`memory/NOTES.md` + FTS5): `[{ts}] {text}`",
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_find(ctx: CommandContext) -> OutboundMessage:
    """Zero-token instant search across all workspace files and vault."""
    workspace = ctx.loop.workspace
    query = ctx.args.strip()
    if not query:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content="Usage: `/find <слово или паттерн>` (ищет за 5 мс по всем заметкам, лидам, CVE и ресёрчам)",
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    try:
        proc = await asyncio.create_subprocess_exec(
            "rg", "-i", "-n", "--max-count", "5",
            "--glob", "!*.pyc", "--glob", "!.git/*",
            "--glob", "!node_modules/*", "--glob", "!thegraph-contracts/*",
            query, str(workspace),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        raw = out.decode("utf-8", errors="replace").strip()
        if not raw:
            content = f"🔍 По запросу `{query}` ничего не найдено в воркспейсе."
        else:
            cleaned = raw.replace(str(workspace) + "/", "")
            lines = cleaned.splitlines()[:25]
            content = f"🔍 [ZERO-TOKEN VAULT SEARCH: `{query}`]\n\n" + "\n".join(lines)[:3400]
    except Exception as e:
        content = f"⚠️ Ошибка поиска: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_doctor(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Lab Self-Diagnostic & Auto-Healer."""
    workspace = ctx.loop.workspace
    doc_script = workspace / "skills" / "host-ops" / "scripts" / "lab_doctor.py"
    try:
        proc = await asyncio.create_subprocess_exec(
            "python3", str(doc_script),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
        content = out.decode("utf-8", errors="replace").strip()
    except Exception as e:
        content = f"⚠️ Ошибка диагностики: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_harvest(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Job & Direct Contact Email Harvester with MX validation."""
    workspace = ctx.loop.workspace
    harvester = workspace / "skills" / "bounty-career-hunter" / "scripts" / "email_harvester.py"
    raw = ctx.args.strip()
    if not raw:
        cmd_args = ["python3", str(harvester), "hn", "default"]
    else:
        parts = raw.split(maxsplit=1)
        mode = parts[0].lower()
        if mode in ("hn", "url", "github", "list"):
            cmd_args = ["python3", str(harvester), mode]
            if len(parts) > 1:
                cmd_args.append(parts[1])
        else:
            # If user passed a domain/URL directly, use url mode; otherwise hn query
            if "." in mode and " " not in raw:
                cmd_args = ["python3", str(harvester), "url", raw]
            else:
                cmd_args = ["python3", str(harvester), "hn", raw]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🎯 [ZERO-TOKEN EMAIL HARVESTER]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка парсинга email: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_apply(ctx: CommandContext) -> OutboundMessage:
    """Zero-token Targeted CV Forger & Email Dispatcher."""
    workspace = ctx.loop.workspace
    mailer = workspace / "skills" / "bounty-career-hunter" / "scripts" / "mail_sender.py"
    raw = ctx.args.strip()
    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "📨 **Usage (`/apply` | 0 токенов):**\n"
                "• Отправить таргетированное CV + питч:\n"
                "  `/apply cto@company.io | Senior Security Engineer | CompanyName | Python,Linux,Security`\n"
                "• Предпросмотр без отправки (`dry-run`):\n"
                "  `/apply dry cto@company.io | Senior AI Security Engineer | CompanyName`\n"
                "• Посмотреть список отправленных писем:\n"
                "  `/apply sent`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    if raw.lower() in ("sent", "list", "history"):
        cmd_args = ["python3", str(mailer), "--list-sent"]
    else:
        is_dry = False
        if raw.lower().startswith("dry "):
            is_dry = True
            raw = raw[4:].strip()
        parts = [p.strip() for p in raw.split("|")]
        to_email = parts[0]
        role = parts[1] if len(parts) > 1 and parts[1] else "Senior Security & AI Systems Engineer"
        company = parts[2] if len(parts) > 2 and parts[2] else ""
        keywords = parts[3] if len(parts) > 3 and parts[3] else "Python,Linux,Docker,Security,Autonomous AI"
        cmd_args = [
            "python3", str(mailer),
            "--to", to_email,
            "--role", role,
            "--company", company,
            "--keywords", keywords,
            "--dry-run" if is_dry else "--send",
        ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=35)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"📨 [ZERO-TOKEN CV MAILER]\n\n{text[:3500]}"
    except Exception as e:
        content = f"⚠️ Ошибка отправки CV: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_osint(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Multi-Vector Passive OSINT Investigator (/osint)."""
    ws = _resolve_workspace(ctx)
    recon = ws / "skills" / "osint-investigator" / "scripts" / "osint_recon.py"
    raw = (ctx.args or "").strip()

    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "🕵️‍♀️ **Usage (`/osint` | 0 токенов):**\n"
                "• Авто-определение цели (IP / Домен / Email / Никнейм):\n"
                "  `/osint <target>`\n"
                "• Разведка IP (BGP/ASN, Гео, Shodan InternetDB порты/CVE, rDNS):\n"
                "  `/osint ip 1.1.1.1`\n"
                "• Разведка домена (DNS, SPF/DMARC, crt.sh, Wayback CDX, Shodan):\n"
                "  `/osint domain example.com`\n"
                "• Поиск по никнейму (GitHub + email из коммитов, Keybase, GitLab, Reddit, Crates):\n"
                "  `/osint user torvalds`\n"
                "• Разведка по Email (MX, Gravatar, PGP Keyserver, GitHub, Домен):\n"
                "  `/osint email user@domain.com`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    parts = raw.split(maxsplit=1)
    first = parts[0].lower()
    if first in ("ip", "domain", "user", "email", "auto") and len(parts) > 1:
        mode = first
        target = parts[1].strip()
    else:
        mode = "auto"
        target = raw

    cmd_args = ["python3", str(recon), mode, target]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode("utf-8", errors="replace").strip()
        content = f"🕵️‍♀️ [ZERO-TOKEN OSINT RECON]\n\n{text[:3700]}"
    except Exception as e:
        content = f"⚠️ Ошибка OSINT-разведки: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_kernel(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Fedora 44 Kernel & AKMODs Reboot Readiness Monitor (/kernel)."""
    ws = _resolve_workspace(ctx)
    script = ws / "skills" / "host-ops" / "scripts" / "kernel_watch.py"
    raw = (ctx.args or "").strip().lower()

    cmd_args = ["python3", str(script)]
    if raw in ("test", "notify", "push"):
        cmd_args.append("--test-notify")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3700]
    except Exception as e:
        content = f"⚠️ Ошибка проверки ядра: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_deep(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Deep Research, Contributor Miner & Anti-Bot Crawler (/deep)."""
    ws = _resolve_workspace(ctx)
    crawler = ws / "skills" / "bounty-career-hunter" / "scripts" / "deep_crawler.py"
    raw = (ctx.args or "").strip()

    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "🕸️ **Usage (`/deep` | 0 токенов | Anti-Bot TLS/JA3 + SPA Crawler):**\n"
                "• **Полный Deep Research** (GitHub контрибьюторы + Приватные/Self-Hosted Bug Bounty + Вакансии):\n"
                "  `/deep ebpf rust security`\n"
                "• **Разведка по GitHub-репозиториям и коммитам контрибьюторов** (вытаскивает компании и личные/рабочие email инженеров):\n"
                "  `/deep contributors ebpf security` (или `/deep git rust kernel`)\n"
                "• **Охота за приватными / Self-Hosted Bug Bounty & `security.txt` Hiring**:\n"
                "  `/deep bounty rust`\n"
                "• **Прямые инженерные вакансии с email из HN / порталов**:\n"
                "  `/deep jobs rust ebpf`\n"
                "• **Глубокий обход домена** (`curl_cffi` Chrome TLS/JA3 + `r.jina.ai` SPA + `security.txt` + ATS ссылки):\n"
                "  `/deep crawl isovalent.com`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    parts = raw.split(maxsplit=1)
    first = parts[0].lower()
    mode_map = {
        "auto": "auto",
        "contributors": "contributors",
        "contrib": "contributors",
        "git": "contributors",
        "github": "contributors",
        "bounty": "bounty",
        "bb": "bounty",
        "jobs": "jobs",
        "crawl": "crawl",
        "domain": "crawl",
    }
    if first in mode_map:
        mode = mode_map[first]
        query = parts[1].strip() if len(parts) > 1 else "rust ebpf security"
    else:
        mode = "auto"
        query = raw

    cmd_args = ["python3", str(crawler), mode, query]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=55)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Deep Research / Crawler: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_re(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Reverse Engineering, Unicorn Emulator, Z3 SMT, Compiler & Telemetry Workbench (/re)."""
    ws = _resolve_workspace(ctx)
    wb = ws / "skills" / "elf-reverser" / "scripts" / "re_workbench.py"
    raw = (ctx.args or "").strip()

    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "🦄 **Usage (`/re` | 0 токенов | Keystone + Capstone + Unicorn + Z3 SMT + Clang 22):**\n"
                "• **Ассемблирование x64/ARM64 + проверка Badchars + Rust/C массивы**:\n"
                "  `/re asm x64 xor rdi, rdi; mov eax, 60; syscall`\n"
                "• **Дизассемблирование шеллкода / опкодов (Capstone)**:\n"
                "  `/re disasm x64 4831ffb83c0000000f05`\n"
                "• **Эмуляция процессора (Unicorn x64/ARM64) с трассировкой и дампом регистров**:\n"
                "  `/re emu x64 xor rdi, rdi; mov eax, 0x1337; shl rax, 4; syscall`\n"
                "• **Деобфускация MBA-выражений и решение SMT-ограничений (Z3 BitVec64)**:\n"
                "  `/re mba (x ^ y) + 2 * (x & y)`\n"
                "  `/re smt (x ^ 0xdeadbeef) == 0x1337c0de`\n"
                "• **Компиляция C/C++ в Linux ELF64 или кросс-компиляция в Windows PE64 + триаж**:\n"
                "  `/re compile linux printf(\"hello kernel\\n\");`\n"
                "  `/re compile windows /path/to/loader.c`\n"
                "• **APT Профилирование скользящей энтропии ($W=256\\text{B}$), сжимаемости Колмогорова и прямых `syscall` опкодов**:\n"
                "  `/re profile /bin/ls`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    parts = raw.split(maxsplit=1)
    act = parts[0].lower()
    if act not in ("asm", "disasm", "emu", "smt", "mba", "compile", "profile") or len(parts) < 2:
        act = "emu"
        rest = raw
    else:
        rest = parts[1].strip()

    cmd_args = ["python3", str(wb), act, rest]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка RE Workbench: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_ast(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Custom Tree-Sitter AST Parser & 0-Day Vulnerability Pattern Engine (/ast)."""
    ws = _resolve_workspace(ctx)
    hunter = ws / "skills" / "ast-hunter" / "scripts" / "ast_hunter.py"
    raw = (ctx.args or "").strip()

    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "🌳 **Usage (`/ast` | 0 токенов | Tree-Sitter C/C++/Rust/Python/Go/JS Engine):**\n"
                "• **Поиск структурных 0-Day паттернов по AST (Unchecked Pointer/BPF Map, UAF/Double-Free, Integer Overflow в аллокаторах, Rust `unsafe`)**:\n"
                "  `/ast hunt /path/to/repo_or_file.c`\n"
                "  `/ast hunt void f(int n){ char *p=malloc(n*4); *p=1; free(p); *p=2; }`\n"
                "• **Дамп синтаксического дерева (Concrete Syntax Tree) с байтовыми смещениями и полями**:\n"
                "  `/ast dump int main(){ return 0; }`\n"
                "• **Точечный запрос узлов AST по типам (например, вызовы и бинарные выражения)**:\n"
                "  `/ast query call_expression,binary_expression /path/to/file.c`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    parts = raw.split(maxsplit=1)
    first = parts[0].lower()
    if first in ("hunt", "dump") and len(parts) > 1:
        cmd_args = ["python3", str(hunter), first, parts[1].strip()]
    elif first == "query" and len(parts) > 1:
        qparts = parts[1].strip().split(maxsplit=1)
        if len(qparts) == 2:
            cmd_args = ["python3", str(hunter), "query", qparts[0], qparts[1]]
        else:
            cmd_args = ["python3", str(hunter), "hunt", raw]
    else:
        cmd_args = ["python3", str(hunter), "hunt", raw]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Tree-Sitter AST Engine: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_recon(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token 100% Passive Attack-Surface & Origin-IP Recon (/recon)."""
    ws = _resolve_workspace(ctx)
    script = ws / "skills" / "bounty-recon" / "scripts" / "recon_domain.py"
    raw = (ctx.args or "").strip()

    if not raw:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "🛰️ **Usage (`/recon` | 0 токенов | 100% Passive Attack-Surface & Origin-IP Mapper):**\n"
                "• **Полностью пассивная разведка (0 пакетов к цели)**: `AlienVault OTX Passive DNS` + `HackerTarget` + `crt.sh` + поиск утечек Origin IP в `SPF/TXT` + `Shodan InternetDB` (порты/CVE) + `Wayback Machine CDX`:\n"
                "  `/recon example.com`\n"
                "• **С лёгкой проверкой HTTP-заголовков безопасности и `security.txt`**:\n"
                "  `/recon active example.com`"
            ),
            metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
        )

    parts = raw.split()
    if parts[0].lower() == "active" and len(parts) > 1:
        domain = parts[1].strip()
        cmd_args = ["python3", str(script), domain, "--active-headers"]
    else:
        domain = parts[0].strip()
        cmd_args = ["python3", str(script), domain]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=55)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Passive Recon: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_ebpf(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Linux Kernel, eBPF & Ring-Buffer Process/Network Telemetry (/ebpf or /telemetry)."""
    ws = _resolve_workspace(ctx)
    script = ws / "skills" / "host-ops" / "scripts" / "kernel_telemetry.py"
    raw = (ctx.args or "").strip().lower()

    if raw in ("ringbuf", "ring", "history"):
        mode = "ringbuf"
    elif raw in ("anomalies", "anom", "alerts"):
        mode = "anomalies"
    else:
        mode = "live"

    cmd_args = ["python3", str(script), mode]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Kernel/eBPF Telemetry: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_graph(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token NetworkX Semantic Knowledge Graph over memory/ & research/ (/graph)."""
    ws = _resolve_workspace(ctx)
    script = ws / "skills" / "sci-researcher" / "scripts" / "knowledge_graph.py"
    raw = (ctx.args or "").strip()

    if not raw or raw.lower() == "status":
        cmd_args = ["python3", str(script), "status"]
    else:
        parts = raw.split()
        first = parts[0].lower()
        if first == "path" and len(parts) >= 3:
            cmd_args = ["python3", str(script), "path", parts[1], " ".join(parts[2:])]
        elif first == "query" and len(parts) >= 2:
            cmd_args = ["python3", str(script), "query", " ".join(parts[1:])]
        elif len(parts) == 2 and first not in ("status", "query", "path"):
            # Allow shorthand `/graph uefi lenia` or `/graph ebpf`
            cmd_args = ["python3", str(script), "path", parts[0], parts[1]]
        else:
            cmd_args = ["python3", str(script), "query", raw]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Knowledge Graph: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


async def cmd_evolve(ctx: CommandContext) -> OutboundMessage:
    """Zero-Token Bastion Two-Phase Self-Evolution Manager (/evolve)."""
    ws = _resolve_workspace(ctx)
    mgr = ws / "skills" / "self-modify" / "scripts" / "evolve_manager.py"
    raw = (ctx.args or "").strip()

    if not raw:
        cmd_args = ["python3", str(mgr), "list"]
    else:
        parts = raw.split(maxsplit=1)
        act = parts[0].lower()
        if act in ("audit", "list", "diff", "approve", "reject", "rollback"):
            cmd_args = ["python3", str(mgr), act]
            if len(parts) > 1 and parts[1].strip():
                cmd_args.append(parts[1].strip())
        else:
            cmd_args = ["python3", str(mgr), "diff", raw]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=35)
        text = out.decode("utf-8", errors="replace").strip()
        content = text[:3800]
    except Exception as e:
        content = f"⚠️ Ошибка Bastion Self-Evolution Manager: {e}"

    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**dict(ctx.msg.metadata or {}), "render_as": "text"},
    )


import json as _json_approval
import re as _re_approval
from pathlib import Path as _Path_approval

_REPLY_ATS_ID_RX = _re_approval.compile(
    r"(?:/browse\s+approve\s+|STAGE\s+READY\s*\|\s*|PREVIEW\s*\|\s*)(app_[A-Za-z0-9_-]{4,64})\b",
    _re_approval.IGNORECASE,
)
_REPLY_BOUNTY_ID_RX = _re_approval.compile(
    r"(?:/bounty\s+approve\s+|BOUNTY\s+PATCH\s+READY\s*\|\s*)(cb_[A-Za-z0-9._-]{1,96})\b",
    _re_approval.IGNORECASE,
)
_REPLY_EVOLVE_ID_RX = _re_approval.compile(
    r"(?:/evolve\s+approve\s+|ПРЕДЛОЖЕНИЕ\s*`?)(prop_[A-Za-z0-9_-]{4,64})\b",
    _re_approval.IGNORECASE,
)
_REPLY_SHORT_OK_RX = _re_approval.compile(
    r"^(?:"
    r"подтверждаю|подтвердить|да|ок|ok|окей|го|отправляй|отправь|давай|сдавай|сдай|"
    r"yes|approve|approved|confirm|send|submit|\+|👍|✅|/approve|/ok|/browse\s+approve|/bounty\s+approve|/evolve\s+approve"
    r")[!.\s]*$",
    _re_approval.IGNORECASE,
)
_STANDALONE_APPROVE_RX = _re_approval.compile(
    r"^(?:подтверждаю|подтвердить|отправляй|отправь|сдавай|сдай|approve|confirm)"
    r"(?:\s+(?P<target>отправку|заявку|анкету|вакансию|патч|pr|баунти|апгрейд|эволюцию|всё|все|all|last|"
    r"app_[A-Za-z0-9_-]{4,64}|cb_[A-Za-z0-9._-]{1,96}|prop_[A-Za-z0-9_-]{4,64}))?"
    r"[!.\s]*$",
    _re_approval.IGNORECASE,
)
_APPROVAL_MAX_AGE_S = 7 * 86400


def _is_dead_ats_url(url: str) -> bool:
    low = (url or "").strip().lower()
    return ("?error=true" in low) or ("&error=true" in low) or low.endswith("/404")


def _find_pending_approval_candidates(
    workspace: _Path_approval,
    now_ts: float | None = None,
) -> list[tuple[float, str, str]]:
    """Return pending (timestamp, kind['browse'|'bounty'|'evolve'], item_id) sorted oldest->newest."""
    now = float(now_ts if now_ts is not None else time.time())
    items: list[tuple[float, str, str]] = []

    vault_path = workspace / "memory" / "browser_staged_tokens.json"
    if vault_path.is_file():
        with suppress(Exception):
            vault = _json_approval.loads(vault_path.read_text(encoding="utf-8"))
            if isinstance(vault, dict):
                for aid, meta in vault.items():
                    if not isinstance(meta, dict) or meta.get("submitted"):
                        continue
                    if _is_dead_ats_url(str(meta.get("url") or "")):
                        continue
                    if meta.get("staged_at"):
                        ts = float(meta["staged_at"])
                    elif meta.get("expires_at"):
                        ts = max(0.0, float(meta["expires_at"]) - 1800.0)
                    else:
                        ts = now
                    if (now - ts) <= _APPROVAL_MAX_AGE_S or float(meta.get("expires_at") or 0.0) > now:
                        items.append((ts, "browse", str(aid)))

    bounty_dir = workspace / "income" / "bounty_staged"
    if bounty_dir.is_dir():
        with suppress(Exception):
            for rec_file in bounty_dir.glob("*.json"):
                with suppress(Exception):
                    rec = _json_approval.loads(rec_file.read_text(encoding="utf-8"))
                    if isinstance(rec, dict) and str(rec.get("status") or "") == "PATCH_PACKAGED":
                        bid = str(rec.get("id") or rec_file.stem)
                        ts = float(rec_file.stat().st_mtime)
                        if (now - ts) <= _APPROVAL_MAX_AGE_S:
                            items.append((ts, "bounty", bid))

    evolve_idx = workspace / "proposals" / "index.json"
    if evolve_idx.is_file():
        with suppress(Exception):
            e_list = _json_approval.loads(evolve_idx.read_text(encoding="utf-8"))
            if isinstance(e_list, list):
                fallback_ts = float(evolve_idx.stat().st_mtime)
                for rec in e_list:
                    if isinstance(rec, dict) and str(rec.get("status") or "") == "pending":
                        pid = str(rec.get("id") or "")
                        if pid.startswith("prop_"):
                            ts = float(rec.get("created_ts") or fallback_ts)
                            if (now - ts) <= _APPROVAL_MAX_AGE_S:
                                items.append((ts, "evolve", pid))

    items.sort(key=lambda row: row[0])
    return items


def resolve_natural_approval(
    workspace: _Path_approval,
    raw_text: str,
    *,
    reply_to_text: str = "",
    raw_user_text: str = "",
    last_chat_user_ts: float = 0.0,
    last_assistant_text: str = "",
    now_ts: float | None = None,
) -> tuple[str, str] | None:
    """Resolve swipe-reply or natural-language approval ('подтверждаю') to ('browse'|'bounty'|'evolve', target).

    Strict anti-hijack guarantees:
      1. Swipe-reply on an ATS/Bounty/Evolve card with short affirmative ('подтверждаю', 'да', 'ок', '👍', etc.)
         ALWAYS resolves that exact card ID.
      2. Explicit noun/ID ('подтверждаю анкету', 'подтверждаю патч', 'подтверждаю prop_...', 'отправляй всё')
         ALWAYS resolves that target category/ID.
      3. Bare 'подтверждаю' / 'отправляй' / 'сдавай' resolves ONLY when a pending item exists AND either:
         - the pending item was staged AFTER the user's last regular non-command chat message, OR
         - the last assistant message directly referenced the staged card, OR
         - no regular chat occurred for >= 15 min (and pending item is <= 24h old).
      4. Multi-word conversational text (e.g. 'Да делай подтверждаю') ALWAYS returns None.
    """
    now = float(now_ts if now_ts is not None else time.time())
    inferred_reply = ""
    user_text = (raw_user_text or "").strip()
    raw_clean = (raw_text or "").strip()

    if not user_text:
        if raw_clean.startswith("[Reply to") and "]\n" in raw_clean:
            split_idx = raw_clean.rfind("]\n")
            inferred_reply = raw_clean[: split_idx + 1]
            user_text = raw_clean[split_idx + 2 :].strip()
        else:
            user_text = raw_clean

    reply_ctx = (reply_to_text or inferred_reply or "").strip()

    # Case 1: Swipe-reply directly on a staged ATS, Bounty, or Self-Evolution card
    if reply_ctx and _REPLY_SHORT_OK_RX.fullmatch(user_text):
        m_ats = _REPLY_ATS_ID_RX.search(reply_ctx)
        if m_ats:
            return ("browse", m_ats.group(1))
        m_bty = _REPLY_BOUNTY_ID_RX.search(reply_ctx)
        if m_bty:
            return ("bounty", m_bty.group(1))
        m_evo = _REPLY_EVOLVE_ID_RX.search(reply_ctx)
        if m_evo:
            return ("evolve", m_evo.group(1))

    # Case 2 & 3: Standalone explicit or bare confirmation
    m = _STANDALONE_APPROVE_RX.fullmatch(user_text)
    if not m:
        return None

    tgt = (m.group("target") or "").strip()
    tgt_low = tgt.lower()

    if tgt_low.startswith("app_"):
        return ("browse", tgt)
    if tgt_low.startswith("cb_"):
        return ("bounty", tgt)
    if tgt_low.startswith("prop_"):
        return ("evolve", tgt)

    candidates = _find_pending_approval_candidates(workspace, now_ts=now)
    if not candidates:
        return None

    ats_cands = [c for c in candidates if c[1] == "browse"]
    bty_cands = [c for c in candidates if c[1] == "bounty"]
    evo_cands = [c for c in candidates if c[1] == "evolve"]

    if tgt_low in ("всё", "все", "all"):
        if ats_cands:
            return ("browse", "all")
        if bty_cands:
            return ("bounty", bty_cands[-1][2])
        if evo_cands:
            return ("evolve", evo_cands[-1][2])
        return None
    if tgt_low in ("заявку", "анкету", "вакансию"):
        return ("browse", ats_cands[-1][2]) if ats_cands else None
    if tgt_low in ("патч", "pr", "баунти"):
        return ("bounty", bty_cands[-1][2]) if bty_cands else None
    if tgt_low in ("апгрейд", "эволюцию"):
        return ("evolve", evo_cands[-1][2]) if evo_cands else None

    # Bare "подтверждаю" / "отправляй" / "подтверждаю отправку" / "подтверждаю last" -> anti-hijack guard
    newest_ts, newest_kind, newest_id = candidates[-1]
    asst = last_assistant_text or ""
    assistant_referenced = (
        (newest_id in asst)
        or ("APPLICATION STAGED" in asst)
        or ("PATCH PACKAGED" in asst)
        or ("STAGE READY" in asst)
        or ("BOUNTY PATCH READY" in asst)
        or ("SELF-EVOLUTION" in asst)
    )
    allow_bare = (
        last_chat_user_ts <= 0.0
        or newest_ts >= (last_chat_user_ts - 5.0)
        or assistant_referenced
        or ((now - last_chat_user_ts) >= 900.0 and (now - newest_ts) <= 86400.0)
    )
    if not allow_bare:
        return None
    return (newest_kind, newest_id)


async def execute_approval_target(workspace: _Path_approval, kind: str, target: str) -> str:
    """Execute zero-token ATS, Bounty, or Self-Evolution approval script and return formatted output."""
    if kind == "browse":
        script = workspace / "skills" / "stealth-browser" / "scripts" / "browser_ctl.py"
        timeout_s = 240 if target == "all" else 150
    elif kind == "bounty":
        script = workspace / "skills" / "night-bounty" / "scripts" / "bounty_ctl.py"
        timeout_s = 180
    elif kind == "evolve":
        script = workspace / "skills" / "self-modify" / "scripts" / "evolve_manager.py"
        timeout_s = 60
    else:
        return f"⚠️ Неизвестный тип подтверждения: `{kind}`"

    try:
        proc = await asyncio.create_subprocess_exec(
            "python3",
            str(script),
            "approve",
            target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        return (out.decode("utf-8", errors="replace").strip() or "✅ Выполнено.")[:3900]
    except Exception as exc:
        return f"⚠️ Ошибка при подтверждении `{target}`: {exc}"


async def cmd_approve(ctx: CommandContext) -> OutboundMessage:
    """Zero-token universal approval command (`/approve [id|last|all]`, alias `/ok`)."""
    workspace = ctx.loop.workspace
    raw = (ctx.args or "").strip()
    meta = dict(ctx.msg.metadata or {})
    reply_ctx = str(meta.get("reply_to_text") or "")

    kind: str | None = None
    target: str | None = None

    if not raw or raw.lower() in ("last", "latest"):
        if reply_ctx:
            m_ats = _REPLY_ATS_ID_RX.search(reply_ctx)
            m_bty = _REPLY_BOUNTY_ID_RX.search(reply_ctx)
            m_evo = _REPLY_EVOLVE_ID_RX.search(reply_ctx)
            if m_ats:
                kind, target = "browse", m_ats.group(1)
            elif m_bty:
                kind, target = "bounty", m_bty.group(1)
            elif m_evo:
                kind, target = "evolve", m_evo.group(1)
        if kind is None:
            cands = _find_pending_approval_candidates(workspace)
            if not cands:
                return OutboundMessage(
                    channel=ctx.msg.channel,
                    chat_id=ctx.msg.chat_id,
                    content="📭 Нет ожидающих подтверждения анкет, bounty-патчей или апгрейдов эволюции.",
                    metadata={**meta, "render_as": "text"},
                )
            _, kind, target = cands[-1]
    elif raw.lower() in ("all", "всё", "все"):
        kind, target = "browse", "all"
    elif raw.lower().startswith("app_"):
        kind, target = "browse", raw
    elif raw.lower().startswith("cb_"):
        kind, target = "bounty", raw
    elif raw.lower().startswith("prop_"):
        kind, target = "evolve", raw
    else:
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=(
                "⚡ **Usage (`/approve` | 0 токенов):**\n"
                "• `/approve` или просто слово **«подтверждаю»** — применить самую свежую ожидающую анкету/патч/апгрейд\n"
                "• Свайп-ответ **«подтверждаю» / «да» / «👍»** на карточку — применить именно эту карточку\n"
                "• `/approve app_XXXX` — сдать конкретную ATS-анкету (с авто-восстановлением сессии при 410)\n"
                "• `/approve cb_XXXX` — форкнуть, запушить ветку и открыть PR на GitHub\n"
                "• `/approve prop_XXXX` — применить self-evolution апгрейд (с авто-бэкапом и `AUTO-ROLLBACK`)\n"
                "• `/approve all` — сдать все ожидающие ATS-анкеты по очереди"
            ),
            metadata={**meta, "render_as": "text"},
        )

    assert kind is not None and target is not None
    content = await execute_approval_target(workspace, kind, target)
    return OutboundMessage(
        channel=ctx.msg.channel,
        chat_id=ctx.msg.chat_id,
        content=content,
        metadata={**meta, "render_as": "text"},
    )


def register_builtin_commands(router: CommandRouter) -> None:
    """Register the default set of slash commands."""
    router.priority("/stop", cmd_stop)
    router.priority("/restart", cmd_restart)
    router.priority("/status", cmd_status)
    router.priority("/pulse", cmd_pulse)
    router.priority("/bio", cmd_pulse)
    router.priority("/brief", cmd_brief)
    router.priority("/doctor", cmd_doctor)
    router.priority("/lab", cmd_doctor)
    router.priority("/kernel", cmd_kernel)
    router.priority("/ebpf", cmd_ebpf)
    router.priority("/telemetry", cmd_ebpf)
    router.priority("/graph", cmd_graph)
    router.priority("/evolve", cmd_evolve)
    router.exact("/new", cmd_new)
    router.exact("/compact", cmd_compact)
    router.exact("/status", cmd_status)
    router.exact("/pulse", cmd_pulse)
    router.exact("/bio", cmd_pulse)
    router.exact("/brief", cmd_brief)
    router.exact("/doctor", cmd_doctor)
    router.exact("/lab", cmd_doctor)
    router.exact("/kernel", cmd_kernel)
    router.prefix("/kernel ", cmd_kernel)
    router.exact("/ebpf", cmd_ebpf)
    router.prefix("/ebpf ", cmd_ebpf)
    router.exact("/telemetry", cmd_ebpf)
    router.prefix("/telemetry ", cmd_ebpf)
    router.exact("/graph", cmd_graph)
    router.prefix("/graph ", cmd_graph)
    async def cmd_shannon(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Shannon Autonomous AI Pentester x Gemini 4 controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "shannon-pentest" / "scripts" / "shannon_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка управления Shannon: {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content,
        )

    async def cmd_browse(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Aegis-Browser Sandboxed Anti-Detect Career & ATS controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "stealth-browser" / "scripts" / "browser_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка управления Aegis-Browser: {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_bounty(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Night Harvester Dual Bounty controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "night-bounty" / "scripts" / "bounty_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка управления Night Harvester (/bounty): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_insight(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Synapse Cognitive & Serendipity controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "synapse-insight" / "scripts" / "insight_engine.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка управления Synapse Insight (/insight): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_worker(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Fedora 44 Bounty-Builder Sandbox Bridge controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "bounty-worker" / "scripts" / "worker_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=200)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка моста Bounty-Builder-Sandbox (/worker): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_proxy(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Aegis Passive HTTP Inspector & Authorized ScopeGuard controller."""
        import shlex
        workspace = ctx.loop.workspace
        ctl_script = workspace / "skills" / "web-inspector" / "scripts" / "inspector_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ctl_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Aegis Passive Inspector (/proxy): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_remember(ctx: CommandContext) -> OutboundMessage:
        """Zero-token pinned operator directive manager (survives all model switches & compactions)."""
        from nanobot.agent.working_memory import (
            add_directive,
            load_working_memory,
            remove_directive,
        )

        workspace = ctx.loop.workspace
        raw = ctx.args.strip()
        lowered = raw.lower()
        if not raw or lowered in ("list", "show", "ls"):
            data = load_working_memory(workspace)
            items = data.get("directives") or []
            lines = [f"📌 **[PINNED OPERATOR DIRECTIVES ({len(items)}) — ВСЕ МОДЕЛИ & ПОСЛЕ КОМПАКТА]**"]
            for idx, d in enumerate(items, 1):
                src = d.get("source", "?")
                lines.append(f"{idx}. {d.get('text', '')} _({src})_")
            lines.append("\n💡 Добавить: `/remember <правило>` | Удалить: `/remember del <номер>`")
            return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content="\n".join(lines)[:3900])

        if lowered.startswith(("del ", "rm ", "remove ")):
            target = raw.split(None, 1)[1].strip()
            ok, msg = remove_directive(workspace, target)
            out = f"🗑️ Удалена директива: `{msg}`" if ok else f"⚠️ {msg}"
            return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=out)

        ok, msg = add_directive(workspace, raw, source="operator_cmd")
        out = f"📌 Закреплено навсегда для ВСЕХ моделей: `{msg}`" if ok else f"⚠️ {msg}"
        return OutboundMessage(channel=ctx.msg.channel, chat_id=ctx.msg.chat_id, content=out)

    async def cmd_purple(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Purple-APT Triad (Red/Audit SAST + Contest/KEV Intel + Sigma/YARA/Suricata/eBPF Forge)."""
        import shlex
        workspace = ctx.loop.workspace
        ops_script = workspace / "skills" / "purple-apt" / "scripts" / "purple_ops.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(ops_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=150)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Purple-APT Triad (/purple): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_contests(ctx: CommandContext) -> OutboundMessage:
        """Shortcut alias for `/purple contests`."""
        ctx.args = ("contests " + ctx.args.strip()).strip()
        return await cmd_purple(ctx)

    async def cmd_kev(ctx: CommandContext) -> OutboundMessage:
        """Shortcut alias for `/purple kev`."""
        ctx.args = ("kev " + ctx.args.strip()).strip()
        return await cmd_purple(ctx)

    async def cmd_gh(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Smart Git & Code-Bounty Intelligence + Real-Time GitHub Inbox (`/gh`)."""
        import shlex
        workspace = ctx.loop.workspace
        gh_script = workspace / "skills" / "night-bounty" / "scripts" / "gh_smart_bounty.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["inbox"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(gh_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Smart GitHub Engine (/gh): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_legal(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Elite Slovak & EU Legal Counsel lookup & Anti-Slop gate (`/legal`, `/law`)."""
        import shlex
        workspace = ctx.loop.workspace
        legal_script = workspace / "skills" / "sk-legal-counsel" / "scripts" / "sk_law_research.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["catalog"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(legal_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Slovak Legal Counsel (/legal): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_dedup(ctx: CommandContext) -> OutboundMessage:
        """Zero-token 3-Layer Deduplication, Hippocampal Dream Consolidation, RPC Replay & Affect PID Telemetry (`/dedup`)."""
        workspace = ctx.loop.workspace
        scripts_dir = workspace / "skills" / "synapse-insight" / "scripts"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["stats"]
            head = argv[0].lower()
            if head in ("dream", "consolidate"):
                script = scripts_dir / "dream_consolidator.py"
                sub_argv = ["status"] if head == "dream" and len(argv) == 1 else ["consolidate", *argv[1:]]
            elif head in ("pid", "replay", "serendipity-feedback"):
                script = scripts_dir / "rpc_replay_and_pid.py"
                sub_argv = argv
            else:
                script = scripts_dir / "dedup_engine.py"
                sub_argv = argv
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(script),
                *sub_argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Dedup & Dream Engine (/dedup): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_segfault(ctx: CommandContext) -> OutboundMessage:
        """Zero-token opt-in worker-isolated Segfault SSH & Loopback SOCKS5 Bridge (`/segfault`)."""
        workspace = ctx.loop.workspace
        sf_script = workspace / "skills" / "segfault-bridge" / "scripts" / "segfault_ctl.py"
        raw = ctx.args.strip()
        try:
            argv = shlex.split(raw) if raw else ["status"]
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(sf_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Segfault Bridge (/segfault): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    async def cmd_roi(ctx: CommandContext) -> OutboundMessage:
        """Zero-token Unit-Economics & Revenue Pipeline Ledger (`/roi`)."""
        workspace = ctx.loop.workspace
        roi_script = workspace / "skills" / "night-bounty" / "scripts" / "revenue_ledger.py"
        raw = ctx.args.strip()
        try:
            parts = shlex.split(raw) if raw else []
            if not parts:
                argv = ["report", "--days", "30"]
            elif parts[0].isdigit():
                argv = ["report", "--days", parts[0]]
            else:
                argv = parts
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(roi_script),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
            content = out.decode("utf-8", errors="replace").strip() or "✅ Выполнено."
        except Exception as e:
            content = f"⚠️ Ошибка Revenue Ledger (/roi): {e}"
        return OutboundMessage(
            channel=ctx.msg.channel,
            chat_id=ctx.msg.chat_id,
            content=content[:3900],
        )

    router.exact("/key", cmd_key)
    router.prefix("/key ", cmd_key)
    router.exact("/approve", cmd_approve)
    router.prefix("/approve ", cmd_approve)
    router.exact("/ok", cmd_approve)
    router.prefix("/ok ", cmd_approve)
    router.exact("/remember", cmd_remember)
    router.prefix("/remember ", cmd_remember)
    router.exact("/directives", cmd_remember)
    router.prefix("/directives ", cmd_remember)
    router.exact("/evolve", cmd_evolve)
    router.prefix("/evolve ", cmd_evolve)
    router.exact("/shannon", cmd_shannon)
    router.prefix("/shannon ", cmd_shannon)
    router.exact("/browse", cmd_browse)
    router.prefix("/browse ", cmd_browse)
    router.exact("/proxy", cmd_proxy)
    router.prefix("/proxy ", cmd_proxy)
    router.exact("/inspect", cmd_proxy)
    router.prefix("/inspect ", cmd_proxy)
    router.exact("/bounty", cmd_bounty)
    router.prefix("/bounty ", cmd_bounty)
    router.exact("/roi", cmd_roi)
    router.prefix("/roi ", cmd_roi)
    router.exact("/gh", cmd_gh)
    router.prefix("/gh ", cmd_gh)
    router.exact("/legal", cmd_legal)
    router.prefix("/legal ", cmd_legal)
    router.exact("/law", cmd_legal)
    router.prefix("/law ", cmd_legal)
    router.exact("/dedup", cmd_dedup)
    router.prefix("/dedup ", cmd_dedup)
    router.exact("/purple", cmd_purple)
    router.prefix("/purple ", cmd_purple)
    router.exact("/contests", cmd_contests)
    router.prefix("/contests ", cmd_contests)
    router.exact("/kev", cmd_kev)
    router.prefix("/kev ", cmd_kev)
    router.exact("/worker", cmd_worker)
    router.prefix("/worker ", cmd_worker)
    router.exact("/segfault", cmd_segfault)
    router.prefix("/segfault ", cmd_segfault)
    router.exact("/insight", cmd_insight)
    router.prefix("/insight ", cmd_insight)
    router.exact("/deep", cmd_deep)
    router.prefix("/deep ", cmd_deep)
    router.exact("/re", cmd_re)
    router.prefix("/re ", cmd_re)
    router.exact("/ast", cmd_ast)
    router.prefix("/ast ", cmd_ast)
    router.exact("/recon", cmd_recon)
    router.prefix("/recon ", cmd_recon)
    router.exact("/harvest", cmd_harvest)
    router.prefix("/harvest ", cmd_harvest)
    router.exact("/apply", cmd_apply)
    router.prefix("/apply ", cmd_apply)
    router.exact("/osint", cmd_osint)
    router.prefix("/osint ", cmd_osint)
    router.exact("/leads", cmd_leads)
    router.prefix("/leads ", cmd_leads)
    router.exact("/research", cmd_research)
    router.prefix("/research ", cmd_research)
    router.exact("/cv", cmd_cv)
    router.prefix("/cv ", cmd_cv)
    router.exact("/audit", cmd_audit)
    router.prefix("/audit ", cmd_audit)
    router.exact("/elf", cmd_elf)
    router.prefix("/elf ", cmd_elf)
    router.exact("/ids", cmd_ids)
    router.prefix("/ids ", cmd_ids)
    router.exact("/root", cmd_root)
    router.prefix("/root ", cmd_root)
    router.exact("/net", cmd_net)
    router.prefix("/net ", cmd_net)
    router.exact("/note", cmd_note)
    router.prefix("/note ", cmd_note)
    router.exact("/find", cmd_find)
    router.prefix("/find ", cmd_find)
    router.exact("/shot", cmd_shot)
    router.exact("/model", cmd_model)
    router.prefix("/model ", cmd_model)
    router.exact("/deep_research", cmd_deep_research)
    router.prefix("/deep_research ", cmd_deep_research)
    router.exact("/history", cmd_history)
    router.prefix("/history ", cmd_history)
    router.exact("/goal", cmd_goal)
    router.prefix("/goal ", cmd_goal)
    router.exact("/trigger", cmd_trigger)
    router.prefix("/trigger ", cmd_trigger)
    router.exact("/dream", cmd_dream)
    router.exact("/dream-log", cmd_dream_log)
    router.prefix("/dream-log ", cmd_dream_log)
    router.exact("/dream-restore", cmd_dream_restore)
    router.prefix("/dream-restore ", cmd_dream_restore)
    router.exact("/dream-prompt", cmd_dream_prompt)
    router.prefix("/dream-prompt ", cmd_dream_prompt)
    router.exact("/evaluator-prompt", cmd_evaluator_prompt)
    router.prefix("/evaluator-prompt ", cmd_evaluator_prompt)
    router.exact("/skill", cmd_skill)
    router.exact("/help", cmd_help)
    router.exact("/pairing", cmd_pairing)
    router.prefix("/pairing ", cmd_pairing)
    router.exact(USER_SHELL_COMMAND, cmd_user_shell)
    router.prefix(f"{USER_SHELL_COMMAND} ", cmd_user_shell)
