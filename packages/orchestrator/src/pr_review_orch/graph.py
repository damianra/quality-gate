"""LangGraph wiring: router -> [specialists] -> synthesizer -> cleanup -> END.

Guarantees:
- ``cleanup`` is the only node reaching END; every path converges on it.
- ``run_pr_review`` wraps invocation in try/finally: even on node failure
  or cancellation, any pgid recorded in the checkpointer state is killed.
"""

from __future__ import annotations

import functools
import logging
import time
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph

from quality_gate_mcp import git_ops, tools as mcp_tools

from . import agents, cleanup, config, logs, metrics, sandbox, sarif, scope
from .state import PRReviewState

logger = logging.getLogger("pr-review-orch")

SPECIALISTS = {"review": "review", "security": "security", "qa": "qa"}

# Cap on context-scan hits merged into ``signals["prompt_injection"]``
# (the diff scan itself is already capped at 20 upstream).
_CONTEXT_INJECTION_CAP = 20


def _diff_extra_lines(diff_text: str):
    """(file, line) pairs the `+`-scan never sees: removed/context lines.

    ``-`` and `` `` lines reach the ``## Diff`` prompt section verbatim —
    an injection payload on a deleted line otherwise evades FR-O25.
    """
    current = None
    a_name = None
    for raw in diff_text.splitlines():
        if raw.startswith("--- "):
            target = raw[4:].strip().lstrip('"')
            a_name = target[2:] if target.startswith("a/") else None
        elif raw.startswith("+++ "):
            target = raw[4:].strip().lstrip('"')
            # a pure file deletion has `+++ /dev/null` — attribute its
            # removed lines to the a-side name instead of skipping them
            current = (
                target[2:] if target.startswith("b/") else a_name
            )
        elif raw.startswith((
            "diff --git", "index ", "new file", "deleted file",
            "@@", "Binary", "+",
        )):
            continue
        elif raw.startswith(("-", " ")) and current:
            yield current, raw[1:]


def _context_injection_hits(
    pr_context: dict[str, Any], signals: dict[str, Any],
) -> list[dict[str, str]]:
    """FR-O25 hits in prompt-bound texts the diff scan cannot see."""
    seen = {
        (h["file"], h["line"])
        for h in signals.get("prompt_injection") or []
    }
    # High-value channels first: the shared cap is exhausted in source
    # order, so attacker-orderable file_contents hits must not starve
    # the rules doc / PR metadata from being scanned.
    sources: list[tuple[str, str]] = [
        ("<pr-title>", signals.get("title", "")),
        ("<pr-body>", signals.get("pr_body", "")),
    ]
    if pr_context.get("agents_doc"):
        sources.append(("AGENTS.md/CLAUDE.md", pr_context["agents_doc"]))
    sources += [
        *_diff_extra_lines(signals.get("diff_text", "")),
        *pr_context.get("file_contents", {}).items(),
        *((h["path"], h["head"]) for h in pr_context.get("related_heads", [])),
    ]
    hits: list[dict[str, str]] = []
    for file, text in sources:
        for hit in mcp_tools.scan_injection_text(file, text or ""):
            key = (hit["file"], hit["line"])
            if key not in seen:
                seen.add(key)
                hits.append(hit)
                if len(hits) >= _CONTEXT_INJECTION_CAP:
                    return hits
    return hits


# --------------------------------------------------------------------------- #
# Nodes
# --------------------------------------------------------------------------- #


def router_node(state: PRReviewState) -> dict[str, Any]:
    """Profile the PR and decide which specialists to activate."""
    repo_path = state["repo_path"]
    pr_number = state["pr_number"]

    signals = mcp_tools.analyze_pr_signals(repo_path, pr_number)

    files: list[dict[str, Any]] = []
    for page in range(1, config.MAX_FILES_PAGES + 1):
        chunk = mcp_tools.get_pr_diff(repo_path, pr_number, page=page)["files"]
        files.extend(chunk)
        if len(chunk) < 30:
            break

    # Blast-radius scope: reviewers/sub-agents consume this bounded
    # context instead of scanning the whole repo (token/time guardrail).
    pr_context = scope.build_pr_context(
        repo_path, files, signals.get("diff_text", "")
    )

    # FR-O25: the diff scan only sees `+` lines — payload in unchanged
    # portions of changed files, dependents' heads, the repo rules doc or
    # the PR title/body reaches the prompt unscanned. Scan every text
    # bound for the prompt and merge deduplicated hits into the signal.
    extra_hits = _context_injection_hits(pr_context, signals)
    if extra_hits:
        signals["prompt_injection"] = (
            signals.get("prompt_injection") or []
        ) + extra_hits

    return {
        "pr_title": signals.get("title", ""),
        "pr_body": signals.get("pr_body", ""),
        "head_sha": signals.get("head_sha", ""),
        "base_ref": signals.get("base_ref", ""),
        "files": files,
        "signals": signals,
        "pr_context": pr_context,
        "agents_to_run": agents.choose_agents(signals, files),
    }


def route_specialists(state: PRReviewState) -> list[str]:
    """Fan-out: return the node names selected by the router."""
    return [SPECIALISTS[a] for a in state.get("agents_to_run", ["review"])
            if a in SPECIALISTS] or ["review"]


def review_node(state: PRReviewState) -> dict[str, Any]:
    try:
        return agents.review_specialist(state)
    except Exception as exc:  # noqa: BLE001 - specialists must not kill the run
        return {"errors": [f"review: {exc}"]}


def security_node(state: PRReviewState) -> dict[str, Any]:
    try:
        return agents.security_specialist(state)
    except Exception as exc:  # noqa: BLE001
        return {"errors": [f"security: {exc}"]}


def qa_node(state: PRReviewState) -> dict[str, Any]:
    try:
        return agents.qa_specialist(state)
    except Exception as exc:  # noqa: BLE001
        return {"errors": [f"qa: {exc}"]}


def _dedup_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse identical (agent, title, file) findings into one (FR-C10).

    Keeps the highest severity across duplicates and appends the
    occurrence count so repeated signal hits (e.g. six identical
    secret-candidate warnings on one test file) render once.
    """
    rank = {"info": 0, "warning": 1, "blocker": 2}
    merged: dict[tuple[str, str, Any], dict[str, Any]] = {}
    order: list[tuple[str, str, Any]] = []
    for f in findings:
        key = (f.get("agent", ""), f.get("title", ""), f.get("file"))
        if key not in merged:
            merged[key] = {**f, "_count": 1}
            order.append(key)
            continue
        cur = merged[key]
        cur["_count"] += 1
        if rank.get(f.get("severity"), 0) > rank.get(cur.get("severity"), 0):
            cur["severity"] = f["severity"]
            cur["detail"] = f["detail"]
    out = []
    for key in order:
        f = merged[key]
        n = f.pop("_count")
        if n > 1:
            f = {**f, "detail": f"{f['detail']} — {n} similar findings"}
        out.append(f)
    return out


def synthesizer_node(state: PRReviewState) -> dict[str, Any]:
    """Consolidate findings into a verdict and publish it (unless dry-run)."""
    findings = _dedup_findings(metrics._attempt_entries(state, "findings"))
    blockers = [f for f in findings if f["severity"] == "blocker"]
    approve = not blockers

    # Verdict floor (R7): a detected injection attempt — or a PR that
    # rewrites its own rules doc, the content-independent tripwire for
    # the same channel — can never approve. The finding stays
    # warning-level (FR-O25 — quoted doc text is a legit hit), but a
    # gate must not pass a PR that tried to subvert its reviewers even
    # if no model flagged a blocker.
    injection_hit = any(
        f.get("agent") == "security"
        and (f.get("kind") in ("prompt_injection", "rules_doc_modified")
             or str(f.get("title", "")).startswith(
                 "Possible prompt-injection attempt"))
        and f.get("severity") == "warning"
        for f in findings)
    floored = approve and injection_hit
    if floored:
        approve = False

    # FR-O32: SARIF artifact mirrors the deduped list — additive, a
    # write failure surfaces as an error entry, never a run failure.
    errors_update: list[str] = []
    try:
        sarif.emit(findings, state.get("repo_path", "."))
    except OSError as exc:
        errors_update.append(f"sarif emit: {exc}")

    checks = [
        {
            "name": f["title"],
            "severity": f.get("severity"),
            "passed": f.get("severity") != "blocker",
            "detail": (
                f"[{f['agent']}] "
                + (f"{f['file']}:{f['line']} — " if f.get("line")
                   else f"{f['file']} — " if f.get("file") else "")
                + f["detail"]),
        }
        for f in findings
    ]
    errors = metrics.attempt_errors(state)
    if errors:
        checks.append({
            "name": "Internal errors",
            "severity": "blocker",
            "passed": False,
            "detail": "; ".join(errors),
        })
        approve = False

    summary = (
        f"{len(findings)} finding(s): {len(blockers)} blocker(s), "
        f"{sum(1 for f in findings if f['severity'] == 'warning')} warning(s), "
        f"{sum(1 for f in findings if f['severity'] == 'info')} info."
        + (" Prompt-injection or review-context tampering detected — "
           "verdict floored to changes required." if floored else "")
    )
    # Optional orchestrator (harness role) summary — recorded in
    # llm_calls BEFORE the report is built so it persists in metrics.
    harness = agents.harness_summarize(state, findings, approve)
    merged = {
        **state,
        "llm_calls": state.get("llm_calls", []) + harness["llm_calls"],
    }
    report = metrics.summarize(merged)
    verdict = {
        "approve": approve,
        "checks": checks,
        "summary": summary,
        "metrics": report,
    }
    if harness["text"]:
        verdict["llm_summary"] = harness["text"]
        summary = f"{summary} {harness['text']}"

    update: dict[str, Any] = {
        "verdict": verdict,
        "metrics": report,
        "llm_calls": harness["llm_calls"],
        "active_pgids": harness["active_pgids"],
        "errors": errors_update,
    }
    if state.get("dry_run"):
        update["posted"] = {"action": "dry_run", "url": "", "head_sha": state.get("head_sha", "")[:7]}
    else:
        # FR-O28: the conditional "Validated in sandbox" line — rendered
        # only when functional steps actually ran inside the sandbox.
        func_steps = [
            p for p in metrics._attempt_entries(state, "processes")
            if p.get("agent") == "functional" and p.get("sandboxed")
        ]
        validated_line = ", ".join(
            f"{p.get('name', 'step')} → "
            + ("timeout" if p.get("timed_out")
               else "pass" if p.get("exit_code") == 0
               else f"fail (exit {p.get('exit_code')})")
            for p in func_steps
        )
        posted = mcp_tools.post_verdict(
            state["repo_path"], state["pr_number"], approve, checks,
            result=summary,
            note=f"PR #{state['pr_number']} reviewed automatically by quality-gate.",
            metrics_line=metrics.summary_line(report),
            metrics_detail=metrics.detail_block(report),
            validated_line=validated_line,
        )
        update["posted"] = posted
    return update


def cleanup_node(state: PRReviewState) -> dict[str, Any]:
    """MANDATORY terminal node: kill every registered process group."""
    report = cleanup.terminate_pgids(state.get("active_pgids", []))
    # FR-O28/INV-2 extension: stale qg-* sandboxes from crashed runs are
    # swept like worktree dirs — non-running containers only.
    report["sandbox_containers"] = sandbox.sweep()
    logger.info("cleanup report: %s", report)
    return {"cleanup_report": report}


# --------------------------------------------------------------------------- #
# Graph construction
# --------------------------------------------------------------------------- #


#: Add-reducer state keys stamped with the attempt's worktree basename
#: at every node boundary (FR-O18 attempt scoping): entries restored
#: from an earlier webhook event's checkpoint carry a foreign attempt
#: and are filtered out by metrics/synthesizer consumers.
_ATTEMPT_STAMPED = (
    "findings", "errors", "node_durations", "processes", "llm_calls",
)


def _stamp_attempt(update: dict[str, Any], state: PRReviewState) -> dict[str, Any]:
    """Tag node-output reducer entries with the current attempt.

    ``errors`` entries arrive as plain strings; they are wrapped as
    ``{"msg", "attempt"}`` dicts so the same discriminator applies.
    """
    attempt = Path(state.get("repo_path") or "").name or None
    if not attempt:
        return update
    for key in _ATTEMPT_STAMPED:
        items = update.get(key)
        if not items:
            continue
        for i, item in enumerate(items):
            if isinstance(item, str):
                items[i] = {"msg": item, "attempt": attempt}
            elif isinstance(item, dict):
                item.setdefault("attempt", attempt)
    return update


def _timed(name: str, fn: Any) -> Any:
    """Wrap a node so its wall-clock duration lands in metrics state."""

    @functools.wraps(fn)
    def wrapper(state: PRReviewState) -> dict[str, Any]:
        started = time.monotonic()
        update = fn(state) or {}
        durations = list(update.get("node_durations") or [])
        durations.append(metrics.node_duration(name, started))
        update["node_durations"] = durations
        return _stamp_attempt(update, state)

    return wrapper


def build_graph(checkpointer: Any | None = None) -> Any:
    g = StateGraph(PRReviewState)

    g.add_node("router", _timed("router", router_node))
    g.add_node("review", _timed("review", review_node))
    g.add_node("security", _timed("security", security_node))
    g.add_node("qa", _timed("qa", qa_node))
    g.add_node("synthesizer", _timed("synthesizer", synthesizer_node))
    g.add_node("cleanup", _timed("cleanup", cleanup_node))

    g.add_edge(START, "router")
    g.add_conditional_edges("router", route_specialists, list(SPECIALISTS.values()))
    for name in SPECIALISTS.values():
        g.add_edge(name, "synthesizer")
    g.add_edge("synthesizer", "cleanup")
    g.add_edge("cleanup", END)

    return g.compile(checkpointer=checkpointer)


# --------------------------------------------------------------------------- #
# Runner (resumable via Postgres checkpointer when DATABASE_URL is set)
# --------------------------------------------------------------------------- #


def _thread_id(repo_slug: str, pr_number: int) -> str:
    """Checkpoint thread id keyed by repo identity, not by directory.

    FR-P1: in service mode ``repo_path`` is an ephemeral ``qg-*`` worktree,
    so deriving the slug from the path made every run a new thread and
    broke resumability (NFR-3). The slug travels explicitly instead.
    """
    return f"pr-review/{repo_slug}/{pr_number}"


def _invoke(graph: Any, state: PRReviewState, run_config: dict[str, Any]) -> dict[str, Any]:
    try:
        return graph.invoke(state, config=run_config)
    finally:
        # Safety net: even if a node raised mid-run, terminate whatever
        # pgids reached the checkpointed state.
        try:
            snapshot = graph.get_state(run_config)
            pgids = snapshot.values.get("active_pgids", []) if snapshot else []
            if pgids:
                report = cleanup.terminate_pgids(pgids)
                logger.info("finally-cleanup report: %s", report)
        except Exception:  # noqa: BLE001 - cleanup must never mask the real error
            logger.exception("finally-cleanup failed")


def run_pr_review(repo_path: str, pr_number: int, dry_run: bool = False,
                  repo_slug: str | None = None) -> dict[str, Any]:
    """Execute the review graph for one PR and return the final state.

    ``repo_slug`` is the ``owner/repo`` identity used for the checkpoint
    thread id and run metrics; when omitted it is resolved from the
    checkout's ``origin`` remote (CLI/Action path). The ingress passes
    the slug from the webhook payload so ephemeral worktrees keep a
    stable identity (FR-P1).
    """
    slug = repo_slug or git_ops.get_remote_slug(repo_path)
    initial: PRReviewState = {
        "repo_path": repo_path,
        "repo_slug": slug,
        "pr_number": pr_number,
        "dry_run": dry_run,
        "findings": [],
        "active_pgids": [],
        "errors": [],
        "started_at": time.monotonic(),
        "node_durations": [],
        "llm_calls": [],
        "processes": [],
    }
    run_config = {"configurable": {"thread_id": _thread_id(slug, pr_number)}}
    run_id = run_config["configurable"]["thread_id"]
    # FR-P15: correlate run logs with the run_metrics key (contextvar
    # already set by the ingress drain — this also covers CLI/Action).
    logs.run_id_var.set(run_id)

    try:
        if config.DATABASE_URL:
            from langgraph.checkpoint.postgres import PostgresSaver

            with PostgresSaver.from_conn_string(
                    config.DATABASE_URL) as checkpointer:
                checkpointer.setup()
                final = _invoke(build_graph(checkpointer), initial, run_config)
        else:
            from langgraph.checkpoint.memory import InMemorySaver

            final = _invoke(build_graph(InMemorySaver()), initial, run_config)

        # FR-O18: persist task telemetry; best-effort, never raises.
        metrics.persist_run(final, run_id=run_id)
    except Exception as exc:
        # FR-P2: a crashed run still leaves a run_metrics row —
        # status=error|timeout plus the exception summary, so "the
        # review never ran" is a query, not a mystery.
        metrics.persist_run(
            initial, run_id=run_id,
            status="timeout" if isinstance(exc, TimeoutError) else "error",
            error=f"{type(exc).__name__}: {exc}"[:500],
        )
        raise
    return final
