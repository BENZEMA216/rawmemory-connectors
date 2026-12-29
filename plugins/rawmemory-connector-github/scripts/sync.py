#!/usr/bin/env python3
"""GitHub developer activity connector via official local `gh` CLI (`dev.github`).

Upgraded for v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`):
  - Emits deterministic `provenance.content_hash` (including state, work_lifecycle,
    draft/prerelease flags & labels) so PR/Issue/CI/Release transitions update cleanly
    in place on re-sync.
  - Covers full GitHub delivery lifecycle:
      * Pull Requests (authored & reviewed, open/draft -> merged/closed)
      * Issues (ticketed -> closed)
      * Recent Commits (durable history, never consumes live_state slots)
      * Workflow / CI Runs (in_progress -> tested / blocked / canceled)
      * GitHub Releases (draft / prerelease -> released)
      * Starred Repos (low-signal passive bookmark history)
  - Emits normalized cross-source anchors (`repo:<owner/repo>`, `issue:<KEY-NUM>`,
    `branch:<repo>@<branch>`, `commit:<sha>`, `release:<repo>@<tag>`).
"""

from __future__ import annotations

import json
import random
import re
import shutil
import sys
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    read_state,
    MAX_CONFIG_BYTES,
    fully_acknowledged,
    is_low_signal_empty,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-github"
SOURCE_NS = "dev.github"
DEFAULT_PRIVACY = "shareable"
TTL_24H_MS = 24 * 3600 * 1000
TTL_72H_MS = 72 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
GH_TRANSIENT_RETRIES = 1
GH_RETRY_BACKOFF_S = 0.4
GH_SEARCH_MAX_CONCURRENCY = 1
GH_SECONDARY_RATE_LIMIT_BACKOFF_S = 1.0
GH_SECONDARY_RATE_LIMIT_JITTER_S = 0.5
_FEED_KEYS = frozenset({"prs", "reviewed_prs", "issues", "commits", "repo_commits", "stars", "workflow_runs", "releases"})
CLOSED_STATES = frozenset({"closed", "merged"})
_GH_AUTH_ERROR_MARKERS = (
    "gh auth login",
    "http 401",
    "bad credentials",
    "not logged",
    "authentication required",
    "requires authentication",
)
_GH_PERMANENT_HTTP_MARKERS = (
    "http 400",
    "http 404",
    "http 405",
    "http 410",
    "http 422",
)
_GH_CLI_USAGE_MARKERS = (
    "unknown flag",
    "unknown command",
    "unknown shorthand flag",
    "accepts ",
)
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ISSUE_KEY_RE = re.compile(r"\b([A-Z]{2,8}-\d{1,6})\b")
_BRANCH_ISSUE_RE = re.compile(r"(?:^|[/_\-\s])([a-zA-Z]{2,8}-\d{1,6})(?:$|[/_\-\s])")
_NON_ISSUE_BRANCH_PREFIXES = frozenset(
    {
        "UTF", "HTTP", "HTTPS", "NODE", "SHA", "MD", "RC", "BETA", "ALPHA",
        "PHASE", "STEP", "PR", "PY", "ISO", "RFC", "API", "UI", "UX", "CI",
        "CD", "OS", "DB", "SQL", "CSS", "HTML", "JSON", "YAML", "XML", "TLS",
        "SSL", "SSH", "TCP", "UDP", "DNS", "IP", "IPV", "MAC", "IOS", "ARM",
    }
)


def parse_project_map(raw: Any) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            ks = str(k or "").strip().lower()
            vs = str(v or "").strip()
            if ks and vs:
                mapping[ks] = vs
        return mapping
    for entry in parse_csv_list(raw):
        if "=" in entry:
            k, v = entry.split("=", 1)
            ks = k.strip().lower()
            vs = v.strip()
            if ks and vs:
                mapping[ks] = vs
    return mapping


def _resolve_project_hint(project_map: Optional[Dict[str, str]], repo: str) -> Optional[str]:
    clean = str(repo or "").strip()
    if not clean:
        return None
    pmap = project_map or {}
    low = clean.lower()
    if low in pmap:
        return pmap[low]
    if "/" in low:
        short = low.split("/")[-1]
        if short in pmap:
            return pmap[short]
    return clean


def _repo_name(item: Dict[str, Any], fallback: str = "") -> str:
    repo = item.get("repository")
    if isinstance(repo, dict):
        name = str(
            repo.get("nameWithOwner")
            or repo.get("fullName")
            or repo.get("full_name")
            or repo.get("name")
            or ""
        ).strip()
        if name:
            return name
    return str(
        item.get("repository_name")
        or item.get("full_name")
        or item.get("fullName")
        or fallback
        or ""
    ).strip()


def _repo_anchors(repo: str) -> List[str]:
    clean = repo.strip().removesuffix(".git")
    if not clean:
        return []
    anchors = [f"repo:{clean.lower()}"]
    if clean != clean.lower():
        anchors.append(f"repo:{clean}")
    return anchors


def _extract_issue_anchors(*texts: str, branch: str = "") -> List[str]:
    found: List[str] = []
    seen = set()
    for text in texts:
        if not text:
            continue
        for match in _ISSUE_KEY_RE.finditer(text):
            key = f"issue:{match.group(1).upper()}"
            if key not in seen:
                seen.add(key)
                found.append(key)
    if branch:
        for match in _BRANCH_ISSUE_RE.finditer(branch):
            raw_key = match.group(1).upper()
            if raw_key.split("-", 1)[0] in _NON_ISSUE_BRANCH_PREFIXES:
                continue
            key = f"issue:{raw_key}"
            if key not in seen:
                seen.add(key)
                found.append(key)
    return found[:12]


def _label_names(item: Dict[str, Any]) -> List[str]:
    labels = item.get("labels") or []
    out: List[str] = []
    if isinstance(labels, list):
        for lb in labels:
            if isinstance(lb, dict) and lb.get("name"):
                out.append(str(lb["name"]))
            elif isinstance(lb, str) and lb.strip():
                out.append(lb.strip())
    return out


def _work_item_valid_until(state: str, t_start: int, item: Dict[str, Any], now: int) -> int:
    """Open work items remain live for 14d; closed/merged expire immediately from live_state."""
    if state in CLOSED_STATES:
        closed_raw = item.get("closedAt") or item.get("mergedAt") or item.get("updatedAt") or item.get("createdAt")
        closed_ms = parse_iso_to_ms(closed_raw, now)
        return min(closed_ms, now - 1000)
    # Rolling freshness is metadata. It must not alter the content fingerprint.
    return max(t_start, now) + TTL_14D_MS


def _work_time(rt: PluginRuntime, item: Dict[str, Any], sid: str, now: int) -> int:
    return (
        parse_iso_to_ms(item.get("updatedAt") or item.get("updated_at"), 0)
        or parse_iso_to_ms(item.get("publishedAt") or item.get("published_at"), 0)
        or parse_iso_to_ms(item.get("createdAt") or item.get("created_at"), 0)
        or rt.first_seen_ms(sid, now)
    )


def build_pr_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    role: str = "authored",
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it)
        num = it.get("number")
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        state = str(it.get("state") or "open").strip().lower()
        is_draft = bool(it.get("isDraft") or it.get("draft"))
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        sid = f"gh:pr:{repo}#{num}" if repo and num is not None else f"gh:pr:{sha256_text(url or title)[:24]}"
        t_start = _work_time(rt, it, sid, now)
        labels = sorted(set(_label_names(it)))
        item_role = str(it.get("role") or role).strip().lower() or "authored"
        if state == "merged":
            work_lifecycle = "merged"
            pr_phase = "merged"
        elif state == "closed":
            work_lifecycle = "closed"
            pr_phase = "closed"
        else:
            work_lifecycle = "in_progress"
            pr_phase = "draft" if is_draft else "ready_for_review"
        phase_label = f"{state}/draft" if (state == "open" and is_draft) else state
        text = f"[{repo} #{num} · {phase_label} · {work_lifecycle}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
        signal_hint = "high" if item_role in {"authored", "reviewed", "review_requested"} else "normal"
        tags = [
            "github",
            "pr",
            state,
            *([item_role] if item_role != "authored" else []),
            *(["draft"] if is_draft and state == "open" else []),
            *labels,
        ]
        anchors = [*_repo_anchors(repo), *_extract_issue_anchors(title, body)]
        ctx: Dict[str, Any] = {
            "repo": repo,
            "number": num,
            "state": state,
            "work_lifecycle": work_lifecycle,
            "pr_phase": pr_phase,
            "is_draft": is_draft,
            "role": item_role,
            "url": url,
        }
        if it.get("closedAt"):
            ctx["closed_at"] = str(it["closedAt"])
        if it.get("mergedAt"):
            ctx["merged_at"] = str(it["mergedAt"])
        proj_hint = _resolve_project_hint(project_map, repo)
        out.append(
            rt.make_event(
                kind="pull_request",
                t_start=t_start,
                source_id=sid,
                title=f"PR #{num}: {title}" if num is not None else title,
                text=text,
                project=proj_hint or "github",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=tags,
                context=ctx,
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "state": state,
                    "labels": labels,
                    "role": item_role,
                    "is_draft": is_draft,
                    "work_lifecycle": work_lifecycle,
                },
            )
        )
    return out


def build_issue_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it)
        num = it.get("number")
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        state = str(it.get("state") or "open").strip().lower()
        work_lifecycle = "closed" if state in CLOSED_STATES else "ticketed"
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        sid = f"gh:issue:{repo}#{num}" if repo and num is not None else f"gh:issue:{sha256_text(url or title)[:24]}"
        t_start = _work_time(rt, it, sid, now)
        labels = sorted(set(_label_names(it)))
        text = f"[{repo} #{num} · {state} · {work_lifecycle}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
        signal_hint = "high" if state == "open" else "normal"
        anchors = [*_repo_anchors(repo), *_extract_issue_anchors(title, body)]
        proj_hint = _resolve_project_hint(project_map, repo)
        out.append(
            rt.make_event(
                kind="issue",
                t_start=t_start,
                source_id=sid,
                title=f"Issue #{num}: {title}" if num is not None else title,
                text=text,
                project=proj_hint or "github",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["github", "issue", state, *labels],
                context={
                    "repo": repo,
                    "number": num,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={"state": state, "labels": labels, "work_lifecycle": work_lifecycle},
            )
        )
    return out


def build_discussion_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it)
        num = it.get("number")
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        raw_state = str(it.get("state") or "").strip().lower()
        is_closed = bool(it.get("closed")) or raw_state in CLOSED_STATES
        state = "closed" if is_closed else "open"
        work_lifecycle = "closed" if is_closed else "requested"
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        cat = it.get("category")
        category = str((cat.get("name") if isinstance(cat, dict) else cat) or "").strip()
        sid = (
            f"gh:discussion:{repo}#{num}"
            if repo and num is not None
            else f"gh:discussion:{sha256_text(url or title)[:24]}"
        )
        t_start = _work_time(rt, it, sid, now)
        labels = sorted(set(_label_names(it)))
        text = f"[{repo} discussion #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
        anchors = [*_repo_anchors(repo), *_extract_issue_anchors(title, body)]
        out.append(
            rt.make_event(
                kind="discussion",
                t_start=t_start,
                source_id=sid,
                title=f"Discussion #{num}: {title}" if num is not None else title,
                text=text,
                project=repo or "github",
                project_hint=repo or None,
                signal_hint="high",
                valid_until=valid_until,
                tags=["github", "discussion", state, *([category] if category else []), *labels],
                context={
                    "repo": repo,
                    "number": num,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "category": category,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "state": state,
                    "category": category,
                    "labels": labels,
                    "work_lifecycle": work_lifecycle,
                },
            )
        )
    return out


def build_commit_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it)
        sha = str(it.get("sha") or it.get("oid") or "").strip()
        commit_obj = it.get("commit") if isinstance(it.get("commit"), dict) else {}
        message = str(commit_obj.get("message") or it.get("message") or "").strip()
        if not sha or not message:
            continue
        lines = message.splitlines()
        subject = lines[0].strip()
        body_tail = "\n".join(lines[1:]).strip()
        short_sha = sha[:12].lower()
        url = str(it.get("url") or it.get("html_url") or (f"https://github.com/{repo}/commit/{sha}" if repo else "")).strip()
        committer_obj = commit_obj.get("committer") if isinstance(commit_obj.get("committer"), dict) else {}
        author_obj = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
        author_login = it["author"].get("login") if isinstance(it.get("author"), dict) else None
        author_name = str(
            author_login or author_obj.get("name") or committer_obj.get("name") or "owner"
        ).strip() or "owner"
        sid = f"gh:commit:{repo}:{short_sha}" if repo else f"gh:commit:{short_sha}"
        t_start = (
            parse_iso_to_ms(committer_obj.get("date") or author_obj.get("date") or it.get("committedDate"), 0)
            or rt.first_seen_ms(sid, now)
        )
        is_merge = subject.lower().startswith(("merge pull request", "merge branch"))
        # GitHub Commit Search indexes commits on a repository's default branch (already landed/merged),
        # so they are historical delivery records and must not inflate active `in_progress` counts.
        work_lifecycle = "merged"
        low_subj = subject.lower()
        signal_hint = (
            "high"
            if is_merge or low_subj.startswith(("feat", "fix", "release", "chore(release)"))
            else "normal"
        )
        text = f"[{repo} commit {short_sha} · {work_lifecycle}] {subject}" + (f"\n\n{body_tail}" if body_tail else "")
        if is_low_signal_empty(subject, text):
            continue
        anchors = [
            *_repo_anchors(repo),
            f"commit:{short_sha}",
            *_extract_issue_anchors(subject, body_tail),
        ]
        proj_hint = _resolve_project_hint(project_map, repo)
        out.append(
            rt.make_event(
                kind="commit",
                t_start=t_start,
                source_id=sid,
                title=f"Commit {short_sha[:7]}: {subject}",
                text=text,
                actor=author_name,
                project=proj_hint or "github",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                tags=["github", "commit", work_lifecycle],
                context={
                    "repo": repo,
                    "sha": sha,
                    "commit_sha": sha,
                    "short_sha": short_sha,
                    "work_lifecycle": work_lifecycle,
                    "is_merge": is_merge,
                    "default_branch_commit": True,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={"sha": short_sha, "work_lifecycle": work_lifecycle},
            )
        )
    return out


def build_workflow_run_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    repo_override: str = "",
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it, fallback=repo_override)
        run_id = it.get("id") if it.get("id") is not None else it.get("databaseId")
        wf_name = str(it.get("name") or it.get("workflowName") or "Workflow").strip()
        display_title = str(it.get("display_title") or it.get("displayTitle") or wf_name).strip()
        if run_id is None and not display_title:
            continue
        raw_status = str(it.get("status") or "completed").strip().lower()
        conclusion = str(it.get("conclusion") or "").strip().lower()
        branch = str(it.get("head_branch") or it.get("headBranch") or "").strip()
        head_sha = str(it.get("head_sha") or it.get("headSha") or "").strip()
        short_sha = head_sha[:12].lower() if head_sha else ""
        run_num = it.get("run_number") if it.get("run_number") is not None else it.get("number")
        event_name = str(it.get("event") or "").strip()
        raw_actor = it.get("triggering_actor") or it.get("actor")
        actor_login = ""
        actor_type = ""
        if isinstance(raw_actor, dict):
            actor_login = str(raw_actor.get("login") or raw_actor.get("name") or "").strip()
            actor_type = str(raw_actor.get("type") or "").strip().lower()
        elif isinstance(raw_actor, str):
            actor_login = raw_actor.strip()
        is_scheduled = event_name.lower() == "schedule"
        actor_low = actor_login.lower()
        is_bot = (
            actor_type == "bot"
            or actor_low.endswith("[bot]")
            or actor_low in {"github-actions", "dependabot", "renovate", "mergify", "codecov", "snyk-bot"}
        )
        if is_scheduled:
            actor_name = actor_login if is_bot else "github-actions[bot]"
        elif is_bot:
            actor_name = actor_login or "github-actions[bot]"
        elif actor_login:
            actor_name = actor_login
        else:
            actor_name = "unknown"
        is_automated = is_bot or is_scheduled
        url = str(it.get("html_url") or it.get("url") or "").strip()
        sid = (
            f"gh:workflow_run:{repo}#{run_id}"
            if repo and run_id is not None
            else f"gh:workflow_run:{sha256_text(url or display_title)[:24]}"
        )
        t_start = _work_time(rt, it, sid, now)

        if raw_status != "completed":
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_24H_MS
            signal_hint = "low" if is_automated else "normal"
        elif conclusion == "success":
            state = "passed"
            work_lifecycle = "tested"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low" if is_automated else "normal"
        elif conclusion in {"failure", "timed_out", "startup_failure", "action_required"}:
            state = "failed"
            work_lifecycle = "blocked"
            # Point-in-time completed failures expire naturally 72h after the run, never renewing forever.
            valid_until = t_start + TTL_72H_MS
            signal_hint = "low" if is_automated else "high"
        else:
            state = "cancelled" if conclusion == "cancelled" else (conclusion or "skipped")
            work_lifecycle = "canceled"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low"

        status_detail = conclusion if raw_status == "completed" and conclusion else raw_status
        run_label = f" #{run_num}" if run_num is not None else ""
        title = f"CI {wf_name}{run_label} ({status_detail}): {display_title}"
        parts = [f"[{repo} CI · {status_detail} · {work_lifecycle}] {wf_name}{run_label}: {display_title}"]
        meta_bits = []
        if branch:
            meta_bits.append(f"branch={branch}")
        if short_sha:
            meta_bits.append(f"commit={short_sha[:7]}")
        if event_name:
            meta_bits.append(f"trigger={event_name}")
        if meta_bits:
            parts.append(" · ".join(meta_bits))
        text = "\n".join(parts)

        anchors = [*_repo_anchors(repo), *_extract_issue_anchors(display_title, branch=branch)]
        if branch:
            anchors.append(f"branch:{repo.lower()}@{branch}" if repo else f"branch:{branch}")
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        proj_hint = _resolve_project_hint(project_map, repo)
        out.append(
            rt.make_event(
                kind="workflow_run",
                t_start=t_start,
                source_id=sid,
                title=title,
                text=text,
                actor=actor_name,
                project=proj_hint or "github",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["github", "ci", state, work_lifecycle, *([event_name] if event_name else [])],
                context={
                    "repo": repo,
                    "run_id": run_id,
                    "run_number": run_num,
                    "workflow_name": wf_name,
                    "status": raw_status,
                    "conclusion": conclusion or None,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "head_branch": branch,
                    "head_sha": head_sha,
                    "event": event_name,
                    "actor": actor_name,
                    "is_automated": is_automated,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "status": raw_status,
                    "conclusion": conclusion,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "head_sha": short_sha,
                    "head_branch": branch,
                    "is_automated": is_automated,
                    "signal_hint": signal_hint,
                },
            )
        )
    return out


def build_release_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    repo_override: str = "",
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    for it in items:
        repo = _repo_name(it, fallback=repo_override)
        tag = str(it.get("tag_name") or it.get("tagName") or "").strip()
        rel_name = str(it.get("name") or tag).strip()
        if not tag and not rel_name:
            continue
        is_draft = bool(it.get("draft") or it.get("isDraft"))
        is_prerelease = bool(it.get("prerelease") or it.get("isPrerelease"))
        body = str(it.get("body") or "").strip()
        target_commitish = str(it.get("target_commitish") or "").strip()
        url = str(it.get("html_url") or it.get("url") or "").strip()
        assets = it.get("assets") if isinstance(it.get("assets"), list) else []
        assets_count = len(assets)
        rel_id = it.get("id")
        if repo and rel_id is not None:
            # Stable numeric GitHub release ID survives untagged draft -> tagged prerelease -> published transitions.
            sid = f"gh:release:{repo}#{rel_id}"
        elif repo:
            sid = f"gh:release:{repo}@{tag or sha256_text(rel_name)[:12]}"
        else:
            sid = f"gh:release:{rel_id or tag or sha256_text(url or rel_name)[:24]}"
        t_start = (
            parse_iso_to_ms(it.get("published_at") or it.get("publishedAt"), 0)
            or parse_iso_to_ms(it.get("updated_at") or it.get("updatedAt"), 0)
            or parse_iso_to_ms(it.get("created_at") or it.get("createdAt"), 0)
            or rt.first_seen_ms(sid, now)
        )

        if is_draft:
            state = "draft"
            work_lifecycle = "submitted_review"
            valid_until = max(t_start, now) + TTL_14D_MS
        elif is_prerelease:
            state = "prerelease"
            work_lifecycle = "submitted_review"
            valid_until = max(t_start, now) + TTL_14D_MS
        else:
            state = "released"
            work_lifecycle = "released"
            valid_until = min(t_start, now - 1000)

        header = f"[{repo} release {tag or rel_name} · {state} · {work_lifecycle}] {rel_name}"
        meta = []
        if target_commitish:
            meta.append(f"target={target_commitish}")
        if assets_count:
            meta.append(f"assets={assets_count}")
        text = header + (f"\n{' · '.join(meta)}" if meta else "") + (f"\n\n{body}" if body else "")

        anchors = [*_repo_anchors(repo), *_extract_issue_anchors(rel_name, body)]
        if tag:
            anchors.append(f"release:{repo.lower()}@{tag}" if repo else f"release:{tag}")

        proj_hint = _resolve_project_hint(project_map, repo)
        out.append(
            rt.make_event(
                kind="release",
                t_start=t_start,
                source_id=sid,
                title=f"Release {tag or rel_name}: {rel_name}" if tag and rel_name != tag else f"Release {rel_name}",
                text=text,
                project=proj_hint or "github",
                project_hint=proj_hint,
                signal_hint="high",
                valid_until=valid_until,
                tags=[
                    "github",
                    "release",
                    state,
                    work_lifecycle,
                ],
                context={
                    "repo": repo,
                    "tag_name": tag,
                    "release_tag": tag,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "is_draft": is_draft,
                    "is_prerelease": is_prerelease,
                    "target_commitish": target_commitish,
                    "assets_count": assets_count,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "tag_name": tag,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "is_draft": is_draft,
                    "is_prerelease": is_prerelease,
                    "assets_count": assets_count,
                },
            )
        )
    return out


def build_star_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    now_override: Optional[int] = None,
    first_seen: Optional[Dict[str, int]] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    seen = first_seen if first_seen is not None else {}
    for item in items:
        it = item.get("repo") if isinstance(item.get("repo"), dict) else item
        full_name = str(it.get("full_name") or "").strip()
        if not full_name:
            continue
        desc = str(it.get("description") or "").strip()
        lang = str(it.get("language") or "").strip()
        url = str(it.get("html_url") or f"https://github.com/{full_name}").strip()
        topics = sorted({str(t).strip() for t in (it.get("topics") or []) if str(t).strip()})[:10]
        # A repository push or edit is not a new bookmark by its reader.
        key = sha256_text(full_name.casefold())
        stamped = parse_iso_to_ms(item.get("starred_at"), 0)
        t_start = stamped if stamped > 0 else seen.setdefault(key, now)
        seen[key] = t_start
        tags = ["github", "star", *([lang] if lang else []), *topics]
        text = f"{full_name}" + (f" ({lang})" if lang else "") + (f"\n\n{desc}" if desc else "")
        out.append(
            rt.make_event(
                kind="star",
                t_start=t_start,
                source_id=f"gh:star:{full_name}",
                title=f"Star: {full_name}",
                text=text,
                project=full_name,
                project_hint=full_name,
                signal_hint="low",
                tags=tags,
                context={
                    "repo": full_name,
                    "language": lang,
                    "url": url,
                    "time_basis": "starred_at" if stamped > 0 else "first_seen",
                },
                anchors=_repo_anchors(full_name),
                locator=url,
                content_hash_extra={"language": lang, "topics": topics, "signal_hint": "low"},
            )
        )
    return out


def _classify_gh_error(rc: int, err: str) -> Tuple[str, bool]:
    """Classify a non-zero `gh` invocation into `(error_code, retryable)`.

    Never retries auth (`401`/`403`/rc=4), rate-limit (`429`), missing/broken CLI
    (`127`/`126`/usage errors), permanent 4xx errors, or full subprocess timeouts (`124`).
    Retries transient subprocess/network/5xx blips once.
    """
    error = (err or "").lower()
    if rc == 127 or "command not found" in error:
        return "cli_missing", False
    if rc == 126:
        return "unavailable", False
    if rc == 124:
        return "timeout", False
    if "secondary rate limit" in error or "abuse detection" in error:
        return "rate_limited", True
    if "rate limit" in error or "http 429" in error:
        return "rate_limited", False
    if rc == 4 or any(s in error for s in _GH_AUTH_ERROR_MARKERS):
        return "auth_required", False
    if "http 403" in error:
        return "permission_denied", False
    if (
        rc in (2, 65)
        or any(s in error for s in _GH_PERMANENT_HTTP_MARKERS)
        or any(s in error for s in _GH_CLI_USAGE_MARKERS)
    ):
        return "unavailable", False
    return "unavailable", True


def _gh_json(
    args: List[str],
    timeout_s: float = 15.0,
    *,
    executor: Any = None,
    semaphore: Optional[threading.Semaphore] = None,
    list_key: Optional[str] = None,
    max_retries: Optional[int] = None,
    retry_backoff_s: Optional[float] = None,
) -> Any:
    """Submit in a stable order. Return only rows or a fixed error code, never CLI output."""
    if executor is not None:
        return executor.submit(
            _gh_json,
            args,
            timeout_s,
            semaphore=semaphore,
            list_key=list_key,
            max_retries=max_retries,
            retry_backoff_s=retry_backoff_s,
        )
    retries = GH_TRANSIENT_RETRIES if max_retries is None else max(0, int(max_retries))
    backoff = GH_RETRY_BACKOFF_S if retry_backoff_s is None else max(0.0, float(retry_backoff_s))
    for attempt in range(retries + 1):
        if semaphore is not None:
            with semaphore:
                rc, out, err = run_cmd_safe(["gh", *args], timeout_s=timeout_s)
        else:
            rc, out, err = run_cmd_safe(["gh", *args], timeout_s=timeout_s)
        if rc != 0:
            code, retryable = _classify_gh_error(rc, err)
            if retryable and attempt < retries:
                if code == "rate_limited":
                    wait_s = max(0.0, float(GH_SECONDARY_RATE_LIMIT_BACKOFF_S)) + random.uniform(
                        0.0, max(0.0, float(GH_SECONDARY_RATE_LIMIT_JITTER_S))
                    )
                    if wait_s > 0:
                        time.sleep(wait_s)
                elif backoff > 0:
                    time.sleep(backoff)
                continue
            return code
        try:
            parsed = json.loads(out)
            rows = parsed.get(list_key) if (list_key and isinstance(parsed, dict)) else parsed
            if isinstance(rows, list) and all(isinstance(r, dict) for r in rows):
                return rows
        except ValueError:
            pass
        return "invalid_response"
    return "unavailable"


def _repo_slug(value: Any) -> str:
    clean = value.strip().removesuffix(".git") if isinstance(value, str) else ""
    if not _REPO_SLUG_RE.fullmatch(clean) or any(part in (".", "..") for part in clean.split("/")):
        return ""
    return clean


def _select_target_repos(
    configured: Sequence[str],
    discovered_from_events: Sequence[str],
    pushed_repos: Sequence[Dict[str, Any]],
    max_repos: int,
) -> List[str]:
    out: List[str] = []
    seen = set()

    def _add(raw: str) -> None:
        clean = _repo_slug(raw)
        low = clean.lower()
        if not clean or low in seen:
            return
        seen.add(low)
        out.append(clean)

    if configured:
        for repo in configured:
            _add(repo)
            if len(out) >= max_repos:
                return out
        return out

    for repo in discovered_from_events:
        _add(repo)
        if len(out) >= max_repos:
            return out
    for item in pushed_repos:
        if isinstance(item, dict):
            _add(str(item.get("full_name") or item.get("nameWithOwner") or ""))
            if len(out) >= max_repos:
                return out
    return out


def _check_account(rt: PluginRuntime, expected: Any) -> bool:
    """Optional account pin. Never report or checkpoint CLI output or account IDs."""
    if expected == "":
        return True
    reason = "invalid_account_setting"
    if isinstance(expected, str) and re.fullmatch(r"[1-9][0-9]{0,19}", expected.strip()):
        rc, out, err = run_cmd_safe(["gh", "api", "user", "--jq", ".id"], timeout_s=8.0)
        if rc:
            reason, _ = _classify_gh_error(rc, err)
        elif out.strip() == expected.strip():
            return True
        else:
            reason = "account_mismatch" if re.fullmatch(r"[1-9][0-9]{0,19}", out.strip()) else "invalid_response"
    rt.emit_summary(
        status="auth_required" if reason in {"account_mismatch", "auth_required"} else "degraded",
        ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
        notes=["github_" + reason],
    )
    return False


COMMIT_PAGE_SIZE = 100
COMMIT_WINDOW_MS = 30 * 86400000


def _account_digest(rt: PluginRuntime) -> str:
    rt.ensure_active()
    rc, raw, _ = run_cmd_safe(["gh", "api", "user", "--jq", ".id"], timeout_s=8)
    return sha256_text(raw.strip()) if rc == 0 and re.fullmatch(r"[1-9][0-9]{0,19}", raw.strip()) else ""


def _personal_window(cursor, account, now):
    """Resume only an acknowledged personal search window for this CLI identity."""
    if not isinstance(cursor, dict) or set(cursor) != {"account", "floor", "since", "until", "head", "fresh"}:
        return False
    if not account or cursor["account"] != account or type(cursor["fresh"]) is not bool:
        return False
    if any(type(cursor[k]) is not int or not 0 < cursor[k] <= now for k in ("floor", "since", "until", "head")):
        return False
    return cursor["floor"] <= cursor["since"] <= cursor["until"] <= cursor["head"]


def _personal_advance(cursor, account, started, dates, limit, retry):
    """Use inclusive seconds. Never skip unseen commits sharing a page boundary."""
    if cursor and cursor["fresh"]:
        return dict(cursor, fresh=False)
    if retry:
        if len(dates) < limit:
            return dict(cursor, since=cursor["head"], until=cursor["head"])
        # A full second cannot be split using search alone. Keep the gap
        # open and interleave fresh samples so new work is never starved.
        return dict(cursor, since=min(dates[-1], cursor["until"] - 1), fresh=True)
    if not dates:
        return cursor
    if not cursor:
        return dict(account=account, floor=started, since=started, until=started, head=started, fresh=False)
    head = max(cursor["head"], max(dates))
    if len(dates) == limit and min(dates) >= cursor["since"] and head > cursor["since"]:
        return dict(cursor, until=head, head=head)
    return dict(cursor, since=head, until=head, head=head)


def _commit_page(rt, repo, previous, project_map):
    """Read one page from a fixed default-branch snapshot. Never follow response links."""
    rt.ensure_active()
    now = now_ms()
    base = f"repos/{repo}/commits"
    page = previous.get("page", 1)
    if type(page) is not int or not 1 <= page <= 1000000:
        return [], None, "invalid_cursor"
    if page == 1:
        # Resolve the head separately. Resuming by page against a moving branch
        # would shift offsets and miss commits on a force push.
        rc, raw, err = run_cmd_safe(["gh", "api", base + "?per_page=1", "--jq", ".[0].sha"], timeout_s=8)
        if rc:
            return [], None, _classify_gh_error(rc, err)[0]
        head, since = raw.strip(), now - COMMIT_WINDOW_MS
        if not re.fullmatch(r"[0-9a-f]{40}", head):
            return [], None, "invalid_response"
        if previous.get("complete") == sha256_text(head):
            return [], previous, ""
    else:
        head, since = previous.get("head"), previous.get("since")
        if (not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head)
                or type(since) is not int or not 0 < since < now):
            return [], None, "invalid_cursor"
        # A stalled run must not grant access to an arbitrarily old history.
        if since < now - COMMIT_WINDOW_MS - 86400000:
            return _commit_page(rt, repo, {}, project_map)
    start = datetime.fromtimestamp(since / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rt.ensure_active()
    rows = _gh_json(["api", f"{base}?sha={head}&since={start}&per_page={COMMIT_PAGE_SIZE}&page={page}"])
    if not isinstance(rows, list):
        return [], None, rows
    if len(rows) > COMMIT_PAGE_SIZE:
        return [], None, "invalid_response"
    seen = set()
    scoped = []
    for row in rows:
        sha = row.get("sha")
        commit = row.get("commit")
        if (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha) or sha in seen
                or not isinstance(commit, dict) or not isinstance(commit.get("message"), str)
                or not isinstance(commit.get("committer"), dict)):
            return [], None, "invalid_response"
        uri = f"https://api.github.com/{base}/{sha}"
        if not isinstance(row.get("url"), str) or row["url"].casefold() != uri.casefold():
            return [], None, "repo_mismatch"
        actual = row["url"].split("/")[4:6]
        timestamp = parse_iso_to_ms(commit["committer"].get("date"), 0)
        if timestamp <= 0:
            return [], None, "invalid_response"
        seen.add(sha)
        if not now - COMMIT_WINDOW_MS <= timestamp <= now:
            continue
        canonical = "/".join(actual)
        scoped.append({
            "sha": sha, "repository": {"full_name": canonical},
            "commit": commit, "author": row.get("author"),
            "url": f"https://github.com/{canonical}/commit/{sha}",
        })
    items = build_commit_events(rt, scoped, project_map=project_map)
    if len(items) != len(scoped):
        return [], None, "incomplete_rows"
    if len(rows) == COMMIT_PAGE_SIZE:
        fingerprint = sha256_text("".join(sorted(seen)))
        if previous.get("fingerprint") == fingerprint:
            return [], None, "repeated_page"
        cursor = {"head": head, "since": since, "page": page + 1, "fingerprint": fingerprint}
    else:
        cursor = {"complete": sha256_text(head)}
    return items, cursor, ""



class SelectedRuntime(PluginRuntime):
    """Keep the independent SDK's privacy handling and recheck scope during this run."""
    _selection = None

    def load_config(self, defaults):
        self._selection = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
        config = super().load_config(defaults)
        self.ensure_active()
        return config

    def ensure_active(self):
        super().ensure_active()
        if self._selection is not None:
            if self._selection != read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES):
                raise RuntimeError("Connector selection changed")
            state = read_state(self.data_dir / "plugins" / "plugins_state.json")
            if state and state.get("enabled", {}).get(self.plugin_id) is not True:
                raise RuntimeError("Connector disabled")


def main() -> int:
    rt = SelectedRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "expected_user_id": "",
            "sync_prs": True,
            "sync_issues": True,
            "sync_commits": True,
            "sync_workflows": True,
            "sync_releases": True,
            "sync_stars": True,
            "repos": [],
            "project_map": [],
            "max_repos": "8",
            "limit_per_kind": "30",
        }
    )
    pmap = parse_project_map(cfg.get("project_map"))

    events: List[Dict[str, Any]] = []
    notes: List[str] = []

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "github_sample.json").read_text(encoding="utf-8"))
        events.extend(build_pr_events(rt, sample.get("prs") or [], role="authored", project_map=pmap))
        events.extend(build_pr_events(rt, sample.get("reviewed_prs") or [], role="reviewed", project_map=pmap))
        events.extend(build_issue_events(rt, sample.get("issues") or [], project_map=pmap))
        events.extend(build_discussion_events(rt, sample.get("discussions") or []))
        events.extend(build_commit_events(rt, sample.get("commits") or [], project_map=pmap))
        events.extend(build_workflow_run_events(rt, sample.get("workflow_runs") or [], project_map=pmap))
        events.extend(build_release_events(rt, sample.get("releases") or [], project_map=pmap))
        fixture_time = int((rt.fixture_dir / "github_sample.json").stat().st_mtime * 1000)
        events.extend(build_star_events(rt, sample.get("stars") or [], now_override=fixture_time))
        ingest = rt.post_events(events[: rt.rate_cap])
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("gh"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未检测到 gh CLI；请安装并执行 `gh auth login` 后重试。"],
        )
        return 0

    try:
        limit = max(1, min(100, int(str(cfg.get("limit_per_kind") or "30").strip())))
    except ValueError:
        limit = 30
    try:
        max_repos = max(1, min(25, int(str(cfg.get("max_repos") or "8").strip())))
    except ValueError:
        max_repos = 8

    configured_repos = parse_csv_list(cfg.get("repos"))
    selected = cfg.get("commit_repos", [])
    if not isinstance(selected, list) or len(selected) > 8 or any(
        not isinstance(r, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*", r)
        or r.casefold().endswith(".git") for r in selected
    ):
        rt.emit_summary(status="degraded", notes=["github_invalid_commit_repos"])
        return 0
    commit_repos = list(dict.fromkeys(repo.casefold() for repo in selected))
    want_workflows = cfg.get("sync_workflows") is True
    want_releases = cfg.get("sync_releases") is True
    raw_repos = cfg.get("repos")
    if (want_workflows or want_releases) and (
        not isinstance(raw_repos, (str, list))
        or (isinstance(raw_repos, list) and any(not isinstance(r, str) or not r.strip() for r in raw_repos))
        or (isinstance(raw_repos, str) and raw_repos.strip() and not configured_repos)
    ):
        # An unreadable selection must never fall through to account-wide discovery.
        rt.emit_summary(status="degraded", notes=["github_invalid_repos"])
        return 0

    checkpoint = rt.load_checkpoint()
    known_stars = checkpoint.get("star_times")
    star_times = (
        {k: v for k, v in known_stars.items() if type(v) is int and v > 0}
        if isinstance(known_stars, dict)
        else {}
    )
    prev_feed_sync = checkpoint.get("feed_sync_ms")
    feed_sync_ms: Dict[str, int] = (
        {
            k: v
            for k, v in prev_feed_sync.items()
            if isinstance(k, str) and k in _FEED_KEYS and type(v) is int and v > 0
        }
        if isinstance(prev_feed_sync, dict)
        else {}
    )
    healthy_feeds: Set[str] = set()
    failed_feeds: Set[str] = set()
    counts = {
        "prs": 0,
        "reviewed_prs": 0,
        "issues": 0,
        "commits": 0,
        "workflow_runs": 0,
        "releases": 0,
        "stars": 0,
    }

    limits: List[str] = []
    queries: Dict[str, List[str]] = {}
    pr_options = [
        "@me",
        "--sort",
        "updated",
        "--limit",
        str(limit),
        "--json",
        "number,title,body,state,isDraft,url,updatedAt,createdAt,closedAt,repository,labels",
    ]
    issue_options = [
        "@me",
        "--sort",
        "updated",
        "--limit",
        str(limit),
        "--json",
        "number,title,body,state,url,updatedAt,createdAt,closedAt,repository,labels",
    ]
    if cfg.get("sync_prs") is True:
        queries["prs"] = ["search", "prs", "--author", *pr_options]
        queries["reviewed_prs"] = ["search", "prs", "--reviewed-by", *pr_options]
    if cfg.get("sync_issues") is True:
        queries["issues"] = ["search", "issues", "--author", *issue_options]
    if cfg.get("sync_commits") is True:
        queries["commits"] = [
            "search",
            "commits",
            "--author",
            "@me",
            "--sort",
            "committer-date",
            "--limit",
            str(limit),
            "--json",
            "sha,url,commit,repository,author,committer",
        ]
    if cfg.get("sync_stars") is True:
        queries["stars"] = [
            "api",
            f"user/starred?per_page={limit}&sort=created&direction=desc",
            "-H",
            "Accept: application/vnd.github.star+json",
        ]
    if (want_workflows or want_releases) and not configured_repos:
        queries["active_repos"] = [
            "api",
            f"user/repos?per_page={max_repos}&sort=pushed&direction=desc&affiliation=owner,collaborator,organization_member",
        ]

    if not queries and not (want_workflows or want_releases or commit_repos):
        rt.emit_summary(
            status="not_configured",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["github_no_feeds_selected"],
        )
        return 0

    expected = cfg.get("expected_user_id")
    if not _check_account(rt, expected):
        return 0
    started = now_ms() // 1000
    personal = "commits" in queries
    account = _account_digest(rt) if commit_repos or personal else ""
    cursor = checkpoint.get("personal_search") if personal else None
    if personal and "personal_search" in checkpoint and not _personal_window(cursor, account, started):
        rt.emit_summary(status="auth_required", notes=["github_verify_personal_scope"])
        return 0
    retry = bool(cursor and cursor["until"] > cursor["since"] and not cursor["fresh"])
    if retry:
        bounds = [datetime.fromtimestamp(cursor[k], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                  for k in ("since", "until")]
        queries["commits"].extend(["--order", "asc", "committer-date:" + "..".join(bounds)])
    personal_dates, personal_ids = [], set()
    personal_valid = True
    if commit_repos and (not account or checkpoint.get("commit_account", account) != account):
        rt.emit_summary(status="auth_required", notes=["github_verify_account"])
        return 0
    discovered_repos: List[str] = []
    pushed_repos: List[Dict[str, Any]] = []

    # Throttle GitHub Search API calls (<=2, default serialized=1) to avoid secondary search
    # concurrency limits, while non-search REST calls (`stars`, `active_repos`) run concurrently.
    search_sem = threading.Semaphore(max(1, min(2, int(GH_SEARCH_MAX_CONCURRENCY))))
    with ThreadPoolExecutor(max_workers=max(1, min(3, len(queries) or 1))) as pool:
        pending = {
            name: _gh_json(
                args,
                executor=pool,
                semaphore=search_sem if (args and args[0] == "search") else None,
            )
            for name, args in queries.items()
        }

    # Resolve in query order so authored PRs always win over duplicate reviews.
    seen_pr_ids: set = set()
    for name, result in pending.items():
        rows = result.result() if isinstance(result, Future) else result
        if not isinstance(rows, list):
            notes.append(f"{name}_{rows or 'unavailable'}")
            failed_feeds.add(name)
            continue
        if len(rows) >= (max_repos if name == "active_repos" else limit):
            limits.append("source_cap")
        if name == "active_repos":
            pushed_repos = rows
            if any(not _repo_slug(row.get("full_name") or row.get("nameWithOwner")) for row in rows):
                failed_feeds.add(name)
                notes.append("active_repos_invalid_response")
            continue
        healthy_feeds.add(name)
        duplicates = 0
        if name in {"prs", "reviewed_prs"}:
            role = "authored" if name == "prs" else "reviewed"
            evs = []
            for ev in build_pr_events(rt, rows, role=role, project_map=pmap):
                sid = ev["provenance"]["source_id"]
                if sid not in seen_pr_ids:
                    seen_pr_ids.add(sid)
                    evs.append(ev)
                    repo_s = str((ev.get("context") or {}).get("repo") or "")
                    if repo_s:
                        discovered_repos.append(repo_s)
                else:
                    duplicates += 1
        elif name == "issues":
            evs = build_issue_events(rt, rows, project_map=pmap)
            for ev in evs:
                repo_s = str((ev.get("context") or {}).get("repo") or "")
                if repo_s:
                    discovered_repos.append(repo_s)
        elif name == "commits":
            if len(rows) > limit:
                failed_feeds.add(name)
                notes.append("personal_commits_oversize")
                continue
            if account:
                for row in rows:
                    commit = row.get("commit") or {}
                    committer = commit.get("committer") if isinstance(commit, dict) else None
                    stamp = parse_iso_to_ms(committer.get("date"), 0) if isinstance(committer, dict) else 0
                    author = row.get("author")
                    uid = author.get("id") if isinstance(author, dict) else None
                    if not re.fullmatch(r"[0-9a-fA-F]{40}", str(row.get("sha") or "")) or not _repo_slug(_repo_name(row)):
                        personal_valid = False
                    if uid is not None and re.fullmatch(r"[1-9][0-9]{0,19}", str(uid)) and sha256_text(str(uid)) != account:
                        rt.emit_summary(status="auth_required", notes=["github_verify_personal_scope"])
                        return 0
                    personal_dates.append(stamp // 1000)
                if retry and (not personal_valid or personal_dates != sorted(personal_dates) or any(
                    not cursor["since"] <= d <= cursor["until"] for d in personal_dates
                )):
                    failed_feeds.add(name)
                    notes.append("personal_commits_invalid_page")
                    continue
            if len(rows) == limit:
                # The personal feed is a recent sample, never a history proof.
                notes.append("personal_commits_recent_limit")
            evs = build_commit_events(rt, rows, project_map=pmap)
            personal_ids = {ev["provenance"]["source_id"] for ev in evs}
            for ev in ([] if retry else evs):
                repo_s = str((ev.get("context") or {}).get("repo") or "")
                if repo_s:
                    discovered_repos.append(repo_s)
        else:
            evs = build_star_events(rt, rows, first_seen=star_times)
        if len(evs) + duplicates != len(rows):
            failed_feeds.add(name)
            notes.append(f"{name}_incomplete_rows")
        events.extend(evs)
        counts[name] = len(evs)

    # Phase 2: per-repo Workflow/CI runs & Releases for active/configured repositories
    if want_workflows or want_releases:
        target_repos = _select_target_repos(configured_repos, discovered_repos, pushed_repos, max_repos)
        invalid_repos = any(not _repo_slug(repo) for repo in configured_repos)
        capped_repos = len({_repo_slug(r).casefold() for r in configured_repos} - {""}) > max_repos
        if invalid_repos:
            notes.append("github_invalid_repos")
        if capped_repos:
            limits.append("source_cap")
            notes.append("github_repo_limit_reached")
        per_repo_limit = min(10, limit)
        repo_tasks: List[tuple] = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            for repo in target_repos:
                if want_workflows:
                    repo_tasks.append(
                        (
                            "workflow_runs",
                            repo,
                            _gh_json(
                                ["api", f"repos/{repo}/actions/runs?per_page={per_repo_limit}"],
                                executor=pool,
                                list_key="workflow_runs",
                            ),
                        )
                    )
                if want_releases:
                    repo_tasks.append(
                        (
                            "releases",
                            repo,
                            _gh_json(
                                ["api", f"repos/{repo}/releases?per_page={per_repo_limit}"],
                                executor=pool,
                            ),
                        )
                    )

        for kind_key, repo, fut in repo_tasks:
            rows = fut.result() if isinstance(fut, Future) else fut
            if not isinstance(rows, list):
                failed_feeds.add(kind_key)
                code = f"{kind_key}_{rows or 'unavailable'}"
                if code not in notes:
                    notes.append(code)
                continue
            if len(rows) >= per_repo_limit:
                limits.append("source_cap")
            # REST workflow runs and releases have stable positive IDs. Never
            # fabricate a generic workflow from an empty or cross-repository row.
            scoped = [
                row for row in rows
                if type(row.get("id")) is int and row["id"] > 0
                and _repo_name(row, fallback=repo).casefold() == repo.casefold()
            ]
            if kind_key == "workflow_runs":
                evs = build_workflow_run_events(rt, scoped, repo_override=repo, project_map=pmap)
            else:
                evs = build_release_events(rt, scoped, repo_override=repo, project_map=pmap)
            if len(evs) != len(rows):
                failed_feeds.add(kind_key)
                code = f"{kind_key}_incomplete_rows"
                if code not in notes:
                    notes.append(code)
            events.extend(evs)
            counts[kind_key] += len(evs)

        repos_ready = not invalid_repos and not capped_repos and "active_repos" not in failed_feeds
        if want_workflows and repos_ready and "workflow_runs" not in failed_feeds:
            healthy_feeds.add("workflow_runs")
        if want_releases and repos_ready and "releases" not in failed_feeds:
            healthy_feeds.add("releases")

    # Repository history is separately approved. The personal @me query and
    # workflow/release allowlist never authorize reading other authors.
    history = {}
    reserved = set()
    if commit_repos:
        keys = [sha256_text(repo) for repo in commit_repos]
        saved = checkpoint.get("commit_pages", {})
        if not isinstance(saved, dict) or not all(isinstance(v, dict) for v in saved.values()):
            rt.emit_summary(status="degraded", notes=["repo_commits_invalid_cursor"])
            return 0
        history = {key: saved.get(key, {}) for key in keys}
        turn = checkpoint.get("commit_turn", 0)
        index = turn % len(keys) if type(turn) is int and turn >= 0 else 0
        key = keys[index]
        page_events, repo_cursor, problem = _commit_page(rt, commit_repos[index], history[key], pmap)
        if problem:
            notes.append("repo_commits_" + problem)
            failed_feeds.add("repo_commits")
        else:
            # The same commit can arrive in the personal and repository feeds.
            present = {ev["provenance"]["source_id"] for ev in events if ev["kind"] == "commit"}
            added = [ev for ev in page_events if ev["provenance"]["source_id"] not in present]
            reserved = {ev["provenance"]["source_id"] for ev in page_events}
            events.extend(added)
            counts["commits"] += len(added)
            history[key] = repo_cursor
        if any("complete" not in state for state in history.values()):
            limits.append("pagination")
            notes.append("repo_commits_pending")
        elif not problem:
            healthy_feeds.add("repo_commits")

    if not healthy_feeds and notes and all(n.endswith("_auth_required") for n in notes):
        rt.emit_summary(
            status="auth_required",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=notes,
        )
        return 0
    # Account selection can change while the per-feed requests are in flight.
    if account and _account_digest(rt) != account:
        rt.emit_summary(status="auth_required", notes=["github_verify_account"])
        return 0
    if not _check_account(rt, expected):
        return 0

    pre_truncation_counts = dict(counts)
    # Keep an opted-in repository page intact under a saturated legacy feed.
    # Ordinary feeds continue rotating in the remaining delivery budget.
    if reserved and len(events) > rt.rate_cap:
        page_batch = [ev for ev in events if ev["provenance"]["source_id"] in reserved]
        other = [ev for ev in events if ev["provenance"]["source_id"] not in reserved]
        budget = rt.rate_cap
        if len(page_batch) >= budget:
            rt.emit_summary(status="degraded", notes=["repo_commits_insufficient_budget"])
            return 0
        try:
            rt.rate_cap = budget - len(page_batch)
            selected_other, page_after = rt.bounded_page(other, checkpoint)
        finally:
            rt.rate_cap = budget
        submitted_events = page_batch + selected_other
    else:
        submitted_events, page_after = rt.bounded_page(events, checkpoint)
    truncated_count = 0
    if len(events) > rt.rate_cap:
        truncated_count = len(events) - rt.rate_cap
        notes.append(f"rate_cap_truncated:{truncated_count}")
        submitted_counts = {k: 0 for k in counts}
        for ev in submitted_events:
            k = ev.get("kind")
            if k == "pull_request":
                role_s = (ev.get("context") or {}).get("role")
                submitted_counts["reviewed_prs" if role_s == "reviewed" else "prs"] += 1
            elif k == "issue":
                submitted_counts["issues"] += 1
            elif k == "commit":
                submitted_counts["commits"] += 1
            elif k == "workflow_run":
                submitted_counts["workflow_runs"] += 1
            elif k == "release":
                submitted_counts["releases"] += 1
            elif k == "star":
                submitted_counts["stars"] += 1
        counts = submitted_counts

    if page_after:
        sent = {sha256_text(ev["provenance"]["source_id"][8:].casefold())
                for ev in submitted_events if ev["kind"] == "star"}
        star_times = {k: v for k, v in star_times.items() if k in (known_stars or {}) or k in sent}
    ingest = rt.post_events(submitted_events)
    rt.ensure_active()
    progress = {}
    if commit_repos:
        progress = {"commit_pages": history, "commit_account": account, "commit_turn": (index + 1) % len(keys)}
    if personal:
        delivered = {ev["provenance"]["source_id"] for ev in submitted_events if ev["kind"] == "commit"}
        if (account and personal_valid and fully_acknowledged(ingest, len(submitted_events))
                and "commits" in healthy_feeds - failed_feeds and personal_ids <= delivered
                and len(personal_ids) == len(personal_dates)
                and all(0 < d <= started for d in personal_dates)):
            cursor = _personal_advance(cursor, account, started, personal_dates, limit, retry)
        if cursor:
            progress["personal_search"] = cursor
            if cursor["until"] > cursor["since"]:
                notes.append("personal_commits_pending")
                limits.append("pagination")
                healthy_feeds.discard("commits")
    sync_now = now_ms()
    for feed in sorted(healthy_feeds - failed_feeds):
        if feed in _FEED_KEYS and (not page_after or counts.get(feed, 0) == pre_truncation_counts.get(feed, 0)):
            feed_sync_ms[feed] = sync_now
    rt.save_checkpoint(
        {
            "page_after": page_after,
            **progress,
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes or page_after else sync_now,
            "feed_sync_ms": feed_sync_ms,
            "counts": counts,
            "star_times": dict(sorted(star_times.items(), key=lambda p: -p[1])[:1000]),
        }
    )
    extra: Dict[str, Any] = {"counts": counts, "capture_health": {"fetched": len(events)}}
    if truncated_count > 0:
        extra["truncated_count"] = truncated_count
    # Personal and repository feeds may overlap. Count only the parsed candidates
    # and actual deferrals, never infer a population from one page or a search cap.
    progress_counts = {"parsed": len(events)}
    if truncated_count:
        progress_counts["pending"] = truncated_count
    if failed_feeds:
        limits.append("unreadable")
    rt.emit_summary(
        status="degraded" if notes else "ok", ingest=ingest, notes=notes, extra=extra,
        capture_scope="sample" if queries or want_workflows or want_releases else "incremental",
        capture_counts=progress_counts, capture_limits=limits,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
