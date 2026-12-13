#!/usr/bin/env python3
"""GitHub developer activity connector via official local `gh` CLI (`dev.github`).

Upgraded for v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`):
  - Emits deterministic `provenance.content_hash` (including state & labels) so
    PR/Issue transitions (`open` -> `merged`/`closed`) update cleanly on re-sync.
  - Emits `valid_until`: open PRs/Issues/Discussions stay valid for 14 days in
    `live_state`; closed/merged items expire immediately (`valid_until < now`).
  - Sets `project_hint` = repository name (`owner/repo`) and `signal_hint = "high"`
    for authored/reviewed PRs & discussions.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    is_low_signal_empty,
    now_ms,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-github"
SOURCE_NS = "dev.github"
DEFAULT_PRIVACY = "shareable"
TTL_14D_MS = 336 * 3600 * 1000
CLOSED_STATES = frozenset({"closed", "merged"})


def _repo_name(item: Dict[str, Any]) -> str:
    repo = item.get("repository")
    if isinstance(repo, dict):
        return str(repo.get("nameWithOwner") or repo.get("name") or "").strip()
    return str(item.get("repository_name") or item.get("full_name") or "").strip()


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
    return max(t_start, now) + TTL_14D_MS


def build_pr_events(
    rt: PluginRuntime,
    items: List[Dict[str, Any]],
    *,
    role: str = "authored",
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
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        t_start = parse_iso_to_ms(it.get("updatedAt") or it.get("createdAt"), now)
        sid = f"gh:pr:{repo}#{num}" if repo and num is not None else f"gh:pr:{sha256_text(url or title)[:24]}"
        labels = sorted(set(_label_names(it)))
        item_role = str(it.get("role") or role).strip().lower() or "authored"
        text = f"[{repo} #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
        signal_hint = "high" if item_role in {"authored", "reviewed", "review_requested"} else "normal"
        tags = ["github", "pr", state, *([item_role] if item_role != "authored" else []), *labels]
        out.append(
            rt.make_event(
                kind="pull_request",
                t_start=t_start,
                source_id=sid,
                title=f"PR #{num}: {title}" if num is not None else title,
                text=text,
                project=repo or "github",
                project_hint=repo or None,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=tags,
                context={"repo": repo, "number": num, "state": state, "role": item_role, "url": url},
                anchors=[f"repo:{repo}"] if repo else [],
                locator=url or None,
                content_hash_extra={"state": state, "labels": labels, "role": item_role},
            )
        )
    return out


def build_issue_events(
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
        state = str(it.get("state") or "open").strip().lower()
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        t_start = parse_iso_to_ms(it.get("updatedAt") or it.get("createdAt"), now)
        sid = f"gh:issue:{repo}#{num}" if repo and num is not None else f"gh:issue:{sha256_text(url or title)[:24]}"
        labels = sorted(set(_label_names(it)))
        text = f"[{repo} #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
        signal_hint = "high" if state == "open" else "normal"
        out.append(
            rt.make_event(
                kind="issue",
                t_start=t_start,
                source_id=sid,
                title=f"Issue #{num}: {title}" if num is not None else title,
                text=text,
                project=repo or "github",
                project_hint=repo or None,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["github", "issue", state, *labels],
                context={"repo": repo, "number": num, "state": state, "url": url},
                anchors=[f"repo:{repo}"] if repo else [],
                locator=url or None,
                content_hash_extra={"state": state, "labels": labels},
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
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        cat = it.get("category")
        category = str(cat.get("name") if isinstance(cat, dict) else (cat or "")).strip()
        t_start = parse_iso_to_ms(it.get("updatedAt") or it.get("createdAt"), now)
        sid = (
            f"gh:discussion:{repo}#{num}"
            if repo and num is not None
            else f"gh:discussion:{sha256_text(url or title)[:24]}"
        )
        labels = sorted(set(_label_names(it)))
        text = f"[{repo} discussion #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        if is_low_signal_empty(title, text):
            continue
        valid_until = _work_item_valid_until(state, t_start, it, now)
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
                context={"repo": repo, "number": num, "state": state, "category": category, "url": url},
                anchors=[f"repo:{repo}"] if repo else [],
                locator=url or None,
                content_hash_extra={"state": state, "category": category, "labels": labels},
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
                context={"repo": full_name, "language": lang, "url": url,
                         "time_basis": "starred_at" if stamped > 0 else "first_seen"},
                anchors=[f"repo:{full_name}"],
                locator=url,
                content_hash_extra={"language": lang, "topics": topics},
            )
        )
    return out


def _gh_json(args: List[str], timeout_s: float = 15.0) -> Any:
    rc, out, _ = run_cmd_safe(["gh", *args], timeout_s=timeout_s)
    if rc != 0 or not out.strip():
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "sync_prs": True,
            "sync_issues": True,
            "sync_stars": True,
            "limit_per_kind": "30",
        }
    )

    events: List[Dict[str, Any]] = []
    notes: List[str] = []

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "github_sample.json").read_text(encoding="utf-8"))
        events.extend(build_pr_events(rt, sample.get("prs") or [], role="authored"))
        events.extend(build_pr_events(rt, sample.get("reviewed_prs") or [], role="reviewed"))
        events.extend(build_issue_events(rt, sample.get("issues") or []))
        events.extend(build_discussion_events(rt, sample.get("discussions") or []))
        fixture_time = int((rt.fixture_dir / "github_sample.json").stat().st_mtime * 1000)
        events.extend(build_star_events(rt, sample.get("stars") or [], now_override=fixture_time))
        ingest = rt.post_events(events)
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

    counts = {"prs": 0, "reviewed_prs": 0, "issues": 0, "stars": 0}
    seen_pr_ids: set = set()
    if bool(cfg.get("sync_prs", True)):
        prs = _gh_json(
            [
                "search",
                "prs",
                "--author",
                "@me",
                "--sort",
                "updated",
                "--limit",
                str(limit),
                "--json",
                "number,title,body,state,url,updatedAt,createdAt,closedAt,repository,labels",
            ]
        )
        if isinstance(prs, list):
            evs = build_pr_events(rt, prs, role="authored")
            for ev in evs:
                seen_pr_ids.add(ev["provenance"]["source_id"])
            events.extend(evs)
            counts["prs"] = len(evs)
        else:
            notes.append("prs_unavailable")

        reviewed = _gh_json(
            [
                "search",
                "prs",
                "--reviewed-by",
                "@me",
                "--sort",
                "updated",
                "--limit",
                str(limit),
                "--json",
                "number,title,body,state,url,updatedAt,createdAt,closedAt,repository,labels",
            ]
        )
        if isinstance(reviewed, list):
            rev_evs = [
                ev
                for ev in build_pr_events(rt, reviewed, role="reviewed")
                if ev["provenance"]["source_id"] not in seen_pr_ids
            ]
            events.extend(rev_evs)
            counts["reviewed_prs"] = len(rev_evs)
        else:
            notes.append("reviewed_prs_unavailable")

    if bool(cfg.get("sync_issues", True)):
        issues = _gh_json(
            [
                "search",
                "issues",
                "--author",
                "@me",
                "--sort",
                "updated",
                "--limit",
                str(limit),
                "--json",
                "number,title,body,state,url,updatedAt,createdAt,closedAt,repository,labels",
            ]
        )
        if isinstance(issues, list):
            evs = build_issue_events(rt, issues)
            events.extend(evs)
            counts["issues"] = len(evs)
        else:
            notes.append("issues_unavailable")

    checkpoint = rt.load_checkpoint()
    known_stars = checkpoint.get("star_times")
    star_times = {
        k: v for k, v in known_stars.items() if type(v) is int and v > 0
    } if isinstance(known_stars, dict) else {}
    if bool(cfg.get("sync_stars", True)):
        stars = _gh_json(["api", f"user/starred?per_page={limit}&sort=created&direction=desc",
                          "-H", "Accept: application/vnd.github.star+json"])
        if isinstance(stars, list):
            evs = build_star_events(rt, stars, first_seen=star_times)
            events.extend(evs)
            counts["stars"] = len(evs)
        else:
            notes.append("stars_unavailable")

    ingest = rt.post_events(events)
    rt.save_checkpoint({
        "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
        "counts": counts, "star_times": dict(sorted(star_times.items(), key=lambda p: -p[1])[:1000]),
    })
    rt.emit_summary(status="degraded" if notes else "ok", ingest=ingest, notes=notes, extra={"counts": counts})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
