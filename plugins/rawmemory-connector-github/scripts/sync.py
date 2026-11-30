#!/usr/bin/env python3
"""GitHub developer activity connector via official local `gh` CLI (`dev.github`)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import PluginRuntime, now_ms, parse_iso_to_ms, run_cmd_safe, sha256_text  # noqa: E402

PLUGIN_ID = "rawmemory-connector-github"
SOURCE_NS = "dev.github"
DEFAULT_PRIVACY = "shareable"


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


def build_pr_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for it in items:
        repo = _repo_name(it)
        num = it.get("number")
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        state = str(it.get("state") or "open").lower()
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        t_start = parse_iso_to_ms(it.get("updatedAt") or it.get("createdAt"), now)
        sid = f"gh:pr:{repo}#{num}" if repo and num is not None else f"gh:pr:{sha256_text(url or title)[:24]}"
        labels = _label_names(it)
        text = f"[{repo} #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        out.append(
            rt.make_event(
                kind="pull_request",
                t_start=t_start,
                source_id=sid,
                title=f"PR #{num}: {title}" if num is not None else title,
                text=text,
                project=repo or "github",
                tags=["github", "pr", state, *labels],
                context={"repo": repo, "number": num, "state": state, "url": url},
                anchors=[f"repo:{repo}"] if repo else [],
                locator=url or None,
            )
        )
    return out


def build_issue_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for it in items:
        repo = _repo_name(it)
        num = it.get("number")
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        state = str(it.get("state") or "open").lower()
        body = str(it.get("body") or "").strip()
        url = str(it.get("url") or it.get("html_url") or "").strip()
        t_start = parse_iso_to_ms(it.get("updatedAt") or it.get("createdAt"), now)
        sid = f"gh:issue:{repo}#{num}" if repo and num is not None else f"gh:issue:{sha256_text(url or title)[:24]}"
        labels = _label_names(it)
        text = f"[{repo} #{num} · {state}] {title}" + (f"\n\n{body}" if body else "")
        out.append(
            rt.make_event(
                kind="issue",
                t_start=t_start,
                source_id=sid,
                title=f"Issue #{num}: {title}" if num is not None else title,
                text=text,
                project=repo or "github",
                tags=["github", "issue", state, *labels],
                context={"repo": repo, "number": num, "state": state, "url": url},
                anchors=[f"repo:{repo}"] if repo else [],
                locator=url or None,
            )
        )
    return out


def build_star_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for it in items:
        full_name = str(it.get("full_name") or "").strip()
        if not full_name:
            continue
        desc = str(it.get("description") or "").strip()
        lang = str(it.get("language") or "").strip()
        url = str(it.get("html_url") or f"https://github.com/{full_name}").strip()
        topics = [str(t) for t in (it.get("topics") or []) if str(t).strip()]
        t_start = parse_iso_to_ms(it.get("pushed_at") or it.get("updated_at"), now)
        tags = ["github", "star", *([lang] if lang else []), *topics[:10]]
        text = f"{full_name}" + (f" ({lang})" if lang else "") + (f"\n\n{desc}" if desc else "")
        out.append(
            rt.make_event(
                kind="star",
                t_start=t_start,
                source_id=f"gh:star:{full_name}",
                title=f"Star: {full_name}",
                text=text,
                project=full_name,
                tags=tags,
                context={"repo": full_name, "language": lang, "url": url},
                anchors=[f"repo:{full_name}"],
                locator=url,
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
        events.extend(build_pr_events(rt, sample.get("prs") or []))
        events.extend(build_issue_events(rt, sample.get("issues") or []))
        events.extend(build_star_events(rt, sample.get("stars") or []))
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("gh"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "existing": 0},
            notes=["未检测到 gh CLI；请安装并执行 `gh auth login` 后重试。"],
        )
        return 0

    try:
        limit = max(1, min(100, int(str(cfg.get("limit_per_kind") or "30").strip())))
    except ValueError:
        limit = 30

    counts = {"prs": 0, "issues": 0, "stars": 0}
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
                "number,title,body,state,url,updatedAt,createdAt,repository,labels",
            ]
        )
        if isinstance(prs, list):
            evs = build_pr_events(rt, prs)
            events.extend(evs)
            counts["prs"] = len(evs)
        else:
            notes.append("prs_unavailable")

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
                "number,title,body,state,url,updatedAt,createdAt,repository,labels",
            ]
        )
        if isinstance(issues, list):
            evs = build_issue_events(rt, issues)
            events.extend(evs)
            counts["issues"] = len(evs)
        else:
            notes.append("issues_unavailable")

    if bool(cfg.get("sync_stars", True)):
        stars = _gh_json(["api", f"user/starred?per_page={limit}&sort=created&direction=desc"])
        if isinstance(stars, list):
            evs = build_star_events(rt, stars)
            events.extend(evs)
            counts["stars"] = len(evs)
        else:
            notes.append("stars_unavailable")

    ingest = rt.post_events(events)
    rt.save_checkpoint({"last_sync_ms": now_ms(), "counts": counts})
    rt.emit_summary(status="ok", ingest=ingest, notes=notes, extra={"counts": counts})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
