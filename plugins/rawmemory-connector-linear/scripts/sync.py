#!/usr/bin/env python3
"""Linear issue, project & milestone connector (`dev.linear`).

v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`):
  - Zero hardcoded tokens: uses locally authenticated `linear` CLI (OAuth/keyring),
    optional `orca linear` CLI, optional env-var-referenced GraphQL API (env var NAME
    only, never persisted), or offline JSON exports.
  - Preserves Linear issue `identifier` (e.g. `REC-308`, `SYN-101`) as deterministic
    `provenance.source_id` (`linear:issue:<IDENTIFIER>`) and cross-source anchor
    (`issue:<IDENTIFIER>`).
  - Maps Linear workflow state types & names onto canonical `work_lifecycle`:
      * triage / backlog -> requested (live 14d)
      * unstarted        -> ticketed (live 14d)
      * started (review) -> submitted_review (live 14d)
      * started          -> in_progress (live 14d)
      * completed        -> completed (immediately expired from live_state)
      * canceled         -> canceled (immediately expired from live_state)
  - Supports cross-platform `project_map` (`TEAM_OR_PROJECT=canonical-slug`) so
    Linear tickets join GitHub repos, local Git worktrees, and Releases cleanly.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    _NoRedirects,
    _read_regular,
    is_low_signal_empty,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-linear"
SOURCE_NS = "dev.linear"
DEFAULT_PRIVACY = "local_only"
MAX_EXPORT_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB
TTL_14D_MS = 336 * 3600 * 1000
TERMINAL_ISSUE_STATES = frozenset({"completed", "canceled", "cancelled", "archived", "closed"})
TERMINAL_PROJECT_STATES = frozenset({"completed", "canceled", "cancelled", "archived"})
_GH_REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.I)
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_REVIEW_HINTS = ("review", "qa", "staging", "testflight", "verify", "verification", "审核", "验收", "待发布")
_BLOCKED_HINTS = ("blocked", "on hold", "on-hold", "paused", "stalled", "阻塞", "挂起", "暂停")

_RECENT_ISSUES_GQL = """
query($first: Int!) {
  issues(first: $first, orderBy: updatedAt) {
    nodes {
      id
      identifier
      title
      description
      priority
      priorityLabel
      url
      branchName
      createdAt
      updatedAt
      completedAt
      canceledAt
      archivedAt
      dueDate
      state { name type }
      assignee { name displayName }
      team { key name }
      project { id name slugId state targetDate }
      projectMilestone { id name targetDate }
      labels { nodes { name } }
    }
  }
}
""".strip()

_ACTIVE_ISSUES_GQL = """
query($first: Int!) {
  issues(
    first: $first,
    orderBy: updatedAt,
    filter: { state: { type: { in: ["started", "unstarted", "triage"] } } }
  ) {
    nodes {
      id
      identifier
      title
      description
      priority
      priorityLabel
      url
      branchName
      createdAt
      updatedAt
      completedAt
      canceledAt
      archivedAt
      dueDate
      state { name type }
      assignee { name displayName }
      team { key name }
      project { id name slugId state targetDate }
      projectMilestone { id name targetDate }
      labels { nodes { name } }
    }
  }
}
""".strip()

_PROJECTS_GQL = """
query($first: Int!) {
  projects(first: $first) {
    nodes {
      id
      name
      slugId
      description
      state
      progress
      startDate
      targetDate
      completedAt
      canceledAt
      updatedAt
      url
      lead { name displayName }
      teams { nodes { key name } }
      projectMilestones {
        nodes {
          id
          name
          description
          targetDate
          sortOrder
        }
      }
    }
  }
}
""".strip()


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


def _resolve_project_hint(
    project_map: Dict[str, str],
    *,
    project_name: str = "",
    project_slug: str = "",
    team_key: str = "",
    team_name: str = "",
) -> Optional[str]:
    for cand in (project_slug, project_name, team_key, team_name):
        low = str(cand or "").strip().lower()
        if low and low in project_map:
            return project_map[low]
    for cand in (project_name, project_slug, team_name, team_key):
        clean = str(cand or "").strip()
        if clean:
            return clean
    return None


def _extract_repo_anchors(text: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for match in _GH_REPO_RE.finditer(text or ""):
        repo = match.group(1).rstrip(".,;:!?)'\"").removesuffix(".git").lower()
        key = f"repo:{repo}"
        if repo and key not in seen:
            seen.add(key)
            out.append(key)
    return out[:8]


def _classify_issue_state(
    state_type: str,
    state_name: str,
    *,
    archived: bool = False,
) -> Tuple[str, str, bool]:
    """Return `(canonical_state, work_lifecycle, is_terminal)` for a Linear issue."""
    if archived:
        return "archived", "closed", True
    st = (state_type or "").strip().lower()
    sn = (state_name or "").strip().lower()
    if st == "completed" or sn in {"done", "completed", "shipped", "released"}:
        return "completed", "completed", True
    if st in {"canceled", "cancelled"} or sn in {"canceled", "cancelled", "duplicate", "won't fix"}:
        return "canceled", "canceled", True
    if any(tok in sn for tok in _BLOCKED_HINTS):
        return "blocked", "blocked", False
    if any(tok in sn for tok in _REVIEW_HINTS):
        return "in_review", "submitted_review", False
    if st == "started" or "progress" in sn or "doing" in sn:
        return "in_progress", "in_progress", False
    if st in {"triage", "backlog"} or "backlog" in sn or "triage" in sn:
        return "backlog", "requested", False
    if st == "unstarted" or "todo" in sn or "planned" in sn:
        return "open", "ticketed", False
    return "open", "ticketed", False


def _classify_project_state(raw_state: str) -> Tuple[str, str, bool]:
    st = (raw_state or "").strip().lower()
    if st in {"completed", "done"}:
        return "completed", "completed", True
    if st in {"canceled", "cancelled"}:
        return "canceled", "canceled", True
    if st == "paused":
        return "blocked", "blocked", False
    if st in {"started", "in_progress", "in progress"}:
        return "in_progress", "in_progress", False
    if st == "planned":
        return "open", "ticketed", False
    return "backlog", "requested", False


def _extract_labels(item: Dict[str, Any]) -> List[str]:
    raw = item.get("labels")
    nodes = raw.get("nodes") if isinstance(raw, dict) else raw
    out: List[str] = []
    if isinstance(nodes, list):
        for lb in nodes:
            if isinstance(lb, dict) and lb.get("name"):
                out.append(str(lb["name"]).strip())
            elif isinstance(lb, str) and lb.strip():
                out.append(lb.strip())
    return sorted({x for x in out if x})


def _extract_person(obj: Any) -> str:
    if isinstance(obj, dict):
        return str(obj.get("displayName") or obj.get("name") or obj.get("email") or "").strip()
    if isinstance(obj, str):
        return obj.strip()
    return ""


def _issue_time(rt: PluginRuntime, item: Dict[str, Any], sid: str, now: int) -> int:
    return (
        parse_iso_to_ms(item.get("updatedAt") or item.get("updated_at"), 0)
        or parse_iso_to_ms(item.get("completedAt") or item.get("canceledAt"), 0)
        or parse_iso_to_ms(item.get("createdAt") or item.get("created_at"), 0)
        or rt.first_seen_ms(sid, now)
    )


def build_issue_events(
    rt: PluginRuntime,
    items: Sequence[Dict[str, Any]],
    *,
    team_filter: Optional[Sequence[str]] = None,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    allowed_teams = {str(t).strip().upper() for t in (team_filter or []) if str(t).strip()}
    pmap = project_map or {}
    seen_sids = set()

    for it in items:
        if not isinstance(it, dict):
            continue
        identifier = str(it.get("identifier") or "").strip().upper()
        title = str(it.get("title") or "").strip()
        if not title:
            continue
        raw_id = str(it.get("id") or "").strip()
        team_obj = it.get("team") if isinstance(it.get("team"), dict) else {}
        team_key = str(team_obj.get("key") or (identifier.split("-", 1)[0] if "-" in identifier else "")).strip().upper()
        team_name = str(team_obj.get("name") or "").strip()
        if allowed_teams and team_key not in allowed_teams:
            continue

        sid = f"linear:issue:{identifier}" if identifier else f"linear:issue:{raw_id or sha256_text(title)[:24]}"
        if sid in seen_sids:
            continue
        seen_sids.add(sid)

        state_obj = it.get("state") if isinstance(it.get("state"), dict) else {}
        state_name = str(state_obj.get("name") or (it.get("state") if isinstance(it.get("state"), str) else "") or "").strip()
        state_type = str(state_obj.get("type") or it.get("stateType") or "").strip()
        archived_at = str(it.get("archivedAt") or "").strip()
        canonical_state, work_lifecycle, is_terminal = _classify_issue_state(
            state_type,
            state_name,
            archived=bool(archived_at),
        )

        proj_obj = it.get("project") if isinstance(it.get("project"), dict) else {}
        proj_name = str(proj_obj.get("name") or "").strip()
        proj_slug = str(proj_obj.get("slugId") or "").strip()
        ms_obj = it.get("projectMilestone") if isinstance(it.get("projectMilestone"), dict) else {}
        ms_name = str(ms_obj.get("name") or "").strip()
        ms_id = str(ms_obj.get("id") or "").strip()
        assignee = _extract_person(it.get("assignee"))
        priority = it.get("priority")
        priority_label = str(it.get("priorityLabel") or "").strip()
        due_date = str(it.get("dueDate") or "").strip()
        branch_name = str(it.get("branchName") or "").strip()
        url = str(it.get("url") or "").strip()
        desc = str(it.get("description") or "").strip()
        labels = _extract_labels(it)
        t_start = _issue_time(rt, it, sid, now)

        if is_terminal:
            end_raw = it.get("completedAt") or it.get("canceledAt") or archived_at or it.get("updatedAt")
            end_ms = parse_iso_to_ms(end_raw, now)
            valid_until = min(end_ms, now - 1000)
        else:
            due_ms = parse_iso_to_ms(due_date, 0) if due_date else 0
            valid_until = max(t_start, due_ms, now) + TTL_14D_MS

        proj_hint = _resolve_project_hint(
            pmap,
            project_name=proj_name,
            project_slug=proj_slug,
            team_key=team_key,
            team_name=team_name,
        )

        header_bits = [bit for bit in (identifier, state_name or canonical_state, work_lifecycle) if bit]
        meta_bits = []
        if proj_name:
            meta_bits.append(f"project={proj_name}")
        if ms_name:
            meta_bits.append(f"milestone={ms_name}")
        if assignee:
            meta_bits.append(f"assignee={assignee}")
        if priority_label:
            meta_bits.append(f"priority={priority_label}")
        elif isinstance(priority, int) and priority > 0:
            meta_bits.append(f"priority=P{priority}")
        if due_date:
            meta_bits.append(f"due={due_date}")
        if branch_name:
            meta_bits.append(f"branch={branch_name}")
        text = f"[{' · '.join(header_bits)}] {title}"
        if meta_bits:
            text += "\n" + " · ".join(meta_bits)
        if desc:
            text += f"\n\n{desc}"
        if is_low_signal_empty(title, text):
            continue

        signal_hint = (
            "high"
            if (not is_terminal and (work_lifecycle in {"in_progress", "submitted_review"} or priority in {1, 2}))
            else "normal"
        )
        anchors: List[str] = []
        if identifier:
            anchors.append(f"issue:{identifier}")
        if team_key:
            anchors.append(f"linear_team:{team_key.lower()}")
        if proj_slug:
            anchors.append(f"linear_project:{proj_slug}")
        if ms_id:
            anchors.append(f"milestone:{ms_id}")
        if branch_name:
            anchors.append(f"branch:{branch_name}")
        anchors.extend(_extract_repo_anchors(desc))

        tags = [
            "linear",
            "issue",
            canonical_state,
            work_lifecycle,
            *([team_key] if team_key else []),
            *labels,
        ]
        ctx: Dict[str, Any] = {
            "identifier": identifier,
            "issue_key": identifier,
            "team": team_key or team_name,
            "team_name": team_name,
            "state": canonical_state,
            "state_name": state_name or canonical_state,
            "state_type": state_type,
            "work_lifecycle": work_lifecycle,
            "priority": priority,
            "priority_label": priority_label,
            "assignee": assignee,
            "linear_project": proj_name,
            "linear_project_slug": proj_slug,
            "milestone": ms_name,
            "due_date": due_date,
            "branch": branch_name,
            "url": url,
        }
        out.append(
            rt.make_event(
                kind="issue",
                t_start=t_start,
                source_id=sid,
                title=f"{identifier}: {title}" if identifier else title,
                text=text,
                actor=assignee or "owner",
                project=proj_hint or "linear",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=tags,
                context=ctx,
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "state": canonical_state,
                    "state_name": state_name,
                    "work_lifecycle": work_lifecycle,
                    "priority": priority,
                    "assignee": assignee,
                    "project": proj_name,
                    "milestone": ms_name,
                    "labels": labels,
                    "due_date": due_date,
                    "branch": branch_name,
                },
            )
        )
    return out


def build_project_and_milestone_events(
    rt: PluginRuntime,
    projects: Sequence[Dict[str, Any]],
    *,
    team_filter: Optional[Sequence[str]] = None,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    proj_events: List[Dict[str, Any]] = []
    ms_events: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    allowed_teams = {str(t).strip().upper() for t in (team_filter or []) if str(t).strip()}
    pmap = project_map or {}
    seen_proj_sids = set()
    seen_ms_sids = set()

    for proj in projects:
        if not isinstance(proj, dict):
            continue
        pid = str(proj.get("id") or "").strip()
        name = str(proj.get("name") or "").strip()
        slug_id = str(proj.get("slugId") or "").strip()
        if not name:
            continue

        teams_raw = proj.get("teams")
        team_nodes = teams_raw.get("nodes") if isinstance(teams_raw, dict) else (teams_raw if isinstance(teams_raw, list) else [])
        team_keys = sorted(
            {
                str(t.get("key") or "").strip().upper()
                for t in team_nodes
                if isinstance(t, dict) and str(t.get("key") or "").strip()
            }
        )
        team_names = [
            str(t.get("name") or "").strip()
            for t in team_nodes
            if isinstance(t, dict) and str(t.get("name") or "").strip()
        ]
        if allowed_teams and not (set(team_keys) & allowed_teams):
            continue

        state_field = proj.get("state")
        raw_state = str(
            (state_field.get("name") or state_field.get("type") if isinstance(state_field, dict) else state_field)
            or "planned"
        ).strip()
        canonical_state, work_lifecycle, is_terminal = _classify_project_state(raw_state)
        progress = proj.get("progress")
        pct = round(float(progress) * 100, 1) if isinstance(progress, (int, float)) else None
        start_date = str(proj.get("startDate") or "").strip()
        target_date = str(proj.get("targetDate") or "").strip()
        lead = _extract_person(proj.get("lead"))
        url = str(proj.get("url") or "").strip()
        desc = str(proj.get("description") or "").strip()

        sid = f"linear:project:{slug_id or pid or sha256_text(name)[:20]}"
        if sid in seen_proj_sids:
            continue
        seen_proj_sids.add(sid)
        t_start = (
            parse_iso_to_ms(proj.get("updatedAt"), 0)
            or parse_iso_to_ms(proj.get("completedAt") or proj.get("canceledAt"), 0)
            or parse_iso_to_ms(start_date, 0)
            or rt.first_seen_ms(sid, now)
        )
        if is_terminal:
            end_ms = parse_iso_to_ms(proj.get("completedAt") or proj.get("canceledAt") or proj.get("updatedAt"), now)
            valid_until = min(end_ms, now - 1000)
        else:
            target_ms = parse_iso_to_ms(target_date, 0) if target_date else 0
            valid_until = max(t_start, target_ms, now) + TTL_14D_MS

        proj_hint = _resolve_project_hint(
            pmap,
            project_name=name,
            project_slug=slug_id,
            team_key=team_keys[0] if team_keys else "",
            team_name=team_names[0] if team_names else "",
        )

        meta_bits = [f"state={raw_state}", f"lifecycle={work_lifecycle}"]
        if pct is not None:
            meta_bits.append(f"progress={pct}%")
        if lead:
            meta_bits.append(f"lead={lead}")
        if target_date:
            meta_bits.append(f"target={target_date}")
        if team_keys:
            meta_bits.append(f"teams={','.join(team_keys)}")
        text = f"[Linear Project · {' · '.join(meta_bits)}] {name}" + (f"\n\n{desc}" if desc else "")

        anchors = [f"linear_project:{slug_id or pid}", *[f"linear_team:{tk.lower()}" for tk in team_keys]]
        anchors.extend(_extract_repo_anchors(desc))

        proj_events.append(
            rt.make_event(
                kind="project",
                t_start=t_start,
                source_id=sid,
                title=f"Project: {name}",
                text=text,
                actor=lead or "owner",
                project=proj_hint or name,
                project_hint=proj_hint or name,
                signal_hint="high" if not is_terminal else "normal",
                valid_until=valid_until,
                tags=["linear", "project", canonical_state, work_lifecycle, *team_keys],
                context={
                    "linear_project_id": pid,
                    "linear_project_slug": slug_id,
                    "team": team_keys[0] if team_keys else "",
                    "teams": team_keys,
                    "state": canonical_state,
                    "raw_state": raw_state,
                    "work_lifecycle": work_lifecycle,
                    "progress_pct": pct,
                    "lead": lead,
                    "start_date": start_date,
                    "target_date": target_date,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "state": canonical_state,
                    "raw_state": raw_state,
                    "work_lifecycle": work_lifecycle,
                    "progress_pct": pct,
                    "target_date": target_date,
                    "lead": lead,
                    "teams": team_keys,
                },
            )
        )

        # Nested milestones
        ms_raw = proj.get("projectMilestones")
        ms_nodes = ms_raw.get("nodes") if isinstance(ms_raw, dict) else (ms_raw if isinstance(ms_raw, list) else [])
        for ms in ms_nodes:
            if not isinstance(ms, dict):
                continue
            ms_id = str(ms.get("id") or "").strip()
            ms_name = str(ms.get("name") or "").strip()
            if not ms_name:
                continue
            ms_desc = str(ms.get("description") or "").strip()
            ms_target = str(ms.get("targetDate") or "").strip()
            ms_sid = f"linear:milestone:{ms_id or sha256_text(f'{slug_id}:{ms_name}')[:20]}"
            if ms_sid in seen_ms_sids:
                continue
            seen_ms_sids.add(ms_sid)
            # Use project updatedAt as monotonic t_start so pulling targetDate earlier never triggers stale rejection.
            ms_t_start = t_start
            ms_target_ms = parse_iso_to_ms(ms_target, 0) if ms_target else 0
            if is_terminal:
                ms_state = canonical_state
                ms_lc = work_lifecycle
                ms_valid_until = valid_until
            else:
                ms_state = "in_progress" if canonical_state == "in_progress" else "open"
                ms_lc = "in_progress" if canonical_state == "in_progress" else "ticketed"
                ms_valid_until = max(ms_t_start, ms_target_ms, now) + TTL_14D_MS

            ms_text = f"[Linear Milestone · {name} · {ms_lc}] {ms_name}"
            if ms_target:
                ms_text += f"\ntarget={ms_target}"
            if ms_desc:
                ms_text += f"\n\n{ms_desc}"

            ms_anchors = [
                f"milestone:{ms_id or ms_name}",
                f"linear_project:{slug_id or pid}",
                *[f"linear_team:{tk.lower()}" for tk in team_keys],
            ]
            ms_events.append(
                rt.make_event(
                    kind="milestone",
                    t_start=ms_t_start,
                    source_id=ms_sid,
                    title=f"Milestone ({name}): {ms_name}",
                    text=ms_text,
                    actor=lead or "owner",
                    project=proj_hint or name,
                    project_hint=proj_hint or name,
                    signal_hint="high" if not is_terminal else "normal",
                    valid_until=ms_valid_until,
                    tags=["linear", "milestone", ms_state, ms_lc, *team_keys],
                    context={
                        "milestone_id": ms_id,
                        "linear_project": name,
                        "linear_project_slug": slug_id,
                        "team": team_keys[0] if team_keys else "",
                        "state": ms_state,
                        "work_lifecycle": ms_lc,
                        "target_date": ms_target,
                        "url": url,
                    },
                    anchors=ms_anchors,
                    locator=url or None,
                    content_hash_extra={
                        "ms_state": ms_state,
                        "ms_lc": ms_lc,
                        "target_date": ms_target,
                        "project": name,
                    },
                )
            )

    return proj_events, ms_events


def _classify_cli_error(rc: int, out: str, err: str) -> str:
    combined = f"{err}\n{out}".lower()
    if rc == 124:
        return "timeout"
    if "rate limit" in combined or "429" in combined:
        return "rate_limited"
    if any(
        tok in combined
        for tok in (
            "not authenticated",
            "not logged",
            "unauthorized",
            "authentication",
            "401",
            "linear_not_connected",
            "not signed in",
            "no api key",
            "invalid api key",
        )
    ):
        return "auth_required"
    if "403" in combined or "forbidden" in combined:
        return "permission_denied"
    return "unavailable"


def _query_linear_cli(query: str, variables: Dict[str, Any], timeout_s: float = 20.0) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    cmd = ["linear", "api", "query", "-o", "json", "-q"]
    for k, v in variables.items():
        cmd.extend(["-v", f"{k}={v}"])
    cmd.append(query)
    rc, out, err = run_cmd_safe(cmd, timeout_s=timeout_s)
    if rc != 0:
        return None, _classify_cli_error(rc, out, err)
    try:
        parsed = json.loads(out)
    except ValueError:
        return None, "invalid_response"
    if not isinstance(parsed, dict):
        return None, "invalid_response"
    if parsed.get("errors"):
        err_blob = json.dumps(parsed.get("errors"), ensure_ascii=False)
        return None, _classify_cli_error(1, err_blob, "")
    data = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
    return data, None


def _query_orca_linear(sync_issues: bool, sync_projects: bool, limit: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    issues: List[Dict[str, Any]] = []
    projects: List[Dict[str, Any]] = []
    notes: List[str] = []

    if sync_issues:
        rc, out, err = run_cmd_safe(["orca", "linear", "list-issues", "--limit", str(limit), "--json"], timeout_s=20.0)
        if rc != 0:
            notes.append(f"issues_{_classify_cli_error(rc, out, err)}")
        else:
            try:
                parsed = json.loads(out)
                if isinstance(parsed, dict) and parsed.get("ok") is False:
                    notes.append(f"issues_{_classify_cli_error(1, out, '')}")
                else:
                    res = parsed.get("result") if isinstance(parsed, dict) else parsed
                    rows = res.get("issues") if isinstance(res, dict) else (res if isinstance(res, list) else [])
                    if isinstance(rows, list):
                        issues = [r for r in rows if isinstance(r, dict)]
            except ValueError:
                notes.append("issues_invalid_response")

    if sync_projects:
        rc, out, err = run_cmd_safe(["orca", "linear", "project", "list", "--json"], timeout_s=20.0)
        if rc != 0:
            notes.append(f"projects_{_classify_cli_error(rc, out, err)}")
        else:
            try:
                parsed = json.loads(out)
                if isinstance(parsed, dict) and parsed.get("ok") is False:
                    notes.append(f"projects_{_classify_cli_error(1, out, '')}")
                else:
                    res = parsed.get("result") if isinstance(parsed, dict) else parsed
                    rows = res.get("projects") if isinstance(res, dict) else (res if isinstance(res, list) else [])
                    if isinstance(rows, list):
                        projects = [r for r in rows if isinstance(r, dict)]
            except ValueError:
                notes.append("projects_invalid_response")

    return issues, projects, notes


def _query_linear_api_env(
    query: str,
    variables: Dict[str, Any],
    env_var_name: str,
    timeout_s: float = 20.0,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    clean_name = str(env_var_name or "LINEAR_API_KEY").strip()
    if not _ENV_NAME_RE.match(clean_name):
        return None, "invalid_config"
    token = os.environ.get(clean_name, "").strip()
    if not token:
        return None, "auth_required"
    body = json.dumps({"query": query, "variables": variables}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        "https://api.linear.app/graphql",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": token,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirects())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            if not 200 <= getattr(resp, "status", 200) < 300:
                return None, "unavailable"
            raw = resp.read(4 * 1024 * 1024).decode("utf-8")
            parsed = json.loads(raw)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if 300 <= code < 400:
            return None, "redirect_blocked"
        if code == 401:
            return None, "auth_required"
        if code == 403:
            return None, "permission_denied"
        if code == 429:
            return None, "rate_limited"
        return None, "unavailable"
    except (OSError, http.client.HTTPException, ValueError):
        return None, "unavailable"
    if not isinstance(parsed, dict) or parsed.get("errors"):
        return None, "invalid_response"
    data = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
    return data, None


def _load_export_dirs(dirs: Sequence[Path]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    issues: List[Dict[str, Any]] = []
    projects: List[Dict[str, Any]] = []
    notes: List[str] = []
    for root in dirs:
        if not root.is_dir() or root.is_symlink():
            continue
        for fp in iter_files_limited(root, (".json",), max_files=50):
            try:
                raw_bytes = _read_regular(fp, max_bytes=MAX_EXPORT_JSON_BYTES)
                if raw_bytes is None:
                    continue
                raw = json.loads(raw_bytes.decode("utf-8"))
            except (OSError, ValueError, RuntimeError):
                notes.append("export_invalid_json")
                continue
            if isinstance(raw, list):
                issues.extend(x for x in raw if isinstance(x, dict))
            elif isinstance(raw, dict):
                if isinstance(raw.get("issues"), list):
                    issues.extend(x for x in raw["issues"] if isinstance(x, dict))
                if isinstance(raw.get("projects"), list):
                    projects.extend(x for x in raw["projects"] if isinstance(x, dict))
    return issues, projects, notes


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "auth_mode": "auto",
            "team_keys": [],
            "sync_issues": True,
            "sync_projects": True,
            "project_map": [],
            "export_dirs": [],
            "api_key_env": "LINEAR_API_KEY",
            "limit_issues": "100",
        }
    )

    team_keys = parse_csv_list(cfg.get("team_keys"))
    pmap = parse_project_map(cfg.get("project_map"))
    sync_issues = cfg.get("sync_issues") is True
    sync_projects = cfg.get("sync_projects") is True

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "linear_sample.json").read_text(encoding="utf-8"))
        events: List[Dict[str, Any]] = []
        events.extend(build_issue_events(rt, sample.get("issues") or [], team_filter=team_keys, project_map=pmap))
        p_evs, m_evs = build_project_and_milestone_events(
            rt, sample.get("projects") or [], team_filter=team_keys, project_map=pmap
        )
        events.extend(p_evs)
        events.extend(m_evs)
        ingest = rt.post_events(events[: rt.rate_cap])
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    try:
        limit = max(1, min(250, int(str(cfg.get("limit_issues") or "100").strip())))
    except ValueError:
        limit = 100

    auth_mode = str(cfg.get("auth_mode") or "auto").strip().lower()
    raw_issues: List[Dict[str, Any]] = []
    raw_projects: List[Dict[str, Any]] = []
    notes: List[str] = []
    used_backend = "none"

    has_linear_cli = bool(shutil.which("linear"))
    has_orca_cli = bool(shutil.which("orca"))

    export_roots = [Path(p).expanduser() for p in parse_csv_list(cfg.get("export_dirs"))]
    default_inbox = rt.data_dir / "inbox" / "linear"
    if default_inbox.is_dir():
        export_roots.append(default_inbox)

    checkpoint = rt.load_checkpoint()

    if auth_mode == "linear_cli" or (auth_mode == "auto" and has_linear_cli):
        if not has_linear_cli:
            rt.emit_summary(
                status="cli_missing",
                ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                notes=["未检测到 linear CLI；请安装并完成授权（linear auth）或切换导出模式。"],
            )
            return 0
        used_backend = "linear_cli"
        if sync_issues:
            recent_data, err1 = _query_linear_cli(_RECENT_ISSUES_GQL, {"first": limit})
            if err1:
                notes.append(f"issues_{err1}")
            elif recent_data:
                nodes = (recent_data.get("issues") or {}).get("nodes") or []
                raw_issues.extend(n for n in nodes if isinstance(n, dict))
                # Also fetch active issues so long-running open items keep TTL renewed
                active_data, err2 = _query_linear_cli(_ACTIVE_ISSUES_GQL, {"first": limit})
                if err2:
                    notes.append(f"active_issues_{err2}")
                elif active_data:
                    a_nodes = (active_data.get("issues") or {}).get("nodes") or []
                    raw_issues.extend(n for n in a_nodes if isinstance(n, dict))
        if sync_projects and "issues_auth_required" not in notes:
            proj_data, err_p = _query_linear_cli(_PROJECTS_GQL, {"first": 50})
            if err_p:
                notes.append(f"projects_{err_p}")
            elif proj_data:
                p_nodes = (proj_data.get("projects") or {}).get("nodes") or []
                raw_projects.extend(n for n in p_nodes if isinstance(n, dict))

        # In auto mode, if linear CLI is installed but unauthenticated/unavailable, fall back cleanly to orca linear
        if (
            auth_mode == "auto"
            and has_orca_cli
            and not raw_issues
            and not raw_projects
            and notes
            and all(n.endswith(("_auth_required", "_unavailable")) for n in notes)
        ):
            o_issues, o_projects, o_notes = _query_orca_linear(sync_issues, sync_projects, limit)
            if o_issues or o_projects or not o_notes:
                used_backend = "orca_cli"
                raw_issues, raw_projects, notes = o_issues, o_projects, o_notes

    elif auth_mode == "orca_cli" or (auth_mode == "auto" and has_orca_cli):
        if not has_orca_cli:
            rt.emit_summary(
                status="cli_missing",
                ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                notes=["未检测到 orca CLI。"],
            )
            return 0
        used_backend = "orca_cli"
        raw_issues, raw_projects, o_notes = _query_orca_linear(sync_issues, sync_projects, limit)
        notes.extend(o_notes)

    elif auth_mode == "api_env":
        used_backend = "api_env"
        env_key = str(cfg.get("api_key_env") or "LINEAR_API_KEY").strip()
        if _ENV_NAME_RE.match(env_key) and not os.environ.get(env_key, "").strip():
            notes.append("api_env_blocked_by_host_sandbox(use_linear_cli_or_orca_cli)")
        if sync_issues:
            recent_data, err1 = _query_linear_api_env(_RECENT_ISSUES_GQL, {"first": limit}, env_key)
            if err1:
                notes.append(f"issues_{err1}")
            elif recent_data:
                nodes = (recent_data.get("issues") or {}).get("nodes") or []
                raw_issues.extend(n for n in nodes if isinstance(n, dict))
                active_data, err2 = _query_linear_api_env(_ACTIVE_ISSUES_GQL, {"first": limit}, env_key)
                if err2:
                    notes.append(f"active_issues_{err2}")
                elif active_data:
                    a_nodes = (active_data.get("issues") or {}).get("nodes") or []
                    raw_issues.extend(n for n in a_nodes if isinstance(n, dict))
        if sync_projects and "issues_auth_required" not in notes:
            proj_data, err_p = _query_linear_api_env(_PROJECTS_GQL, {"first": 50}, env_key)
            if err_p:
                notes.append(f"projects_{err_p}")
            elif proj_data:
                p_nodes = (proj_data.get("projects") or {}).get("nodes") or []
                raw_projects.extend(n for n in p_nodes if isinstance(n, dict))

    elif auth_mode == "export_only":
        used_backend = "export_only"

    # Merge any local export files if configured/present
    if export_roots:
        ex_i, ex_p, ex_notes = _load_export_dirs(export_roots)
        raw_issues.extend(ex_i)
        raw_projects.extend(ex_p)
        notes.extend(ex_notes)
        if used_backend == "none" and (ex_i or ex_p):
            used_backend = "export_only"

    if used_backend == "none":
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未检测到 linear / orca CLI，也未配置本地导出目录。"],
        )
        return 0

    if not raw_issues and not raw_projects and any(n.endswith("_auth_required") for n in notes):
        rt.emit_summary(
            status="auth_required",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=notes,
            extra={"backend": used_backend},
        )
        return 0

    events = []
    issue_evs = build_issue_events(rt, raw_issues, team_filter=team_keys, project_map=pmap) if sync_issues else []
    proj_evs, ms_evs = (
        build_project_and_milestone_events(rt, raw_projects, team_filter=team_keys, project_map=pmap)
        if sync_projects
        else ([], [])
    )
    events.extend(issue_evs)
    events.extend(proj_evs)
    events.extend(ms_evs)

    counts = {
        "issues": len(issue_evs),
        "projects": len(proj_evs),
        "milestones": len(ms_evs),
    }
    submitted_events, page_after = rt.bounded_page(events, checkpoint)
    truncated_count = 0
    if len(events) > rt.rate_cap:
        truncated_count = len(events) - rt.rate_cap
        notes.append(f"rate_cap_truncated:{truncated_count}")
        sub_counts = {"issues": 0, "projects": 0, "milestones": 0}
        for ev in submitted_events:
            k = ev.get("kind")
            if k == "issue":
                sub_counts["issues"] += 1
            elif k == "project":
                sub_counts["projects"] += 1
            elif k == "milestone":
                sub_counts["milestones"] += 1
        counts = sub_counts

    hard_notes = [n for n in notes if not n.startswith("rate_cap_truncated:")]
    ingest = rt.post_events(submitted_events)
    rt.save_checkpoint(
        {
            "page_after": page_after,
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if hard_notes or page_after else now_ms(),
            "backend": used_backend,
            "counts": counts,
        }
    )
    extra: Dict[str, Any] = {"backend": used_backend, "counts": counts}
    if truncated_count > 0:
        extra["truncated_count"] = truncated_count
    rt.emit_summary(
        status="degraded" if hard_notes else "ok",
        ingest=ingest,
        notes=notes,
        extra=extra,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
