#!/usr/bin/env python3
"""Lark / Feishu Calendar & Tasks read-only v2 connector (`calendar.lark`).

Uses official local `lark-cli` (`calendar +agenda`, `task +get-my-tasks`, optional
`task +get-related-tasks`) with `--as user`, strict timeouts, fail-closed `local_only`
privacy default, deterministic 16-hex `provenance.content_hash`, and v2 `live_state`
TTL expiration semantics:
  - Calendar events: `valid_until = t_end + 2h`; cancelled or RSVP `declined`/`removed`
    events expire immediately (`valid_until <= now - 1s`).
  - Disappeared upcoming events: because `calendar +agenda` omits cancelled events,
    PII-free checkpoint tracking reconciles events removed from a clean window scan
    into explicit `status: "cancelled"` expiration updates.
  - Lark tasks: open tasks with due dates emit urgency-aware `valid_until` leases;
    completed or cancelled tasks immediately exit `live_state`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-lark-calendar"
SOURCE_NS = "calendar.lark"
DEFAULT_PRIVACY = "local_only"
ONE_HOUR_MS = 3600 * 1000
TWO_HOURS_MS = 2 * 3600 * 1000
ONE_DAY_MS = 24 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000


def _parse_cli_json(stdout: str) -> Any:
    """Parse JSON from lark-cli stdout, ignoring diagnostic `[INFO]`/`[WARN]` prefix lines."""
    text = stdout.lstrip("\ufeff").strip()
    if not text:
        return None
    start = re.search(r"(?m)^[ \t]*(?:\{|\[(?![A-Za-z0-9_-]+\]))", text)
    if not start:
        return None
    try:
        return json.loads(text[start.start() :])
    except ValueError:
        return None


def _extract_list(payload: Any, keys: List[str]) -> Optional[List[Dict[str, Any]]]:
    """Keep a valid empty list distinct from malformed or failed CLI output."""
    if isinstance(payload, dict):
        if payload.get("error") or payload.get("code") not in (None, 0, "0") or payload.get("ok") is False:
            return None
        payload = payload.get("data", payload)
        if isinstance(payload, dict):
            payload = next((payload[k] for k in keys if isinstance(payload.get(k), list)), None)
    return payload if isinstance(payload, list) and all(isinstance(r, dict) for r in payload) else None


def _payload_has_more(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    containers = [payload]
    data = payload.get("data")
    if isinstance(data, dict):
        containers.append(data)
    for obj in containers:
        if obj.get("has_more") is True:
            return True
    if not any(obj.get("has_more") is False for obj in containers):
        for obj in containers:
            for key in ("page_token", "next_page_token"):
                tok = obj.get(key)
                if isinstance(tok, str) and tok.strip():
                    return True
    return False


def _payload_is_truncated(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    containers = [payload]
    data = payload.get("data")
    if isinstance(data, dict):
        containers.append(data)
    for obj in containers:
        for flag in ("truncated", "is_truncated", "partial", "incomplete"):
            if obj.get(flag) is True:
                return True
        if obj.get("error") or obj.get("ok") is False:
            return True
    return False


def _payload_next_page_token(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    for obj in (payload.get("data"), payload):
        if not isinstance(obj, dict):
            continue
        for key in ("page_token", "next_page_token"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _classify_cli_error(rc: int, stdout: str, stderr: str) -> str:
    """Return a clean, PII-free error classification from lark-cli output."""
    for parsed in (_parse_cli_json(stderr), _parse_cli_json(stdout)):
        if not isinstance(parsed, dict):
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            etype = str(err.get("type") or "").strip().lower()
            emsg = str(err.get("message") or "").strip().lower()
            if (
                etype == "authentication"
                or "need_user_authorization" in emsg
                or "unauthorized" in emsg
                or "user identity" in emsg
                or "no token" in emsg
            ):
                return "auth_required"
            if etype in {"permission", "validation", "network", "rate_limit"}:
                return f"error:{etype}(rc={rc})"
    combined = f"{stderr}\n{stdout}".lower()
    if any(
        hint in combined
        for hint in (
            "need_user_authorization",
            "user identity is missing",
            "no token in keychain",
            "lark-cli auth login",
            "unauthorized",
        )
    ):
        return "auth_required"
    if rc == 124:
        return "timeout"
    return f"rc={rc}" if rc else "invalid_response"


def _resolve_tz(tz_name: str) -> timezone:
    name = str(tz_name or "").strip()
    if name:
        try:
            return ZoneInfo(name)  # type: ignore[return-value]
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return timezone.utc


def _parse_lark_time(
    raw: Any,
    *,
    is_end: bool = False,
    fallback_tz: str = "",
) -> Tuple[int, bool, str]:
    """Parse Lark Calendar/Task time objects into (epoch_ms, is_all_day, tz_name).

    Lark Calendar all-day events use inclusive `date` (`YYYY-MM-DD`), so an all-day
    `end_time` advances to the next local midnight.
    """
    if raw is None or raw == "":
        return 0, False, fallback_tz
    if isinstance(raw, dict):
        tz_name = str(raw.get("timezone") or fallback_tz or "").strip()
        is_all_day = bool(raw.get("is_all_day"))
        if raw.get("date") and raw.get("timestamp") in (None, "", "0", 0):
            date_str = str(raw["date"]).strip()
            try:
                tz = _resolve_tz(tz_name)
                dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=tz)
                if is_end:
                    dt = dt + timedelta(days=1)
                return int(dt.timestamp() * 1000), True, tz_name or "UTC"
            except ValueError:
                return 0, True, tz_name
        for key in ("timestamp", "time", "iso"):
            val = raw.get(key)
            if val not in (None, "", "0", 0):
                ms = parse_iso_to_ms(val, 0)
                if ms > 0:
                    return ms, is_all_day, tz_name
        return 0, is_all_day, tz_name
    if isinstance(raw, str):
        s = raw.strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            tz = _resolve_tz(fallback_tz)
            try:
                dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=tz)
                if is_end:
                    dt = dt + timedelta(days=1)
                return int(dt.timestamp() * 1000), True, fallback_tz or "UTC"
            except ValueError:
                return 0, True, fallback_tz
    ms = parse_iso_to_ms(raw, 0)
    return ms, False, fallback_tz


def _normalize_rsvp(raw_rsvp: Any) -> str:
    s = str(raw_rsvp or "").strip().lower()
    mapping = {
        "accept": "accepted",
        "accepted": "accepted",
        "decline": "declined",
        "declined": "declined",
        "tentative": "tentative",
        "needs_action": "needs_action",
        "removed": "removed",
    }
    return mapping.get(s, "")


def _extract_location(raw_loc: Any) -> str:
    if isinstance(raw_loc, dict):
        name = str(raw_loc.get("name") or "").strip()
        addr = str(raw_loc.get("address") or "").strip()
        if name and addr and addr not in name:
            return f"{name} ({addr})"
        return name or addr
    return str(raw_loc or "").strip()


def _extract_meeting_url(item: Dict[str, Any]) -> str:
    vchat = item.get("vchat")
    if isinstance(vchat, dict):
        url = str(vchat.get("meeting_url") or "").strip()
        if url:
            return url
    return str(item.get("meeting_url") or "").strip()


def build_calendar_event(
    rt: PluginRuntime,
    item: Dict[str, Any],
    *,
    calendar_id: str = "primary",
    now_override: Optional[int] = None,
    fallback_start_ms: int = 0,
) -> Optional[Dict[str, Any]]:
    raw_status = str(item.get("status") or "confirmed").strip().lower()
    rsvp_status = _normalize_rsvp(item.get("self_rsvp_status") or item.get("rsvp_status"))
    cancelled = raw_status in {"cancelled", "canceled"} or item.get("deleted") is True
    is_closing = cancelled or rsvp_status in {"declined", "removed"}

    summary = str(item.get("summary") or item.get("title") or "").strip()
    desc = str(item.get("description") or "").strip()
    if cancelled and not summary:
        summary = "Cancelled Lark event"
    elif rsvp_status in {"declined", "removed"} and not summary:
        summary = "Declined Lark event"
    if not summary and not desc:
        return None

    now = now_override if now_override is not None else now_ms()
    eid = str(item.get("event_id") or item.get("id") or item.get("uid") or "").strip()
    t_start, start_all_day, tz_name = _parse_lark_time(item.get("start_time") or item.get("start"))
    if t_start <= 0:
        if not is_closing or not eid:
            return None
        t_start = fallback_start_ms if fallback_start_ms > 0 else rt.first_seen_ms(f"larkcal:event:{eid}", now)
    if not eid:
        eid = sha256_text(f"{calendar_id}|{summary}|{t_start}")[:24]

    t_end_raw = item.get("end_time") or item.get("end")
    t_end_val, end_all_day, end_tz = _parse_lark_time(t_end_raw, is_end=True, fallback_tz=tz_name)
    all_day = bool(start_all_day or end_all_day or item.get("is_all_day"))
    if t_end_val <= 0 and all_day:
        local = datetime.fromtimestamp(t_start / 1000, _resolve_tz(tz_name))
        t_end_val = int((local + timedelta(days=1)).timestamp() * 1000)
    t_end: Optional[int] = max(t_start, t_end_val) if t_end_val > 0 else None
    effective_end = t_end if t_end is not None else (t_start + ONE_HOUR_MS)
    tz_final = tz_name or end_tz

    if cancelled:
        state = "cancelled"
        valid_until = min(t_start, now - 1000)
        signal_hint = "low"
    elif rsvp_status in {"declined", "removed"}:
        state = "declined"
        valid_until = min(t_start, now - 1000)
        signal_hint = "low"
    elif raw_status == "tentative" or rsvp_status == "tentative":
        state = "tentative"
        valid_until = effective_end + TWO_HOURS_MS
        signal_hint = "normal"
    else:
        state = "confirmed"
        valid_until = effective_end + TWO_HOURS_MS
        signal_hint = "high" if (desc or _extract_location(item.get("location")) or _extract_meeting_url(item)) else "normal"

    loc = _extract_location(item.get("location"))
    meeting_url = _extract_meeting_url(item)
    organizer = item.get("event_organizer")
    organizer_name = str(organizer.get("display_name") or "").strip() if isinstance(organizer, dict) else ""
    recurring_id = str(item.get("recurring_event_id") or "").strip()
    is_exception = bool(item.get("is_exception"))
    free_busy = str(item.get("free_busy_status") or "").strip().lower()
    cal_key = str(item.get("_calendar_id") or calendar_id or "primary").strip()

    body_parts = [summary] if summary else []
    meta_bits = []
    if rsvp_status:
        meta_bits.append(f"RSVP: {rsvp_status}")
    if state != "confirmed":
        meta_bits.append(f"Status: {state}")
    if all_day:
        meta_bits.append("All-day")
    if tz_final:
        meta_bits.append(f"TZ: {tz_final}")
    if meta_bits:
        body_parts.append(" | ".join(meta_bits))
    if loc:
        body_parts.append(f"Location: {loc}")
    if organizer_name:
        body_parts.append(f"Organizer: {organizer_name}")
    if meeting_url:
        body_parts.append(f"Meeting: {meeting_url}")
    if desc:
        body_parts.append(desc)

    ctx: Dict[str, Any] = {
        "surface": "calendar",
        "calendar": cal_key,
        "calendar_event_id": eid,
        "status": state,
        "state": state,
        "consumption_mode": "live_state",
    }
    if rsvp_status:
        ctx["rsvp_status"] = rsvp_status
        ctx["self_rsvp_status"] = rsvp_status
    if loc:
        ctx["location"] = loc
    if tz_final:
        ctx["timezone"] = tz_final
    if all_day:
        ctx["all_day"] = True
    if recurring_id:
        ctx["recurring_event_id"] = recurring_id
    if is_exception:
        ctx["is_exception"] = True
    if free_busy:
        ctx["free_busy_status"] = free_busy

    hash_extra: Dict[str, Any] = {
        "calendar": cal_key,
        "status": state,
        "rsvp_status": rsvp_status,
        "location": loc,
        "meeting_url": meeting_url,
        "all_day": all_day,
        "timezone": tz_final,
        "is_exception": is_exception,
        "recurring_event_id": recurring_id,
    }
    sid = f"larkcal:event:{eid if len(eid) <= 448 else sha256_text(eid)}"
    locator = str(item.get("app_link") or item.get("url") or meeting_url or "").strip() or None
    tags = ["lark", "calendar", state]
    if rsvp_status and rsvp_status != state:
        tags.append(f"rsvp:{rsvp_status}")

    return rt.make_event(
        kind="calendar_event",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=sid,
        title=summary or "Lark Calendar Event",
        text="\n\n".join(body_parts),
        signal_hint=signal_hint,
        tags=tags,
        context=ctx,
        anchors=["lark:calendar", f"calendar:{cal_key}", f"calendar_event:{eid}"],
        locator=locator,
        content_hash_extra=hash_extra,
    )


def build_task_event(
    rt: PluginRuntime,
    item: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    raw_status = str(item.get("status") or "").strip().lower()
    completed_raw = str(item.get("completed_at") or "").strip()
    is_cancelled = item.get("deleted") is True or raw_status in {"cancelled", "canceled"}
    is_done = (not is_cancelled) and (raw_status in {"done", "completed"} or bool(completed_raw and completed_raw != "0"))

    summary = str(item.get("summary") or item.get("title") or "").strip()
    desc = str(item.get("description") or "").strip()
    if is_cancelled and not summary:
        summary = "Cancelled Lark task"
    if not summary and not desc:
        return None

    now = now_override if now_override is not None else now_ms()
    guid = str(item.get("guid") or item.get("id") or item.get("task_id") or "").strip()

    due_ms, due_all_day, due_tz = _parse_lark_time(item.get("due"))
    start_ms, _, _ = _parse_lark_time(item.get("start"))
    completed_ms, _, _ = _parse_lark_time(completed_raw if completed_raw and completed_raw != "0" else None)
    updated_ms, _, _ = _parse_lark_time(item.get("updated_at"))
    created_ms, _, _ = _parse_lark_time(item.get("created_at"))

    if not guid:
        guid = sha256_text(f"{summary}|{due_ms or created_ms}")[:24]

    tasklists_raw = item.get("tasklists")
    tasklist_names: List[str] = []
    if isinstance(tasklists_raw, list):
        for tl in tasklists_raw:
            if isinstance(tl, dict):
                n = str(tl.get("name") or tl.get("title") or "").strip()
                if n:
                    tasklist_names.append(n)
            elif isinstance(tl, str) and tl.strip():
                tasklist_names.append(tl.strip())

    is_milestone = bool(item.get("is_milestone"))
    repeat_rule = str(item.get("repeat_rule") or "").strip()

    if is_cancelled:
        status_label = "cancelled"
        t_start = updated_ms or due_ms or created_ms or rt.first_seen_ms(f"larkcal:task:{guid}", now)
        t_end: Optional[int] = t_start
        valid_until = min(now - 1000, t_start)
        signal_hint = "low"
        overdue = False
    elif is_done:
        status_label = "completed"
        closed_ms = completed_ms or updated_ms or due_ms or created_ms or rt.first_seen_ms(f"larkcal:task:{guid}", now)
        t_start = closed_ms
        t_end = closed_ms
        valid_until = min(now - 1000, closed_ms)
        signal_hint = "low"
        overdue = False
    else:
        status_label = "open"
        t_start = start_ms or due_ms or updated_ms or created_ms or rt.first_seen_ms(f"larkcal:task:{guid}", now)
        t_end = due_ms if (due_ms and due_ms >= t_start) else None
        overdue = bool(due_ms and due_ms < now)
        if due_ms > now:
            valid_until = due_ms + TWO_HOURS_MS
        elif due_ms > 0:
            valid_until = now + ONE_DAY_MS
        else:
            valid_until = now + TTL_14D_MS
        signal_hint = "high" if (is_milestone or due_ms > 0) else "normal"

    due_iso = datetime.fromtimestamp(due_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if due_ms > 0 else ""
    start_iso = datetime.fromtimestamp(start_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if start_ms > 0 else ""

    body_parts = [summary] if summary else []
    meta_bits = [f"Status: {status_label}"]
    if due_iso:
        meta_bits.append(f"Due: {due_iso}")
    if start_iso:
        meta_bits.append(f"Start: {start_iso}")
    if is_milestone:
        meta_bits.append("Milestone")
    if tasklist_names:
        meta_bits.append("Lists: " + ", ".join(tasklist_names[:5]))
    body_parts.append(" | ".join(meta_bits))
    if desc:
        body_parts.append(desc)

    ctx: Dict[str, Any] = {
        "surface": "task",
        "status": status_label,
        "state": status_label,
        "due": due_iso,
        "has_due_date": due_ms > 0,
        "start": start_iso,
        "consumption_mode": "live_state",
    }
    if due_all_day:
        ctx["due_all_day"] = True
    if due_tz:
        ctx["timezone"] = due_tz
    if is_milestone:
        ctx["is_milestone"] = True
    if overdue:
        ctx["overdue"] = True
    if repeat_rule:
        ctx["repeat_rule"] = repeat_rule
    if tasklist_names:
        ctx["tasklists"] = tasklist_names[:10]

    hash_extra: Dict[str, Any] = {
        "status": status_label,
        "due": due_iso,
        "start": start_iso,
        "completed_at": completed_ms if is_done else 0,
        "is_milestone": is_milestone,
        "repeat_rule": repeat_rule,
        "tasklists": sorted(set(tasklist_names)),
    }
    sid = f"larkcal:task:{guid if len(guid) <= 448 else sha256_text(guid)}"
    tags = ["lark", "task", status_label]
    if is_milestone:
        tags.append("milestone")

    return rt.make_event(
        kind="task",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=sid,
        title=summary or "Lark Task",
        text="\n\n".join(body_parts),
        project=tasklist_names[0] if tasklist_names else None,
        project_hint=tasklist_names[0] if tasklist_names else None,
        signal_hint=signal_hint,
        tags=tags,
        context=ctx,
        anchors=["lark:task", f"status:{status_label}"],
        locator=str(item.get("url") or "").strip() or None,
        content_hash_extra=hash_extra,
    )


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "sync_calendar": True,
            "calendar_ids": [],
            "sync_tasks": True,
            "include_related_tasks": False,
            "include_declined_events": True,
            "days_back": "14",
            "days_ahead": "14",
        }
    )

    events: List[Dict[str, Any]] = []
    notes: List[str] = []
    poll_time = now_ms()
    include_declined = cfg.get("include_declined_events", True) is True

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "lark_calendar_sample.json").read_text(encoding="utf-8"))
        for item in sample.get("calendar") or []:
            ev = build_calendar_event(rt, item, now_override=poll_time)
            if ev is not None:
                events.append(ev)
        for item in sample.get("tasks") or []:
            ev = build_task_event(rt, item, now_override=poll_time)
            if ev is not None:
                events.append(ev)
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("lark-cli"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未找到 lark-cli；请安装并运行 `lark-cli auth login` 后重试。"],
        )
        return 0
    os.environ.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    os.environ.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    os.environ.setdefault("LARK_CLI_NO_PROXY_WARN", "1")

    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
        days_ahead = max(1, min(60, int(str(cfg.get("days_ahead") or "14").strip())))
    except ValueError:
        days_back, days_ahead = 14, 14

    now_utc = datetime.fromtimestamp(poll_time / 1000, tz=timezone.utc)
    start_dt = (now_utc - timedelta(days=days_back)).replace(hour=0, minute=0, second=0, microsecond=0)
    end_dt = (now_utc + timedelta(days=days_ahead)).replace(hour=23, minute=59, second=59, microsecond=0)
    start_ms = int(start_dt.timestamp() * 1000)
    end_ms = int(end_dt.timestamp() * 1000)
    start_iso = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    checkpoint = rt.load_checkpoint()
    raw_tracked_evs = checkpoint.get("tracked_events")
    tracked_events: Dict[str, Dict[str, Any]] = (
        {
            k: v
            for k, v in raw_tracked_evs.items()
            if isinstance(k, str) and k and isinstance(v, dict) and type(v.get("valid_until")) is int and v["valid_until"] > poll_time
        }
        if isinstance(raw_tracked_evs, dict)
        else {}
    )
    raw_tracked_tasks = checkpoint.get("tracked_tasks")
    tracked_tasks: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw_tracked_tasks, dict):
        for k, v in raw_tracked_tasks.items():
            if not isinstance(k, str) or not k:
                continue
            if type(v) is int and v > poll_time:
                tracked_tasks[k] = {"valid_until": v, "scope": "my"}
            elif isinstance(v, dict) and type(v.get("valid_until")) is int and v["valid_until"] > poll_time:
                scope = str(v.get("scope") or "my")
                tracked_tasks[k] = {"valid_until": v["valid_until"], "scope": scope if scope in {"my", "related"} else "my"}

    counts = {"calendar": 0, "calendar_cancelled": 0, "tasks": 0, "tasks_cancelled": 0}
    auth_needed = False
    initial_events = dict(tracked_events)
    initial_tasks = dict(tracked_tasks)
    kinds = {}
    seen_event_sids: set = set()
    seen_task_sids: set = set()

    if cfg.get("sync_calendar", True) is True:
        cal_ids = ["primary"]
        for extra_cid in parse_csv_list(cfg.get("calendar_ids")):
            if extra_cid not in cal_ids:
                cal_ids.append(extra_cid)

        completed_cals: set = set()
        returned_eids: set = set()
        for cid in cal_ids:
            if auth_needed:
                break
            if cid != "primary" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,255}", cid):
                notes.append("calendar_skipped(invalid_id)")
                continue
            cal_items: List[Dict[str, Any]] = []
            agenda_complete = True
            page_token = ""
            page_count = 0
            max_agenda_pages = 20
            first_page_failed = False

            while True:
                page_count += 1
                cmd = [
                    "lark-cli",
                    "calendar",
                    "+agenda",
                    "--as",
                    "user",
                    "--start",
                    start_iso,
                    "--end",
                    end_iso,
                    "--format",
                    "json",
                ]
                if cid != "primary":
                    cmd.extend(["--calendar-id", cid])
                if page_token:
                    if page_token.startswith("-") or len(page_token) > 512 or any(ord(c) <= 32 or ord(c) >= 127 for c in page_token):
                        agenda_complete = False
                        notes.append("calendar_incomplete(invalid_page_token)")
                        break
                    cmd.extend(["--page-token", page_token])
                rc, out, err = run_cmd_safe(cmd, timeout_s=20.0)
                parsed_cal = _parse_cli_json(out)
                page_items = _extract_list(parsed_cal, ["items", "events", "agenda"])
                if rc != 0 or page_items is None:
                    agenda_complete = False
                    reason = _classify_cli_error(rc, out, err)
                    if reason == "auth_required":
                        auth_needed = True
                    else:
                        note_prefix = "calendar_skipped" if page_count == 1 else "calendar_page_skipped"
                        notes.append(f"{note_prefix}({reason})")
                    if page_count == 1:
                        first_page_failed = True
                    break

                cal_items.extend(page_items)

                if _payload_is_truncated(parsed_cal):
                    agenda_complete = False
                    notes.append("calendar_incomplete(truncated)")

                if _payload_has_more(parsed_cal):
                    next_tok = _payload_next_page_token(parsed_cal)
                    if not next_tok or next_tok == page_token:
                        agenda_complete = False
                        notes.append("calendar_incomplete(has_more)")
                        break
                    if page_count >= max_agenda_pages:
                        agenda_complete = False
                        notes.append("calendar_incomplete(page_limit)")
                        break
                    page_token = next_tok
                    continue
                break

            if first_page_failed:
                continue

            for item in cal_items:
                eid = str(item.get("event_id") or item.get("id") or item.get("uid") or "").strip()
                rsvp = _normalize_rsvp(item.get("self_rsvp_status") or item.get("rsvp_status"))
                if rsvp in {"declined", "removed"} and not include_declined and eid not in tracked_events:
                    continue
                tracked_meta = tracked_events.get(eid) if eid else None
                tracked_ts = tracked_meta.get("t_start") if isinstance(tracked_meta, dict) else 0
                ev = build_calendar_event(
                    rt,
                    item,
                    calendar_id=cid,
                    now_override=poll_time,
                    fallback_start_ms=tracked_ts if type(tracked_ts) is int and tracked_ts > 0 else 0,
                )
                if ev is None:
                    # An unparseable event invalidates absence-based cancellations
                    # for this calendar. Other complete events can still advance.
                    if agenda_complete:
                        notes.append("calendar_incomplete(invalid_event)")
                    agenda_complete = False
                    continue
                if eid:
                    returned_eids.add(eid)
                sid = ev["provenance"]["source_id"]
                if sid in seen_event_sids:
                    continue
                seen_event_sids.add(sid)
                events.append(ev)
                counts["calendar"] += 1
                kinds[sid] = "calendar"
                if eid:
                    st = str((ev.get("context") or {}).get("status") or "")
                    if st in {"cancelled", "declined"}:
                        tracked_events.pop(eid, None)
                    elif isinstance(ev.get("valid_until"), int) and ev["valid_until"] > poll_time:
                        tracked_events[eid] = {
                            "calendar": cid,
                            "t_start": ev["t_start"],
                            "valid_until": ev["valid_until"],
                        }

            if agenda_complete:
                completed_cals.add(cid)

        # Reconcile previously tracked upcoming events that disappeared from +agenda
        # only after scanning all configured calendars, so an event moving to a later
        # calendar in the same poll is updated rather than falsely cancelled.
        # A partial, truncated, or unavailable agenda page can never imply absence.
        if not auth_needed and len(completed_cals) == len(cal_ids):
            for tracked_eid, meta in list(tracked_events.items()):
                tracked_cid = meta.get("calendar")
                if tracked_cid not in completed_cals or tracked_eid in returned_eids:
                    continue
                ts = meta.get("t_start")
                if type(ts) is int and start_ms <= ts <= end_ms:
                    cancel_ev = build_calendar_event(
                        rt,
                        {
                            "event_id": tracked_eid,
                            "status": "cancelled",
                            "deleted": True,
                            "start_time": {"timestamp": str(ts // 1000)},
                        },
                        calendar_id=str(tracked_cid or "primary"),
                        now_override=poll_time,
                    )
                    if cancel_ev is not None:
                        sid = cancel_ev["provenance"]["source_id"]
                        if sid not in seen_event_sids:
                            seen_event_sids.add(sid)
                            events.append(cancel_ev)
                            counts["calendar_cancelled"] += 1
                            kinds[sid] = "calendar_cancelled"
                    tracked_events.pop(tracked_eid, None)

    if cfg.get("sync_tasks", True) is True and not auth_needed:
        my_tasks_complete = True
        related_tasks_enabled = cfg.get("include_related_tasks", False) is True
        related_tasks_complete = related_tasks_enabled
        scoped_task_items: List[Tuple[str, Dict[str, Any]]] = []

        rc, out, err = run_cmd_safe(
            ["lark-cli", "task", "+get-my-tasks", "--as", "user", "--page-limit", "20", "--format", "json"],
            timeout_s=20.0,
        )
        parsed_my = _parse_cli_json(out)
        my_tasks = _extract_list(parsed_my, ["items", "tasks"])
        if rc == 0 and my_tasks is not None:
            if _payload_has_more(parsed_my) or _payload_is_truncated(parsed_my):
                my_tasks_complete = False
            scoped_task_items.extend(("my", item) for item in my_tasks)
        else:
            my_tasks_complete = False
            reason = _classify_cli_error(rc, out, err)
            if reason == "auth_required":
                auth_needed = True
            else:
                notes.append(f"tasks_skipped({reason})")

        if related_tasks_enabled and not auth_needed:
            rc2, out2, err2 = run_cmd_safe(
                ["lark-cli", "task", "+get-related-tasks", "--as", "user", "--page-limit", "10", "--format", "json"],
                timeout_s=20.0,
            )
            parsed_rel = _parse_cli_json(out2)
            rel_tasks = _extract_list(parsed_rel, ["items", "tasks"])
            if rc2 == 0 and rel_tasks is not None:
                if _payload_has_more(parsed_rel) or _payload_is_truncated(parsed_rel):
                    related_tasks_complete = False
                scoped_task_items.extend(("related", item) for item in rel_tasks)
            else:
                related_tasks_complete = False
                reason = _classify_cli_error(rc2, out2, err2)
                if reason == "auth_required":
                    auth_needed = True
                else:
                    notes.append(f"related_tasks_skipped({reason})")

        returned_guids: set = set()
        for scope_name, item in scoped_task_items:
            guid = str(item.get("guid") or item.get("id") or item.get("task_id") or "").strip()
            ev = build_task_event(rt, item, now_override=poll_time)
            if ev is None:
                if guid:
                    returned_guids.add(guid)
                if scope_name == "my":
                    if my_tasks_complete:
                        notes.append("tasks_incomplete(my:invalid_task)")
                    my_tasks_complete = False
                else:
                    if related_tasks_complete:
                        notes.append("tasks_incomplete(related:invalid_task)")
                    related_tasks_complete = False
                continue
            sid = ev["provenance"]["source_id"]
            if sid in seen_task_sids:
                continue
            seen_task_sids.add(sid)
            events.append(ev)
            counts["tasks"] += 1
            kinds[sid] = "tasks"
            if guid:
                returned_guids.add(guid)
                st = str((ev.get("context") or {}).get("status") or "")
                if st in {"completed", "cancelled"}:
                    tracked_tasks.pop(guid, None)
                elif isinstance(ev.get("valid_until"), int) and ev["valid_until"] > poll_time:
                    tracked_tasks[guid] = {"valid_until": ev["valid_until"], "scope": scope_name}

        # Reconcile deleted tasks only for scopes whose listing completed cleanly without `has_more`.
        if not auth_needed:
            for tracked_guid, meta in list(tracked_tasks.items()):
                if tracked_guid in returned_guids:
                    continue
                scope_name = meta.get("scope", "my")
                scope_complete = my_tasks_complete if scope_name == "my" else (related_tasks_enabled and related_tasks_complete)
                if not scope_complete:
                    continue
                cancel_task = build_task_event(
                    rt,
                    {"guid": tracked_guid, "status": "cancelled", "deleted": True},
                    now_override=poll_time,
                )
                if cancel_task is not None:
                    sid = cancel_task["provenance"]["source_id"]
                    if sid not in seen_task_sids:
                        seen_task_sids.add(sid)
                        events.append(cancel_task)
                        counts["tasks_cancelled"] += 1
                        kinds[sid] = "tasks_cancelled"
                tracked_tasks.pop(tracked_guid, None)

    events, page_after = rt.bounded_page(events, checkpoint)
    if page_after:
        notes.append("lark_calendar_rate_cap_reached")
        counts = dict.fromkeys(counts, 0)
        for ev in events:
            counts[kinds[ev["provenance"]["source_id"]]] += 1
        # Reconcile only the identities in this batch, keeping unacknowledged
        # cancellations live so a later poll can still deliver them.
        sent = {ev["provenance"]["source_id"] for ev in events}
        for prior, pending, kind in (
            (initial_events, tracked_events, "event"),
            (initial_tasks, tracked_tasks, "task"),
        ):
            for key in set(prior) | set(pending):
                token = key if len(key) <= 448 else sha256_text(key)
                if f"larkcal:{kind}:{token}" not in sent:
                    if key in prior:
                        pending[key] = prior[key]
                    else:
                        pending.pop(key, None)

    if auth_needed:
        notes.insert(0, "飞书用户态未授权或已过期，请在终端执行 `lark-cli auth login` 完成授权后重试。")

    ingest = rt.post_events(events)
    rt.save_checkpoint(
        {
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
            "counts": counts,
            "page_after": page_after,
            "tracked_events": tracked_events,
            "tracked_tasks": tracked_tasks,
        }
    )
    rt.emit_summary(
        status="auth_required" if (auth_needed and not events) else ("degraded" if notes else "ok"),
        ingest=ingest,
        notes=notes,
        extra={"counts": counts},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
