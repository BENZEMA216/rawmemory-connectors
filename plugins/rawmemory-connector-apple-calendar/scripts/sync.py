#!/usr/bin/env python3
"""Apple Calendar / Reminders & RFC 5545 .ics connector for Raw Memory (`calendar.local`).

Upgraded for v2 Context Contract (`consumption_mode: live_state`, `default_ttl_hours: 336`):
  - Emits deterministic `provenance.content_hash` so edited summaries, locations,
    schedules, or status updates refresh cleanly on re-sync.
  - Sets `valid_until = t_end + 2h` for calendar events so past meetings automatically
    exit live working context while upcoming 14-day meetings remain live.
  - Emits `signal_hint` and `project_hint` (calendar / reminder list name).
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    is_low_signal_empty,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-apple-calendar"
SOURCE_NS = "calendar.local"
DEFAULT_PRIVACY = "shareable"
ONE_HOUR_MS = 3600 * 1000
TWO_HOURS_MS = 2 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
_CAL_PLACEHOLDER_SUMMARIES = frozenset({"untitled", "new event", "untitled event", "未命名", "新建日程"})
_REM_PLACEHOLDER_NAMES = frozenset({"untitled", "new reminder", "todo", "tbd", "未命名", "新建提醒"})


def _unfold_ics_lines(raw_text: str) -> List[str]:
    """Unfold RFC 5545 continuation lines starting with space or tab."""
    out: List[str] = []
    for line in raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith((" ", "\t")) and out:
            out[-1] += line[1:]
        else:
            out.append(line)
    return out


def _unescape_ics(val: str) -> str:
    return (
        val.replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
        .strip()
    )


def parse_ics_file(path: Path) -> List[Dict[str, Any]]:
    """Minimal pure-stdlib RFC 5545 VEVENT parser."""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    cal_name = path.stem
    events: List[Dict[str, Any]] = []
    current: Optional[Dict[str, str]] = None

    for line in _unfold_ics_lines(raw):
        if line.startswith("X-WR-CALNAME:"):
            cal_name = _unescape_ics(line.split(":", 1)[1]) or cal_name
            continue
        if line == "BEGIN:VEVENT":
            current = {}
            continue
        if line == "END:VEVENT":
            if current is not None:
                current.setdefault("_calendar", cal_name)
                events.append(current)
            current = None
            continue
        if current is None or ":" not in line:
            continue
        prop, val = line.split(":", 1)
        key = prop.split(";", 1)[0].strip().upper()
        if key in {"UID", "SUMMARY", "DESCRIPTION", "LOCATION", "DTSTART", "DTEND", "STATUS", "URL",
                   "RECURRENCE-ID", "RRULE", "SEQUENCE"}:
            current[key] = _unescape_ics(val)
            for param in prop.split(";")[1:]:
                name, _, value = param.partition("=")
                if name.upper() == "TZID":
                    current[key + "_TZID"] = value.strip('"')
    return events


def parse_ics_timestamp(val: str, fallback_ms: int, tzid: str = "") -> int:
    """Keep ISO offsets and fractions. A DATE represents local midnight, never epoch seconds."""
    text = str(val or "").strip()
    if not text:
        return fallback_ms
    try:
        if re.fullmatch(r"\d{8}", text):
            dt = datetime.strptime(text, "%Y%m%d")
        elif re.fullmatch(r"\d{8}T\d{6}Z?", text):
            dt = datetime.strptime(text.rstrip("Z"), "%Y%m%dT%H%M%S")
            if text.endswith("Z"):
                dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        if dt.tzinfo is None and tzid:
            dt = dt.replace(tzinfo=ZoneInfo(tzid))
        return int(dt.timestamp() * 1000)
    except (ValueError, OverflowError, OSError, ZoneInfoNotFoundError):
        return fallback_ms


def query_macos_calendar_jxa(days_back: int, days_ahead: int) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Query Apple Calendar safely via JXA with hard timeout; returns (events, note)."""
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], None
    jxa = f"""
    const app = Application("Calendar");
    const now = new Date();
    const startWin = new Date(now.getTime() - {days_back} * 86400000);
    const endWin = new Date(now.getTime() + {days_ahead} * 86400000);
    const out = [];
    const cals = app.calendars();
    for (let i = 0; i < cals.length && out.length < 300; i++) {{
      const cal = cals[i];
      let calName = "Calendar";
      try {{ calName = cal.name(); }} catch (e) {{}}
      let evs = [];
      try {{
        evs = cal.events.whose({{
          _and: [
            {{ startDate: {{ _greaterThanEquals: startWin }} }},
            {{ startDate: {{ _lessThanEquals: endWin }} }}
          ]
        }})();
      }} catch (e) {{ continue; }}
      for (let j = 0; j < evs.length && out.length < 300; j++) {{
        const ev = evs[j];
        try {{
          out.push({{
            UID: String(ev.uid() || ""),
            SUMMARY: String(ev.summary() || ""),
            DESCRIPTION: String(ev.description() || ""),
            LOCATION: String(ev.location() || ""),
            DTSTART: ev.startDate() ? ev.startDate().toISOString() : "",
            DTEND: ev.endDate() ? ev.endDate().toISOString() : "",
            _calendar: calName
          }});
        }} catch (e) {{}}
      }}
    }}
    JSON.stringify(out);
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=12.0)
    if rc == 124:
        return [], "apple_calendar_jxa_timeout (请在 系统设置 -> 隐私与安全性 -> 自动化 中授权访问日历，或使用 .ics 导入目录)"
    if rc != 0:
        return [], f"apple_calendar_jxa_unavailable(rc={rc})"
    try:
        parsed = json.loads(stdout.strip() or "[]")
        return [x for x in parsed if isinstance(x, dict)], None
    except ValueError:
        return [], "apple_calendar_jxa_parse_error"


def query_macos_reminders_jxa() -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], None
    jxa = """
    const app = Application("Reminders");
    const out = [];
    const lists = app.lists();
    for (let i = 0; i < lists.length && out.length < 200; i++) {
      const lst = lists[i];
      let listName = "Reminders";
      try { listName = lst.name(); } catch (e) {}
      let rems = [];
      try { rems = lst.reminders.whose({ completed: false })(); } catch (e) { continue; }
      for (let j = 0; j < rems.length && out.length < 200; j++) {
        const r = rems[j];
        try {
          out.push({
            id: String(r.id() || ""),
            name: String(r.name() || ""),
            body: String(r.body() || ""),
            due: r.dueDate() ? r.dueDate().toISOString() : "",
            created: r.creationDate() ? r.creationDate().toISOString() : "",
            list: listName
          });
        } catch (e) {}
      }
    }
    JSON.stringify(out);
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=12.0)
    if rc != 0:
        return [], f"apple_reminders_jxa_unavailable(rc={rc})"
    try:
        parsed = json.loads(stdout.strip() or "[]")
        return [x for x in parsed if isinstance(x, dict)], None
    except ValueError:
        return [], "apple_reminders_jxa_parse_error"


def build_cal_event(
    rt: PluginRuntime,
    raw: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
    first_starts: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Any]]:
    summary = str(raw.get("SUMMARY") or "").strip()
    desc = str(raw.get("DESCRIPTION") or "").strip()
    loc = str(raw.get("LOCATION") or "").strip()
    if not summary and not desc:
        return None
    if summary.lower() in _CAL_PLACEHOLDER_SUMMARIES and not desc and not loc:
        return None
    now = now_override if now_override is not None else now_ms()
    start_raw = str(raw.get("DTSTART") or raw.get("RECURRENCE-ID") or "")
    tzid = str(raw.get("DTSTART_TZID") or raw.get("RECURRENCE-ID_TZID") or "")
    t_start = parse_ics_timestamp(start_raw, 0, tzid)
    if t_start <= 0:
        return None
    t_end_raw = str(raw.get("DTEND") or "")
    if not t_end_raw and re.fullmatch(r"\d{8}", start_raw):
        t_end_raw = (datetime.strptime(start_raw, "%Y%m%d") + timedelta(days=1)).strftime("%Y%m%d")
    t_end = parse_ics_timestamp(t_end_raw, t_start, str(raw.get("DTEND_TZID") or tzid)) if t_end_raw else None
    if t_end is not None and t_end < t_start:
        t_end = t_start
    cal_name = str(raw.get("_calendar") or "Calendar").strip()
    status = str(raw.get("STATUS") or "confirmed").strip().lower()
    uid = str(raw.get("UID") or "").strip() or sha256_text(f"{cal_name}|{summary}|{t_start}")[:24]

    # Carry forward the first 0.1-compatible ID on reschedule. Recurring overrides
    # identify the original occurrence even when its new start is a different day.
    occurrence = str(raw.get("RECURRENCE-ID") or "").strip()
    stable_start = t_start
    if occurrence:
        stable_start = parse_ics_timestamp(occurrence, 0, str(raw.get("RECURRENCE-ID_TZID") or tzid))
        if stable_start <= 0:
            return None
    elif first_starts is not None and not raw.get("RRULE") and not raw.get("_series"):
        stable_start = first_starts.setdefault(sha256_text(uid), t_start)

    effective_end = t_end if t_end is not None else (t_start + ONE_HOUR_MS)
    if status == "cancelled":
        valid_until = min(t_start, now - 1000)
        signal_hint = "low"
    else:
        valid_until = effective_end + TWO_HOURS_MS
        signal_hint = "high" if (desc or loc) else "normal"

    lines = [summary] if summary else []
    if loc:
        lines.append(f"Location: {loc}")
    if desc:
        lines.append(desc)

    return rt.make_event(
        kind="calendar_event",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=f"cal:{uid}:{stable_start}",
        title=summary or "Calendar Event",
        text="\n\n".join(lines),
        project=cal_name,
        project_hint=cal_name,
        signal_hint=signal_hint,
        tags=["calendar", cal_name, *([status] if status != "confirmed" else [])],
        context={"calendar": cal_name, "location": loc, "status": status},
        anchors=[f"calendar:{cal_name}"],
        locator=str(raw.get("URL") or "") or None,
        content_hash_extra={"calendar": cal_name, "location": loc, "status": status},
    )


def build_reminder_event(
    rt: PluginRuntime,
    raw: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    name = str(raw.get("name") or "").strip()
    body = str(raw.get("body") or "").strip()
    if not name and not body:
        return None
    if not body and name.lower() in _REM_PLACEHOLDER_NAMES:
        return None
    now = now_override if now_override is not None else now_ms()
    due_raw = str(raw.get("due") or "").strip()
    t_start = parse_iso_to_ms(due_raw or raw.get("created"), now)
    lst = str(raw.get("list") or "Reminders").strip()
    rid = str(raw.get("id") or "").strip() or sha256_text(f"{lst}|{name}")[:24]
    text = name + (f"\n\n{body}" if body else "")
    valid_until = max(t_start, now) + TTL_14D_MS
    signal_hint = "high" if due_raw else "normal"
    return rt.make_event(
        kind="reminder",
        t_start=t_start,
        valid_until=valid_until,
        source_id=f"rem:{rid}",
        title=name or "Reminder",
        text=text,
        project=lst,
        project_hint=lst,
        signal_hint=signal_hint,
        tags=["reminder", lst],
        context={"list": lst, "due": due_raw},
        anchors=[f"reminder:{lst}"],
        content_hash_extra={"list": lst, "due": due_raw},
    )


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "use_apple_calendar_jxa": True,
            "include_reminders": False,
            "ics_dirs": [],
            "days_back": "30",
            "days_ahead": "14",
        }
    )

    events: List[Dict[str, Any]] = []
    notes: List[str] = []
    saved = {} if rt.is_fixture_mode else rt.load_checkpoint().get("first_starts")
    first_starts = {
        k: v for k, v in saved.items() if type(v) is int and v > 0
    } if isinstance(saved, dict) else {}

    if rt.is_fixture_mode:
        for ics_path in iter_files_limited(rt.fixture_dir, [".ics"], max_files=50):
            for raw in parse_ics_file(ics_path):
                ev = build_cal_event(rt, raw, first_starts=first_starts)
                if ev is not None:
                    events.append(ev)
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    try:
        days_back = max(1, min(365, int(str(cfg.get("days_back") or "30").strip())))
        days_ahead = max(1, min(180, int(str(cfg.get("days_ahead") or "14").strip())))
    except ValueError:
        days_back, days_ahead = 30, 14

    # 1. Local .ics folders (inbox + user-configured)
    ics_roots = [rt.data_dir / "inbox" / "calendar"]
    for raw_dir in parse_csv_list(cfg.get("ics_dirs")):
        ics_roots.append(Path(raw_dir).expanduser())
    ics_count = 0
    for root in ics_roots:
        for ics_path in iter_files_limited(root, [".ics"], max_files=200):
            for raw in parse_ics_file(ics_path):
                ev = build_cal_event(rt, raw, first_starts=first_starts)
                if ev is not None:
                    events.append(ev)
                    ics_count += 1

    # 2. Optional macOS Apple Calendar JXA
    jxa_cal_count = 0
    if cfg.get("use_apple_calendar_jxa", True) is True:
        raw_evs, note = query_macos_calendar_jxa(days_back, days_ahead)
        if note:
            notes.append(note)
        uids = [entry.get("UID") for entry in raw_evs]
        for raw in raw_evs:
            if raw.get("UID") and uids.count(raw["UID"]) > 1:
                raw["_series"] = True
            ev = build_cal_event(rt, raw, first_starts=first_starts)
            if ev is not None:
                events.append(ev)
                jxa_cal_count += 1

    # 3. Optional macOS Apple Reminders JXA
    rem_count = 0
    if cfg.get("include_reminders", False) is True:
        raw_rems, note = query_macos_reminders_jxa()
        if note:
            notes.append(note)
        for raw in raw_rems:
            ev = build_reminder_event(rt, raw)
            if ev is not None:
                events.append(ev)
                rem_count += 1

    ingest = rt.post_events(events)
    rt.save_checkpoint({
        "last_sync_ms": now_ms(), "ics": ics_count, "jxa_cal": jxa_cal_count, "reminders": rem_count,
        "first_starts": first_starts,
    })
    rt.emit_summary(
        status="ok",
        ingest=ingest,
        notes=notes,
        extra={"counts": {"ics": ics_count, "apple_calendar": jxa_cal_count, "reminders": rem_count}},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
