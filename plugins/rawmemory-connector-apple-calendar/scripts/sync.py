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

import calendar
import json
import platform
import re
import stat
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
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
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_size > 8 * 1024 * 1024
                or getattr(st, "st_flags", 0) & 0x40000000
                or (st.st_size > 0 and getattr(st, "st_blocks", 1) == 0)):
            return []
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    cal_name = path.stem
    events: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    method = ""
    depth = 0
    for line in _unfold_ics_lines(raw):
        boundary = line.upper()
        if current is None and boundary.startswith("METHOD:"):
            method = boundary.split(":", 1)[1].strip()
            continue
        if boundary == "END:VCALENDAR":
            method = ""
            continue
        if current is None and boundary.startswith("X-WR-CALNAME:"):
            cal_name = _unescape_ics(line.split(":", 1)[1]) or cal_name
            continue
        if boundary == "BEGIN:VEVENT":
            current = {}
            depth = 0
            continue
        if current is not None and boundary.startswith("BEGIN:"):
            depth += 1
        if depth:
            if boundary.startswith("END:"):
                depth -= 1
            continue
        if boundary == "END:VEVENT":
            if current is not None:
                if method == "CANCEL":
                    current["STATUS"] = "cancelled"
                current.setdefault("_calendar", cal_name)
                events.append(current)
            current = None
            continue
        if current is None or ":" not in line:
            continue
        prop, val = line.split(":", 1)
        key = prop.split(";", 1)[0].strip().upper()
        if key == "EXDATE":
            zone = next((p[5:].strip('"') for p in prop.split(";")[1:] if p.upper().startswith("TZID=")), "")
            current.setdefault("EXDATE", []).extend((date, zone) for date in val.split(","))
            continue
        if key in {"UID", "SUMMARY", "DESCRIPTION", "LOCATION", "DTSTART", "DTEND", "STATUS", "URL",
                   "RECURRENCE-ID", "RRULE", "SEQUENCE", "DTSTAMP", "LAST-MODIFIED"}:
            current[key] = _unescape_ics(val)
            for param in prop.split(";")[1:]:
                name, _, value = param.partition("=")
                if name.upper() == "TZID":
                    current[key + "_TZID"] = value.strip('"')
    return events


def _ics_datetime(val: str, tzid: str = "") -> datetime:
    text = str(val or "").strip()
    if re.fullmatch(r"\d{8}", text):
        dt = datetime.strptime(text, "%Y%m%d")
    elif re.fullmatch(r"\d{8}T\d{6}Z?", text):
        dt = datetime.strptime(text.rstrip("Z"), "%Y%m%dT%H%M%S")
        if text.endswith("Z"):
            dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    return dt.replace(tzinfo=ZoneInfo(tzid)) if dt.tzinfo is None and tzid else dt


def parse_ics_timestamp(val: str, fallback_ms: int, tzid: str = "") -> int:
    """Keep ISO offsets and fractions. A DATE represents local midnight, never epoch seconds."""
    try:
        return int(_ics_datetime(val, tzid).timestamp() * 1000)
    except (ValueError, OverflowError, OSError, ZoneInfoNotFoundError):
        return fallback_ms


_WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")


def _occurrences(raw: Dict[str, Any], low: int, high: int) -> List[Dict[str, Any]]:
    """Expand a bounded subset of RFC 5545 in wall time, preserving the original duration."""
    rule = str(raw["RRULE"]).strip().upper().removeprefix("RRULE:")
    parts = dict(pair.split("=", 1) for pair in rule.rstrip(";").split(";"))
    freq = parts.pop("FREQ", "")
    step = int(parts.pop("INTERVAL", "1"))
    count = int(parts.pop("COUNT")) if "COUNT" in parts else None
    zone = raw.get("DTSTART_TZID", "")
    first = _ics_datetime(raw["DTSTART"], zone)
    if raw.get("_local"):  # Calendar.app exports JS Dates in UTC, but repeats in local time.
        first = datetime.fromtimestamp(first.timestamp())
    if "UNTIL" in parts:
        high = min(high, int(_ics_datetime(parts.pop("UNTIL"), zone).timestamp() * 1000))
    week_start = _WEEKDAYS.index(parts.pop("WKST", "MO"))
    days = {_WEEKDAYS.index(d) for d in parts.pop("BYDAY").split(",")} if "BYDAY" in parts else set()
    month_days = {int(d) for d in parts.pop("BYMONTHDAY").split(",")} if "BYMONTHDAY" in parts else set()
    months = {int(m) for m in parts.pop("BYMONTH").split(",")} if "BYMONTH" in parts else set()
    if (parts or freq not in {"DAILY", "WEEKLY", "MONTHLY", "YEARLY"} or step < 1
            or (count is not None and count < 1)
            or (freq == "WEEKLY" and month_days) or any(not 1 <= abs(d) <= 31 for d in month_days)
            or any(not 1 <= m <= 12 for m in months)):
        raise ValueError("Unsupported recurrence")
    if freq == "WEEKLY" and not days:
        days = {first.weekday()}
    if freq in {"MONTHLY", "YEARLY"} and not days and not month_days:
        month_days = {first.day}
        if freq == "YEARLY" and not months:
            months = {first.month}

    excluded = {int(_ics_datetime(d, tz or zone).timestamp() * 1000) for d, tz in raw.get("EXDATE", [])}
    duration = None
    if raw.get("DTEND"):
        end = _ics_datetime(raw["DTEND"], raw.get("DTEND_TZID") or zone)
        duration = timedelta(seconds=end.timestamp() - first.timestamp())
    all_day = raw.get("_all_day") or len(raw["DTSTART"]) == 8
    if all_day:
        duration = timedelta(days=max(1, round(duration.total_seconds() / 86400))) if duration else timedelta(days=1)

    start_day = datetime.fromtimestamp(low / 1000, first.tzinfo).date()
    final_day = datetime.fromtimestamp(high / 1000, first.tzinfo).date()
    # Only a COUNT rule has to count occurrences before the window.
    offset = 0 if count is not None else max(0, (start_day - first.date()).days)
    last = (final_day - first.date()).days
    if last - offset > 36600:
        raise ValueError("Recurrence count scan too large")
    result = []
    for index in range(offset, last + 1):
        if count == 0:
            break
        date = first + timedelta(days=index)
        period = {"DAILY": index, "WEEKLY": (index + (first.weekday() - week_start) % 7) // 7,
                  "MONTHLY": (date.year - first.year) * 12 + date.month - first.month,
                  "YEARLY": date.year - first.year}[freq]
        if (period % step or (months and date.month not in months) or (days and date.weekday() not in days)
                or (month_days and date.day not in month_days
                    and date.day - calendar.monthrange(date.year, date.month)[1] - 1 not in month_days)):
            continue
        stamp = date.timestamp()
        if datetime.fromtimestamp(stamp, date.tzinfo) != date:  # skipped DST hour
            continue
        when = int(stamp * 1000)
        if when > high:
            break
        if count is not None:
            count -= 1  # EXDATE subtracts from the already counted recurrence set.
        if when < low or when in excluded:
            continue
        event = dict(raw, DTSTART=date.isoformat(), _series=True)
        if duration is not None:
            end = date + duration if all_day else datetime.fromtimestamp(stamp + duration.total_seconds(), date.tzinfo)
            event["DTEND"] = end.isoformat()
            # The computed local end inherits the start zone, not a differently zoned original DTEND.
            event.pop("DTEND_TZID", None)
        result.append(event)
    return result


def expand_recurrences(
    records: List[Dict[str, Any]], days_back: int, days_ahead: int, notes: List[str],
    *, now: Optional[int] = None, limit: int = 9000,
) -> List[Dict[str, Any]]:
    now = now_ms() if now is None else now
    low, high = now - days_back * 86400000, now + days_ahead * 86400000
    # Reserve space for all explicit records, especially cancellations and exceptions.
    events, masters = [], []
    for raw in records:
        cancelled = str(raw.get("STATUS")).strip().lower() in {"cancelled", "canceled"}
        if not raw.get("RRULE") or raw.get("RECURRENCE-ID") or cancelled:
            events.append(raw)
        else:
            masters.append(raw)
    for raw in masters:
        try:
            items = _occurrences(raw, low, high)
        except (KeyError, ValueError, OverflowError, OSError, ZoneInfoNotFoundError):
            if "calendar_recurrence_unsupported" not in notes:
                notes.append("calendar_recurrence_unsupported")
            start = parse_ics_timestamp(raw.get("DTSTART"), 0, raw.get("DTSTART_TZID", ""))
            items = [raw] if low <= start <= high else []
        if len(events) + len(items) > limit:
            notes.append("calendar_recurrence_budget_reached")
            events.extend(items[:max(0, limit - len(events))])
            break
        events.extend(items)
    return events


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
    let incomplete = false;
    function read(ev, prop, fallback = "") {{
      try {{ return ev[prop]() || fallback; }} catch (e) {{ return fallback; }}
    }}
    function iso(date) {{
      return date instanceof Date && isFinite(date.getTime()) ? date.toISOString() : "";
    }}
    const cals = app.calendars();
    for (let i = 0; i < cals.length && out.length < 300; i++) {{
      const cal = cals[i];
      const calName = read(cal, "name", "Calendar");
      let evs = [];
      try {{
        evs = cal.events.whose({{
          _and: [
            {{ startDate: {{ _greaterThanEquals: startWin }} }},
            {{ startDate: {{ _lessThanEquals: endWin }} }}
          ]
        }})();
      }} catch (e) {{ incomplete = true; }}
      const recent = evs.length;
      // Calendar returns series masters by their original start date.
      if (out.length + recent < 300) {{
        try {{
          const older = cal.events.whose({{_and: [
            {{startDate: {{_lessThan: startWin}}}}, {{recurrence: {{_contains: "FREQ="}}}}
          ]}})();
          evs = evs.concat(older);
        }} catch (e) {{ incomplete = true; }}
      }}
      for (let j = 0; j < evs.length && out.length < 300; j++) {{
        const ev = evs[j];
        try {{
          const rule = String(read(ev, "recurrence"));
          const start = read(ev, "startDate");
          if (!iso(start)) {{ incomplete = true; continue; }}
          if (j >= recent && (!rule || start >= startWin)) continue;
          const excluded = rule ? read(ev, "excludedDates", []) : [];
          out.push({{
            UID: String(read(ev, "uid")),
            STATUS: String(read(ev, "status", "confirmed")).toLowerCase(),
            SEQUENCE: Number(read(ev, "sequence", 0)),
            DTSTAMP: iso(read(ev, "stampDate")),
            SUMMARY: String(read(ev, "summary")),
            DESCRIPTION: String(read(ev, "description")),
            LOCATION: String(read(ev, "location")),
            DTSTART: iso(start),
            DTEND: iso(read(ev, "endDate")),
            RRULE: rule,
            EXDATE: excluded.map(iso).filter(Boolean).map(d => [d, ""]),
            _local: true, _all_day: rule && read(ev, "alldayEvent", false),
            _calendar: calName
          }});
        }} catch (e) {{ incomplete = true; }}
      }}
    }}
    JSON.stringify({{items: out, incomplete: incomplete || out.length >= 300}});
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=12.0)
    if rc == 124:
        return [], "apple_calendar_jxa_timeout (请在 系统设置 -> 隐私与安全性 -> 自动化 中授权访问日历，或使用 .ics 导入目录)"
    if rc != 0:
        return [], f"apple_calendar_jxa_unavailable(rc={rc})"
    try:
        items, note = _read_jxa_result(stdout, "apple_calendar")
        notes = [note] if note else []
        events = expand_recurrences(items, days_back, days_ahead, notes, limit=300)
        return events, notes[0] if notes else None
    except ValueError:
        return [], "apple_calendar_jxa_parse_error"


def _read_jxa_result(stdout: str, prefix: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    data = json.loads(stdout)
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("Invalid result")
    return items, f"{prefix}_jxa_partial" if data.get("incomplete") else None


def query_macos_reminders_jxa(
    pending: Optional[List[str]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], "apple_reminders_jxa_unavailable"
    # Never interpolate local identifiers into JXA or process arguments.
    # Only verify completion for reminders acknowledged on an earlier poll.
    jxa = """
    ObjC.import("Foundation");
    const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    const known = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)));
    const app = Application("Reminders");
    const out = [];
    const opened = new Set();
    let incomplete = false;
    function optional(r, prop) {
      try { return r[prop]() || ""; } catch (e) { return ""; }
    }
    function collect(r, listName, completed) {
      const id = String(r.id() || "");
      if (!id) { incomplete = true; return; }
      const when = completed ? optional(r, "completionDate") : null;
      const due = optional(r, "dueDate");
      const created = optional(r, "creationDate");
      out.push({
        id: id, name: String(optional(r, "name")), body: String(optional(r, "body")),
        due: due ? due.toISOString() : "",
        created: created ? created.toISOString() : "",
        list: listName, completed: completed, completedAt: when ? when.toISOString() : ""
      });
      opened.add(id);
    }
    const lists = app.lists();
    for (let i = 0; i < lists.length && out.length < 200; i++) {
      const lst = lists[i];
      let listName = "Reminders";
      try { listName = lst.name(); } catch (e) { incomplete = true; }
      let rems = [];
      try { rems = lst.reminders.whose({ completed: false })(); }
      catch (e) { incomplete = true; continue; }
      for (let j = 0; j < rems.length && out.length < 200; j++) {
        try { collect(rems[j], listName, false); } catch (e) { incomplete = true; }
      }
    }
    if (out.length >= 200) incomplete = true;
    for (const id of known) {
      if (opened.has(id)) continue;
      try {
        const item = app.reminders.byId(id);
        if (!item.exists() || !item.completed()) continue;
        collect(item, item.container().name(), true);
      } catch (e) { incomplete = true; }
    }
    JSON.stringify({items: out, incomplete: incomplete});
    """
    rc, stdout, _ = run_cmd_safe(
        ["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=12.0,
        stdin_text=json.dumps(pending or []),
    )
    if rc != 0:
        return [], f"apple_reminders_jxa_unavailable(rc={rc})"
    try:
        return _read_jxa_result(stdout, "apple_reminders")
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
    status = str(raw.get("STATUS") or "confirmed").strip().lower()
    if status in {"cancelled", "canceled"}:
        status = "cancelled"
        summary = summary or "Cancelled event"
    if not summary and not desc:
        return None
    if summary.lower() in _CAL_PLACEHOLDER_SUMMARIES and not desc and not loc:
        return None
    now = now_override if now_override is not None else now_ms()
    start_raw = str(raw.get("DTSTART") or raw.get("RECURRENCE-ID") or "")
    tzid = str(raw.get("DTSTART_TZID") or raw.get("RECURRENCE-ID_TZID") or "")
    t_start = parse_ics_timestamp(start_raw, 0, tzid)
    known_start = raw.get("_known_start")
    if not start_raw and status == "cancelled" and type(known_start) is int:
        t_start = known_start
    if t_start <= 0:
        return None
    t_end_raw = str(raw.get("DTEND") or "")
    if not t_end_raw and re.fullmatch(r"\d{8}", start_raw):
        t_end_raw = (datetime.strptime(start_raw, "%Y%m%d") + timedelta(days=1)).strftime("%Y%m%d")
    t_end = parse_ics_timestamp(t_end_raw, t_start, str(raw.get("DTEND_TZID") or tzid)) if t_end_raw else None
    if t_end is not None and t_end < t_start:
        t_end = t_start
    cal_name = str(raw.get("_calendar") or "Calendar").strip()
    uid = str(raw.get("UID") or "").strip() or sha256_text(f"{cal_name}|{summary}|{t_start}")[:24]

    # Carry forward the first 0.1-compatible ID on reschedule. Recurring overrides
    # identify the original occurrence even when its new start is a different day.
    occurrence = str(raw.get("RECURRENCE-ID") or "").strip()
    stable_start = t_start
    if type(known_start) is int and status == "cancelled":
        stable_start = known_start
    elif occurrence:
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
        source_id=f"cal:{uid if len(uid) <= 448 else sha256_text(uid)}:{stable_start}",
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


def fold_events(
    rt: PluginRuntime,
    records: List[Dict[str, Any]],
    first_starts: Dict[str, int],
    versions: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Choose one event per occurrence, even when files arrive out of order.

    RFC 5546 section 3.2.5 permits cancellations with no summary or start date.
    Resolve those against the original UID and previously observed instances.
    Store only hashes, occurrence times and version numbers in the checkpoint.
    """
    selected: Dict[str, Dict[str, Any]] = {}

    def is_cancelled(raw: Dict[str, Any]) -> bool:
        return str(raw.get("STATUS") or "").strip().lower() in {"cancelled", "canceled"}

    # First discover IDs from ordinary invitations, then apply cancellations
    # by sequence and stamp. A higher revision can reopen a cancelled event.
    for raw in sorted(records, key=lambda r: (is_cancelled(r), bool(r.get("RECURRENCE-ID")))):
        uid = str(raw.get("UID") or "").strip()
        uid_key = sha256_text(uid)
        cancelled = is_cancelled(raw)
        seq = str(raw.get("SEQUENCE") or "0").strip()
        if not re.fullmatch(r"[0-9]{1,10}", seq):
            continue
        stamp = parse_ics_timestamp(str(raw.get("DTSTAMP") or raw.get("LAST-MODIFIED") or ""), 0)
        rank = [int(seq), stamp, int(cancelled)]
        saved = versions.get(uid_key) if uid else None
        slots = saved if isinstance(saved, dict) else {}
        updates = [raw]
        if uid and cancelled and not raw.get("RECURRENCE-ID"):
            known = {int(slot) for slot in slots if re.fullmatch(r"[0-9]{1,16}", slot)}
            if uid_key in first_starts:
                known.add(first_starts[uid_key])
            if known:
                updates = [dict(raw, _known_start=start) for start in sorted(known)]
        for update in updates:
            event = build_cal_event(rt, update, first_starts=first_starts)
            if event is None:
                continue
            source_id = event["provenance"]["source_id"]
            if uid:
                slot = source_id.rsplit(":", 1)[-1]
                previous = slots.get(slot)
                if (isinstance(previous, list) and len(previous) == 3
                        and all(type(n) is int for n in previous) and rank < previous):
                    continue
                slots[slot] = rank
                versions[uid_key] = slots
            selected[source_id] = event
    return list(selected.values())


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
    lst = str(raw.get("list") or "Reminders").strip()
    rid = str(raw.get("id") or "").strip() or sha256_text(f"{lst}|{name}")[:24]
    t_start = (parse_iso_to_ms(due_raw, 0) or parse_iso_to_ms(raw.get("created"), 0)
               or rt.first_seen_ms(f"rem:{rid}", now))
    text = name + (f"\n\n{body}" if body else "")
    completed = raw.get("completed") is True
    valid_until = (min(now-1000, parse_iso_to_ms(raw.get("completedAt"), now))
                   if completed else max(t_start, now) + TTL_14D_MS)
    signal_hint = "low" if completed else ("high" if due_raw else "normal")
    state = {"status": "completed"} if completed else {}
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
        context={"list": lst, "due": due_raw, **state},
        anchors=[f"reminder:{lst}"],
        content_hash_extra={"list": lst, "due": due_raw, **state},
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
    checkpoint = {} if rt.is_fixture_mode else rt.load_checkpoint()
    saved = checkpoint.get("first_starts")
    previous = checkpoint.get("open_reminders")
    poll_time = now_ms()
    open_ids = {
        k: v for k, v in previous.items() if isinstance(k, str) and k and type(v) is int and v > poll_time
    } if isinstance(previous, dict) else {}
    first_starts = {
        k: v for k, v in saved.items() if type(v) is int and v > 0
    } if isinstance(saved, dict) else {}

    records: List[Dict[str, Any]] = []
    versions = checkpoint.get("calendar_versions")
    versions = versions if isinstance(versions, dict) else {}
    if rt.is_fixture_mode:
        for ics_path in iter_files_limited(rt.fixture_dir, [".ics"], max_files=50):
            records.extend(parse_ics_file(ics_path))
        events = fold_events(rt, records, first_starts, versions)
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
    for i, root in enumerate(ics_roots):
        if i and (root.is_symlink() or not root.is_dir()):
            notes.append("ics_directory_unavailable")
            continue
        for n, ics_path in enumerate(iter_files_limited(root, [".ics"], max_files=201)):
            if n >= 200:
                notes.append("ics_scan_budget_reached")
                break
            records.extend(parse_ics_file(ics_path))
    ics_count = len(records)
    records = expand_recurrences(records, days_back, days_ahead, notes, now=poll_time)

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
            records.append(raw)
            jxa_cal_count += 1
    events = fold_events(rt, records, first_starts, versions)

    # 3. Optional macOS Apple Reminders JXA
    rem_count = 0
    reminder_offset = checkpoint.get("reminder_offset")
    if type(reminder_offset) is not int or reminder_offset < 0:
        reminder_offset = 0
    if cfg.get("include_reminders", False) is True:
        waiting = sorted(open_ids)
        if len(waiting) > 200:
            reminder_offset %= len(waiting)
            waiting = waiting[reminder_offset:] + waiting[:reminder_offset]
            reminder_offset = (reminder_offset + 200) % len(waiting)
            notes.append("reminder_completion_budget_reached")
        raw_rems, note = query_macos_reminders_jxa(waiting[:200])
        if note:
            notes.append(note)
        for raw in raw_rems:
            rid = str(raw.get("id") or "").strip()
            if raw.get("completed") is True and rid not in open_ids:
                continue
            ev = build_reminder_event(rt, raw)
            if ev is not None:
                events.append(ev)
                rem_count += 1
                if rid and raw.get("completed") is True:
                    open_ids.pop(rid, None)
                elif rid:
                    open_ids[rid] = ev["valid_until"]

    ingest = rt.post_events(events)
    rt.save_checkpoint({
        "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
        "ics": ics_count, "jxa_cal": jxa_cal_count, "reminders": rem_count,
        "first_starts": first_starts, "calendar_versions": versions,
        "open_reminders": open_ids, "reminder_offset": reminder_offset,
    })
    rt.emit_summary(
        status="degraded" if notes else "ok",
        ingest=ingest,
        notes=notes,
        extra={"counts": {"ics": ics_count, "apple_calendar": jxa_cal_count, "reminders": rem_count}},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
