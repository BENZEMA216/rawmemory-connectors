#!/usr/bin/env python3
"""Apple Calendar / Reminders & RFC 5545 .ics connector for Raw Memory (`calendar.local`).

Upgraded for v2 Context Contract (`consumption_mode: live_state`, `default_ttl_hours: 336`):
  - Emits deterministic `provenance.content_hash` so edited summaries, locations,
    schedules, RSVP, or status updates refresh cleanly on re-sync.
  - Sets `valid_until = t_end + 2h` for calendar events so past meetings automatically
    exit live working context while upcoming 14-day meetings remain live.
  - Supports complex RFC 5545 recurrences: ordinal `BYDAY` (`2MO`, `-1FR`, `4TH`),
    `BYSETPOS` (`1`, `-1`, etc.), `EXDATE`, `RECURRENCE-ID`, DST wall-time preservation,
    and macOS Calendar JXA 12-hour locale `UNTIL` strings (e.g. `20240604T40000\u202fAMZ`).
  - Zero-prompt macOS EventKit fast path when Full Access (`status == 3`) is already granted,
    with seamless fallback to bulk-property-optimized JXA and holiday-calendar noise filtering.
  - Tracks Apple Reminders reschedules, completions, and confirmed deletions (`cancelled`).
"""

from __future__ import annotations

import calendar
import json
import platform
import re
import shutil
import stat
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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
ONE_DAY_MS = 24 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
MAX_CHECKPOINT_FIRST_STARTS = 5000
MAX_CHECKPOINT_VERSION_UIDS = 5000
MAX_CHECKPOINT_SLOTS_PER_UID = 64

_CAL_PLACEHOLDER_SUMMARIES = frozenset({"untitled", "new event", "untitled event", "未命名", "新建日程"})
_REM_PLACEHOLDER_NAMES = frozenset({"untitled", "new reminder", "todo", "tbd", "未命名", "新建提醒"})
_WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
_BYDAY_TOKEN_RE = re.compile(r"^([+-]?\d+)?(MO|TU|WE|TH|FR|SA|SU)$")
# macOS Calendar.app JXA sometimes formats UNTIL in 12-hour locale clock with narrow NBSP + AMZ/PMZ:
# e.g. `20210830T102959\u202fAMZ`, `20240604T40000\u202fAMZ`, `20240604T123000 PMZ`.
_MACOS_LOCALE_UNTIL_RE = re.compile(
    r"^(\d{8})T(\d{1,2})(\d{2})(\d{2})[\s\u00a0\u202f]*(AM|PM)(Z?)$",
    re.IGNORECASE,
)
_HOLIDAY_CALENDAR_RE = re.compile(
    r"(?:^|\b)(?:us\s+holidays|holidays(?:\s+in\b.*)?|public\s+holidays|"
    r"national\s+holidays|bank\s+holidays|statutory\s+holidays|"
    r"china\s+holidays|chinese\s+holidays|uk\s+holidays|canada\s+holidays|"
    r"japan\s+holidays|australian?\s+holidays|holidays)(?:\b|$)"
    r"|中国大陆节假日|法定节假日|公共节假日|香港公[众眾]假期|台[湾灣]假期|日本[の的]祝日|节假日",
    re.IGNORECASE,
)
_BIRTHDAY_CALENDAR_RE = re.compile(r"^(?:birthdays|生日)$", re.IGNORECASE)


def is_holiday_calendar_name(name: str) -> bool:
    return bool(_HOLIDAY_CALENDAR_RE.search(str(name or "").strip()))


def is_birthday_calendar_name(name: str) -> bool:
    return bool(_BIRTHDAY_CALENDAR_RE.match(str(name or "").strip()))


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
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_size > 8 * 1024 * 1024
            or getattr(st, "st_flags", 0) & 0x40000000
            or (st.st_size > 0 and getattr(st, "st_blocks", 1) == 0)
        ):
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
            current.setdefault("EXDATE", []).extend((d.strip(), zone) for d in val.split(",") if d.strip())
            continue
        if key in {
            "UID",
            "SUMMARY",
            "DESCRIPTION",
            "LOCATION",
            "DTSTART",
            "DTEND",
            "STATUS",
            "URL",
            "RECURRENCE-ID",
            "RRULE",
            "SEQUENCE",
            "DTSTAMP",
            "LAST-MODIFIED",
        }:
            current[key] = _unescape_ics(val)
            for param in prop.split(";")[1:]:
                name, _, value = param.partition("=")
                if name.upper() == "TZID":
                    current[key + "_TZID"] = value.strip('"')
    return events


def _normalize_ics_datetime_text(val: str) -> str:
    """Normalize standard RFC 5545 timestamps and macOS Calendar 12-hour locale UNTIL strings."""
    text = str(val or "").strip()
    m = _MACOS_LOCALE_UNTIL_RE.match(text)
    if m:
        ymd, hour_s, minute_s, second_s, ampm, z_flag = m.groups()
        hour = int(hour_s)
        minute = int(minute_s)
        second = int(second_s)
        if not (1 <= hour <= 12 and 0 <= minute <= 59 and 0 <= second <= 59):
            raise ValueError(f"Invalid 12-hour ICS timestamp: {text!r}")
        if ampm.upper() == "AM":
            hour24 = 0 if hour == 12 else hour
        else:
            hour24 = 12 if hour == 12 else hour + 12
        return f"{ymd}T{hour24:02d}{minute:02d}{second:02d}{z_flag.upper()}"
    return text


def _ics_datetime(val: str, tzid: str = "") -> datetime:
    text = _normalize_ics_datetime_text(val)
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


def _parse_byday(raw_byday: str, freq: str) -> List[Tuple[Optional[int], int]]:
    specs: List[Tuple[Optional[int], int]] = []
    for token in raw_byday.split(","):
        tok = token.strip().upper()
        m = _BYDAY_TOKEN_RE.match(tok)
        if not m:
            raise ValueError(f"Unsupported BYDAY token: {tok!r}")
        ord_raw, day_code = m.groups()
        wd = _WEEKDAYS.index(day_code)
        if ord_raw is None:
            specs.append((None, wd))
            continue
        ord_n = int(ord_raw)
        if ord_n == 0 or abs(ord_n) > 53 or freq in {"DAILY", "WEEKLY"}:
            raise ValueError(f"Invalid BYDAY ordinal {ord_n} for {freq}")
        specs.append((ord_n, wd))
    if not specs:
        raise ValueError("Empty BYDAY")
    return specs


def _apply_bysetpos(cands: List[date], setpos: Optional[List[int]]) -> List[date]:
    if not setpos or not cands:
        return cands
    chosen: Set[date] = set()
    total = len(cands)
    for pos in setpos:
        idx = pos - 1 if pos > 0 else total + pos
        if 0 <= idx < total:
            chosen.add(cands[idx])
    return sorted(chosen)


def _month_candidates(
    year: int,
    month: int,
    month_days: Set[int],
    byday: List[Tuple[Optional[int], int]],
) -> List[date]:
    days_in_month = calendar.monthrange(year, month)[1]
    day_set: Optional[Set[int]] = None

    if month_days:
        resolved_md: Set[int] = set()
        for d in month_days:
            actual = d if d > 0 else days_in_month + 1 + d
            if 1 <= actual <= days_in_month:
                resolved_md.add(actual)
        day_set = resolved_md

    if byday:
        resolved_bd: Set[int] = set()
        by_weekday: Dict[int, List[int]] = {wd: [] for wd in range(7)}
        first_wd = date(year, month, 1).weekday()
        for day_num in range(1, days_in_month + 1):
            by_weekday[(first_wd + day_num - 1) % 7].append(day_num)
        for ord_n, wd in byday:
            matches = by_weekday[wd]
            if ord_n is None:
                resolved_bd.update(matches)
            elif ord_n > 0:
                if ord_n <= len(matches):
                    resolved_bd.add(matches[ord_n - 1])
            else:
                if -ord_n <= len(matches):
                    resolved_bd.add(matches[ord_n])
        day_set = resolved_bd if day_set is None else (day_set & resolved_bd)

    if not day_set:
        return []
    return [date(year, month, d) for d in sorted(day_set)]


def _year_candidates_without_months(
    year: int,
    month_days: Set[int],
    byday: List[Tuple[Optional[int], int]],
) -> List[date]:
    jan1 = date(year, 1, 1)
    days_in_year = 366 if calendar.isleap(year) else 365
    all_dates = [jan1 + timedelta(days=offset) for offset in range(days_in_year)]

    by_weekday: Dict[int, List[date]] = {wd: [] for wd in range(7)}
    for d in all_dates:
        by_weekday[d.weekday()].append(d)

    chosen: Set[date] = set()
    for ord_n, wd in byday:
        matches = by_weekday[wd]
        if ord_n is None:
            chosen.update(matches)
        elif ord_n > 0:
            if ord_n <= len(matches):
                chosen.add(matches[ord_n - 1])
        else:
            if -ord_n <= len(matches):
                chosen.add(matches[ord_n])

    if month_days:
        filtered: Set[date] = set()
        for d in chosen:
            dim = calendar.monthrange(d.year, d.month)[1]
            if d.day in month_days or (d.day - dim - 1) in month_days:
                filtered.add(d)
        chosen = filtered

    return sorted(chosen)


def _occurrences(raw: Dict[str, Any], low: int, high: int) -> List[Dict[str, Any]]:
    """Expand RFC 5545 DAILY/WEEKLY/MONTHLY/YEARLY rules in wall time.

    Supports INTERVAL, COUNT, UNTIL (including macOS Calendar 12-hour locale AMZ/PMZ),
    WKST, plain & ordinal BYDAY (e.g. `2MO`, `-1FR`, `4TH`), BYMONTHDAY, BYMONTH,
    BYSETPOS, EXDATE, and DST wall-time preservation.
    """
    rule = str(raw["RRULE"]).strip().upper().removeprefix("RRULE:")
    parts: Dict[str, str] = {}
    for pair in rule.rstrip(";").split(";"):
        if not pair.strip():
            continue
        if "=" not in pair:
            raise ValueError("Malformed RRULE segment")
        k, v = pair.split("=", 1)
        parts[k.strip()] = v.strip()

    freq = parts.pop("FREQ", "")
    step = int(parts.pop("INTERVAL", "1"))
    count = int(parts.pop("COUNT")) if "COUNT" in parts else None
    zone = raw.get("DTSTART_TZID", "")
    first = _ics_datetime(raw["DTSTART"], zone)
    if raw.get("_local"):  # Calendar.app exports JS Dates in UTC, but repeats in local time.
        first = datetime.fromtimestamp(first.timestamp())

    if "UNTIL" in parts:
        until_raw = parts.pop("UNTIL")
        until_dt = _ics_datetime(until_raw, zone)
        if re.fullmatch(r"\d{8}", until_raw.strip()):
            until_dt = until_dt + timedelta(hours=23, minutes=59, seconds=59)
        high = min(high, int(until_dt.timestamp() * 1000))

    week_start = _WEEKDAYS.index(parts.pop("WKST", "MO"))
    byday = _parse_byday(parts.pop("BYDAY"), freq) if "BYDAY" in parts else []
    month_days = {int(d) for d in parts.pop("BYMONTHDAY").split(",")} if "BYMONTHDAY" in parts else set()
    months = {int(m) for m in parts.pop("BYMONTH").split(",")} if "BYMONTH" in parts else set()
    bysetpos: Optional[List[int]] = None
    if "BYSETPOS" in parts:
        bysetpos = [int(p) for p in parts.pop("BYSETPOS").split(",")]
        if not bysetpos or any(p == 0 or abs(p) > 366 for p in bysetpos):
            raise ValueError("Invalid BYSETPOS")

    if (
        parts
        or freq not in {"DAILY", "WEEKLY", "MONTHLY", "YEARLY"}
        or step < 1
        or (count is not None and count < 1)
        or (freq == "WEEKLY" and month_days)
        or any(not 1 <= abs(d) <= 31 for d in month_days)
        or any(not 1 <= m <= 12 for m in months)
    ):
        raise ValueError("Unsupported recurrence")

    if freq == "WEEKLY" and not byday:
        byday = [(None, first.weekday())]
    if freq == "MONTHLY" and not byday and not month_days:
        month_days = {first.day}
    if freq == "YEARLY" and not byday and not month_days:
        month_days = {first.day}
        if not months:
            months = {first.month}
    if freq == "YEARLY" and month_days and not byday and not months:
        months = {first.month}

    excluded: Set[int] = set()
    excluded_dates: Set[date] = set()
    for d_str, tz in raw.get("EXDATE", []):
        ex_dt = _ics_datetime(d_str, tz or zone)
        if raw.get("_local"):
            ex_dt = datetime.fromtimestamp(ex_dt.timestamp())
        elif first.tzinfo is not None and ex_dt.tzinfo is not None:
            ex_dt = ex_dt.astimezone(first.tzinfo)
        excluded.add(int(ex_dt.timestamp() * 1000))
        excluded_dates.add(ex_dt.date())

    duration = None
    if raw.get("DTEND"):
        end = _ics_datetime(raw["DTEND"], raw.get("DTEND_TZID") or zone)
        duration = timedelta(seconds=end.timestamp() - first.timestamp())
    all_day = bool(raw.get("_all_day") or re.fullmatch(r"\d{8}", str(raw.get("DTSTART") or "").strip()))
    if all_day:
        duration = timedelta(days=max(1, round(duration.total_seconds() / 86400))) if duration else timedelta(days=1)

    first_stamp = int(first.timestamp() * 1000)
    if high < low or high < first_stamp:
        return []

    start_day = datetime.fromtimestamp(low / 1000, first.tzinfo).date()
    final_day = datetime.fromtimestamp(high / 1000, first.tzinfo).date()
    first_day = first.date()

    def _align_step(delta: int) -> int:
        if delta <= 0:
            return 0
        rem = delta % step
        return delta if rem == 0 else delta + (step - rem)

    # Determine starting & ending period index (always 0 when COUNT is present).
    if freq == "DAILY":
        p_start = 0 if count is not None else _align_step((start_day - first_day).days)
        p_end = (final_day - first_day).days
    elif freq == "WEEKLY":
        week0 = first_day - timedelta(days=(first_day.weekday() - week_start) % 7)
        p_start = 0 if count is not None else _align_step(max(0, (start_day - week0).days // 7))
        p_end = max(0, (final_day - week0).days // 7)
    elif freq == "MONTHLY":
        delta_m = (start_day.year - first_day.year) * 12 + (start_day.month - first_day.month)
        p_start = 0 if count is not None else _align_step(max(0, delta_m))
        p_end = max(0, (final_day.year - first_day.year) * 12 + (final_day.month - first_day.month))
    else:  # YEARLY
        p_start = 0 if count is not None else _align_step(max(0, start_day.year - first_day.year))
        p_end = max(0, final_day.year - first_day.year)

    plain_weekdays = {wd for _, wd in byday}
    result: List[Dict[str, Any]] = []
    remaining = count
    scanned_periods = 0

    for period in range(p_start, p_end + 1, step):
        if remaining == 0:
            break
        scanned_periods += 1
        if scanned_periods > 36600:
            raise ValueError("Recurrence count scan too large")

        if freq == "DAILY":
            d = first_day + timedelta(days=period)
            dim = calendar.monthrange(d.year, d.month)[1]
            ok = True
            if months and d.month not in months:
                ok = False
            if ok and byday and d.weekday() not in plain_weekdays:
                ok = False
            if ok and month_days and d.day not in month_days and (d.day - dim - 1) not in month_days:
                ok = False
            cands = [d] if ok else []
        elif freq == "WEEKLY":
            w_start = week0 + timedelta(days=period * 7)
            cands = []
            for offset in range(7):
                d = w_start + timedelta(days=offset)
                if months and d.month not in months:
                    continue
                if d.weekday() not in plain_weekdays:
                    continue
                cands.append(d)
        elif freq == "MONTHLY":
            total_months = first_day.year * 12 + (first_day.month - 1) + period
            yr, mo = divmod(total_months, 12)
            mo += 1
            if months and mo not in months:
                cands = []
            else:
                cands = _month_candidates(yr, mo, month_days, byday)
        else:  # YEARLY
            yr = first_day.year + period
            if months:
                cands = []
                for mo in sorted(months):
                    cands.extend(_month_candidates(yr, mo, month_days, byday))
            else:
                cands = _year_candidates_without_months(yr, month_days, byday)

        cands = _apply_bysetpos(cands, bysetpos)

        for cand_day in cands:
            if remaining == 0:
                break
            if cand_day < first_day:
                continue
            occ_dt = datetime(
                cand_day.year,
                cand_day.month,
                cand_day.day,
                first.hour,
                first.minute,
                first.second,
                first.microsecond,
                tzinfo=first.tzinfo,
            )
            stamp = occ_dt.timestamp()
            if datetime.fromtimestamp(stamp, occ_dt.tzinfo) != occ_dt:  # skipped DST hour
                continue
            when = int(stamp * 1000)
            if when < first_stamp:
                continue
            if when > high:
                return result
            if remaining is not None:
                remaining -= 1  # EXDATE subtracts from the already counted recurrence set.
            if when < low or when in excluded or (all_day and cand_day in excluded_dates):
                continue
            event = dict(raw, DTSTART=occ_dt.isoformat(), _series=True, _expanded=True)
            if all_day:
                event["_all_day"] = True
            if all_day and duration is None:
                event["DTEND"] = (occ_dt + timedelta(days=1)).isoformat()
            if duration is not None:
                end_dt = (
                    occ_dt + duration
                    if all_day
                    else datetime.fromtimestamp(stamp + duration.total_seconds(), occ_dt.tzinfo)
                )
                event["DTEND"] = end_dt.isoformat()
                # The computed local end inherits the start zone, not a differently zoned original DTEND.
                event.pop("DTEND_TZID", None)
            result.append(event)
    return result


def expand_recurrences(
    records: List[Dict[str, Any]],
    days_back: int,
    days_ahead: int,
    notes: List[str],
    *,
    now: Optional[int] = None,
    limit: int = 9000,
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
            if "calendar_recurrence_budget_reached" not in notes:
                notes.append("calendar_recurrence_budget_reached")
            events.extend(items[: max(0, limit - len(events))])
            break
        events.extend(items)
    return events


def query_macos_calendar_eventkit(
    days_back: int,
    days_ahead: int,
    *,
    skip_holiday_calendars: bool = True,
    exclude_calendars: Optional[Sequence[str]] = None,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """Zero-prompt native EventKit fast path when Full Access (`auth == 3`) is already granted.

    Returns `(None, None)` when EventKit is not yet Full Access (so callers fall back to JXA
    without ever triggering a blocking macOS TCC prompt).
    """
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return None, None
    exclude_lower = sorted({str(c).strip().lower() for c in (exclude_calendars or []) if str(c).strip()})
    jxa = f"""
    ObjC.import("EventKit");
    ObjC.import("Foundation");
    const auth = Number($.EKEventStore.authorizationStatusForEntityType(0));
    if (auth !== 3) {{
      JSON.stringify({{authorized: false, auth: auth}});
    }} else {{
      const store = $.EKEventStore.alloc.init;
      const skipHoliday = {"true" if skip_holiday_calendars else "false"};
      const excludeSet = new Set({json.dumps(exclude_lower)});
      const holidayRe = /(?:^|\\b)(?:us\\s+holidays|holidays(?:\\s+in\\b.*)?|public\\s+holidays|national\\s+holidays|bank\\s+holidays|statutory\\s+holidays|china\\s+holidays|chinese\\s+holidays|holidays)(?:\\b|$)|中国大陆节假日|法定节假日|公共节假日|香港公[众眾]假期|台[湾灣]假期|日本[の的]祝日|节假日/i;
      const allCals = store.calendarsForEntityType(0);
      const targetCals = $.NSMutableArray.array;
      const calCount = allCals && !allCals.isNil() ? Number(allCals.count) : 0;
      for (let i = 0; i < calCount; i++) {{
        const c = allCals.objectAtIndex(i);
        const title = c.title && !c.title.isNil() ? String(ObjC.unwrap(c.title)) : "Calendar";
        const ctype = Number(c.type);
        if (excludeSet.has(title.toLowerCase())) continue;
        if (skipHoliday && (holidayRe.test(title) || (ctype === 3 && /holiday|节假日|假期|祝日/i.test(title)))) continue;
        targetCals.addObject(c);
      }}
      const out = [];
      let incomplete = false;
      if (Number(targetCals.count) > 0) {{
        const nowSec = Date.now() / 1000;
        const startDate = $.NSDate.dateWithTimeIntervalSince1970(nowSec - {int(days_back)} * 86400);
        const endDate = $.NSDate.dateWithTimeIntervalSince1970(nowSec + {int(days_ahead)} * 86400);
        const pred = store.predicateForEventsWithStartDateEndDateCalendars(startDate, endDate, targetCals);
        const evs = store.eventsMatchingPredicate(pred);
        const total = evs && !evs.isNil() ? Number(evs.count) : 0;
        const statusMap = {{0: "confirmed", 1: "confirmed", 2: "tentative", 3: "cancelled"}};
        const rsvpMap = {{1: "needs_action", 2: "accepted", 3: "declined", 4: "tentative"}};
        const ctypeMap = {{0: "local", 1: "caldav", 2: "exchange", 3: "subscription", 4: "birthday"}};
        function unwrapStr(v) {{
          return v && !v.isNil() ? String(ObjC.unwrap(v)) : "";
        }}
        function secNS(d) {{
          if (!d || d.isNil()) return NaN;
          const s = Number(d.timeIntervalSince1970);
          return isFinite(s) ? s : NaN;
        }}
        function isoNS(d) {{
          const s = secNS(d);
          return isFinite(s) ? new Date(s * 1000).toISOString() : "";
        }}
        const recentCutoff = nowSec - 7200;
        const scanLimit = Math.min(total, 5000);
        if (total > 500) incomplete = true;
        const ranked = [];
        for (let i = 0; i < scanLimit; i++) {{
          const ev = evs.objectAtIndex(i);
          const sSec = secNS(ev.startDate);
          if (!isFinite(sSec)) {{ incomplete = true; continue; }}
          const eSec = secNS(ev.endDate);
          const effEnd = isFinite(eSec) ? eSec : sSec;
          ranked.push({{idx: i, start: sSec, upcoming: effEnd >= recentCutoff ? 0 : 1}});
        }}
        ranked.sort((a, b) => {{
          if (a.upcoming !== b.upcoming) return a.upcoming - b.upcoming;
          if (a.upcoming === 0) {{
            if (a.start !== b.start) return a.start - b.start;
          }} else {{
            if (a.start !== b.start) return b.start - a.start;
          }}
          return a.idx - b.idx;
        }});
        const chosen = ranked.slice(0, 500);
        chosen.sort((a, b) => (a.start - b.start) || (a.idx - b.idx));
        for (let j = 0; j < chosen.length; j++) {{
          const ev = evs.objectAtIndex(chosen[j].idx);
          const startIso = isoNS(ev.startDate);
          if (!startIso) {{ incomplete = true; continue; }}
          const cal = ev.calendar;
          const calName = cal && !cal.isNil() ? unwrapStr(cal.title) || "Calendar" : "Calendar";
          const ctype = cal && !cal.isNil() ? (ctypeMap[Number(cal.type)] || "unknown") : "unknown";
          const uid = unwrapStr(ev.calendarItemExternalIdentifier) || unwrapStr(ev.eventIdentifier);
          const occIso = isoNS(ev.occurrenceDate);
          const isRec = Boolean(ev.hasRecurrenceRules) || Boolean(ev.isDetached);
          let selfRsvp = "";
          const atts = ev.attendees;
          if (atts && !atts.isNil()) {{
            const ac = Number(atts.count);
            for (let k = 0; k < ac; k++) {{
              const att = atts.objectAtIndex(k);
              if (Boolean(att.isCurrentUser)) {{
                selfRsvp = rsvpMap[Number(att.participantStatus)] || "";
                break;
              }}
            }}
          }}
          const tzObj = ev.timeZone;
          const tzName = tzObj && !tzObj.isNil() ? unwrapStr(tzObj.name) : "";
          const urlObj = ev.URL;
          const urlStr = urlObj && !urlObj.isNil() ? unwrapStr(urlObj.absoluteString) : "";
          const item = {{
            UID: uid,
            STATUS: statusMap[Number(ev.status)] || "confirmed",
            SEQUENCE: 0,
            DTSTAMP: isoNS(ev.lastModifiedDate),
            SUMMARY: unwrapStr(ev.title),
            DESCRIPTION: unwrapStr(ev.notes),
            LOCATION: unwrapStr(ev.location),
            DTSTART: startIso,
            DTEND: isoNS(ev.endDate),
            URL: urlStr,
            _calendar: calName,
            _calendar_type: ctype,
            _all_day: Boolean(ev.allDay),
            _timezone: tzName,
            _rsvp_status: selfRsvp,
            _series: isRec,
            _backend: "macos_eventkit",
          }};
          if (isRec && occIso) item["RECURRENCE-ID"] = occIso;
          out.push(item);
        }}
      }}
      JSON.stringify({{authorized: true, items: out, incomplete: incomplete}});
    }}
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=10.0)
    if rc != 0:
        return None, None
    try:
        data = json.loads(stdout)
    except ValueError:
        return None, None
    if not isinstance(data, dict) or data.get("authorized") is not True:
        return None, None
    items = data.get("items")
    if not isinstance(items, list):
        return None, None
    note = "apple_calendar_eventkit_partial" if data.get("incomplete") else None
    return [x for x in items if isinstance(x, dict)], note


def query_macos_calendar_jxa(
    days_back: int,
    days_ahead: int,
    *,
    prefer_eventkit: bool = False,
    skip_holiday_calendars: bool = True,
    exclude_calendars: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Query Apple Calendar safely via EventKit fast path (when authorized) or bulk-optimized JXA."""
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], None
    if prefer_eventkit:
        ek_items, ek_note = query_macos_calendar_eventkit(
            days_back,
            days_ahead,
            skip_holiday_calendars=skip_holiday_calendars,
            exclude_calendars=exclude_calendars,
        )
        if ek_items is not None:
            return ek_items, ek_note

    exclude_lower = sorted({str(c).strip().lower() for c in (exclude_calendars or []) if str(c).strip()})
    jxa = f"""
    const app = Application("Calendar");
    const now = new Date();
    const startWin = new Date(now.getTime() - {days_back} * 86400000);
    const endWin = new Date(now.getTime() + {days_ahead} * 86400000);
    const skipHoliday = {"true" if skip_holiday_calendars else "false"};
    const excludeSet = new Set({json.dumps(exclude_lower)});
    const holidayRe = /(?:^|\\b)(?:us\\s+holidays|holidays(?:\\s+in\\b.*)?|public\\s+holidays|national\\s+holidays|bank\\s+holidays|statutory\\s+holidays|china\\s+holidays|chinese\\s+holidays|holidays)(?:\\b|$)|中国大陆节假日|法定节假日|公共节假日|香港公[众眾]假期|台[湾灣]假期|日本[の的]祝日|节假日/i;
    const out = [];
    let incomplete = false;
    function read(ev, prop, fallback = "") {{
      try {{ return ev[prop]() || fallback; }} catch (e) {{ return fallback; }}
    }}
    function iso(date) {{
      return date instanceof Date && isFinite(date.getTime()) ? date.toISOString() : "";
    }}
    function readEventRecord(ev, calName, isOlder) {{
      // Single Apple Event IPC (`ev.properties()`) avoids 12x per-property round-trips on real Calendar.app,
      // while falling back cleanly to per-property `read()` for synthetic stubs or throwing properties.
      if (ev && typeof ev.properties === "function") {{
        try {{
          const p = ev.properties();
          if (p && typeof p === "object") {{
            const rule = String(p.recurrence || "");
            const start = p.startDate;
            if (!iso(start)) {{ incomplete = true; return; }}
            if (isOlder && (!rule || start >= startWin)) return;
            const excluded = rule
              ? (Array.isArray(p.excludedDates) ? p.excludedDates : read(ev, "excludedDates", []))
              : [];
            out.push({{
              UID: String(p.uid || ""),
              STATUS: String(p.status || "confirmed").toLowerCase(),
              SEQUENCE: Number(p.sequence || 0),
              DTSTAMP: iso(p.stampDate),
              SUMMARY: String(p.summary || ""),
              DESCRIPTION: String(p.description || ""),
              LOCATION: String(p.location || ""),
              URL: String(p.url || ""),
              DTSTART: iso(start),
              DTEND: iso(p.endDate),
              RRULE: rule,
              EXDATE: excluded.map(iso).filter(Boolean).map(d => [d, ""]),
              _local: true,
              _all_day: Boolean(p.alldayEvent),
              _calendar: calName
            }});
            return;
          }}
        }} catch (e) {{}}
      }}
      try {{
        const rule = String(read(ev, "recurrence"));
        const start = read(ev, "startDate");
        if (!iso(start)) {{ incomplete = true; return; }}
        if (isOlder && (!rule || start >= startWin)) return;
        const excluded = rule ? read(ev, "excludedDates", []) : [];
        out.push({{
          UID: String(read(ev, "uid")),
          STATUS: String(read(ev, "status", "confirmed")).toLowerCase(),
          SEQUENCE: Number(read(ev, "sequence", 0)),
          DTSTAMP: iso(read(ev, "stampDate")),
          SUMMARY: String(read(ev, "summary")),
          DESCRIPTION: String(read(ev, "description")),
          LOCATION: String(read(ev, "location")),
          URL: String(read(ev, "url")),
          DTSTART: iso(start),
          DTEND: iso(read(ev, "endDate")),
          RRULE: rule,
          EXDATE: Array.isArray(excluded) ? excluded.map(iso).filter(Boolean).map(d => [d, ""]) : [],
          _local: true,
          _all_day: Boolean(read(ev, "alldayEvent", false)),
          _calendar: calName
        }});
      }} catch (e) {{ incomplete = true; }}
    }}
    function collectSpec(spec, calName, isOlder) {{
      if (out.length >= 300) return;
      let evs = [];
      try {{ evs = spec(); }} catch (e) {{ incomplete = true; return; }}
      for (let j = 0; j < evs.length && out.length < 300; j++) {{
        readEventRecord(evs[j], calName, isOlder);
      }}
    }}
    let calNames = null;
    try {{
      if (app.calendars && typeof app.calendars.name === "function") {{
        const n = app.calendars.name();
        if (Array.isArray(n)) calNames = n;
      }}
    }} catch (e) {{ calNames = null; }}
    const cals = app.calendars();
    for (let i = 0; i < cals.length && out.length < 300; i++) {{
      const cal = cals[i];
      const calName = (calNames && calNames[i] !== undefined) ? String(calNames[i] || "Calendar") : String(read(cal, "name", "Calendar"));
      if (excludeSet.has(calName.toLowerCase())) continue;
      if (skipHoliday && holidayRe.test(calName)) continue;
      // Prefer a single combined _or query (1 full Calendar.app table scan per calendar instead of 2);
      // fall back to separate _and queries when a host/stub only handles _and predicates.
      let usedCombined = false;
      try {{
        const combinedSpec = cal.events.whose({{
          _or: [
            {{ _and: [ {{ endDate: {{ _greaterThanEquals: startWin }} }}, {{ startDate: {{ _lessThanEquals: endWin }} }} ] }},
            {{ _and: [ {{ startDate: {{ _lessThan: startWin }} }}, {{ recurrence: {{ _contains: "FREQ=" }} }} ] }}
          ]
        }});
        const combinedEvs = combinedSpec();
        if (Array.isArray(combinedEvs)) {{
          usedCombined = true;
          for (let j = 0; j < combinedEvs.length && out.length < 300; j++) {{
            readEventRecord(combinedEvs[j], calName, false);
          }}
        }}
      }} catch (e) {{ usedCombined = false; }}
      if (!usedCombined) {{
        try {{
          const recentSpec = cal.events.whose({{
            _and: [
              {{ startDate: {{ _greaterThanEquals: startWin }} }},
              {{ startDate: {{ _lessThanEquals: endWin }} }}
            ]
          }});
          collectSpec(recentSpec, calName, false);
        }} catch (e) {{ incomplete = true; }}
        // Calendar returns series masters by their original start date.
        if (out.length < 300) {{
          try {{
            const olderSpec = cal.events.whose({{
              _and: [
                {{ startDate: {{ _lessThan: startWin }} }},
                {{ recurrence: {{ _contains: "FREQ=" }} }}
              ]
            }});
            collectSpec(olderSpec, calName, true);
          }} catch (e) {{ incomplete = true; }}
        }}
      }}
    }}
    JSON.stringify({{items: out, incomplete: incomplete || out.length >= 300}});
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=25.0)
    if rc == 124:
        return [], "apple_calendar_jxa_timeout (请在 系统设置 -> 隐私与安全性 -> 日历/自动化 中授权访问日历，或使用 .ics 导入目录)"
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


def query_macos_reminders_eventkit(
    pending: Optional[List[str]] = None,
    *,
    include_completed: bool = False,
    days_back: int = 30,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """Zero-prompt native EventKit Reminders reader when Full Access (`auth == 3`) is already granted."""
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return None, None
    jxa = f"""
    ObjC.import("EventKit");
    ObjC.import("Foundation");
    const auth = Number($.EKEventStore.authorizationStatusForEntityType(1));
    if (auth !== 3) {{
      JSON.stringify({{authorized: false, auth: auth}});
    }} else {{
      const stdinData = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
      const stdinStr = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(stdinData, $.NSUTF8StringEncoding)) || "[]";
      const known = new Set(JSON.parse(stdinStr));
      const includeCompleted = {"true" if include_completed else "false"};
      const cutoffMs = Date.now() - {int(days_back)} * 86400000;
      const store = $.EKEventStore.alloc.init;
      const cals = store.calendarsForEntityType(1);
      const pred = store.predicateForRemindersInCalendars(cals);
      const nsCal = $.NSCalendar.currentCalendar;
      let done = false;
      const out = [];
      const seenIds = new Set();
      let incomplete = false;
      function unwrapStr(v) {{
        return v && !v.isNil() ? String(ObjC.unwrap(v)) : "";
      }}
      function isoNS(d) {{
        if (!d || d.isNil()) return "";
        const ms = Number(d.timeIntervalSince1970) * 1000;
        return isFinite(ms) ? new Date(ms).toISOString() : "";
      }}
      function dueIso(r) {{
        const comps = r.dueDateComponents;
        if (!comps || comps.isNil()) return "";
        const d = nsCal.dateFromComponents(comps);
        return isoNS(d);
      }}
      store.fetchRemindersMatchingPredicateCompletion(pred, function(rems) {{
        if (rems && !rems.isNil()) {{
          const total = Number(rems.count);
          for (let i = 0; i < total; i++) {{
            const r = rems.objectAtIndex(i);
            const rid = unwrapStr(r.calendarItemExternalIdentifier) || unwrapStr(r.calendarItemIdentifier);
            const altId = unwrapStr(r.calendarItemIdentifier);
            if (!rid) {{ incomplete = true; continue; }}
            const idForms = [];
            for (const cand of [rid, altId]) {{
              if (!cand) continue;
              const bare = cand.replace(/^x-apple-reminder:\\/\\//, "");
              const prefixed = "x-apple-reminder://" + bare;
              for (const form of [cand, bare, prefixed]) {{
                if (form && idForms.indexOf(form) < 0) idForms.push(form);
                if (form) seenIds.add(form);
              }}
            }}
            const isComp = Boolean(r.completed);
            const compIso = isoNS(r.completionDate);
            const matchedKnown = idForms.find(f => known.has(f)) || "";
            const isKnown = Boolean(matchedKnown);
            const keepId = matchedKnown || rid;
            if (isComp) {{
              const compMs = compIso ? Date.parse(compIso) : 0;
              if (!isKnown && !(includeCompleted && compMs >= cutoffMs)) continue;
            }}
            if (out.length >= 300) {{ incomplete = true; break; }}
            const listObj = r.calendar;
            const listName = listObj && !listObj.isNil() ? unwrapStr(listObj.title) || "Reminders" : "Reminders";
            out.push({{
              id: keepId,
              name: unwrapStr(r.title),
              body: unwrapStr(r.notes),
              due: dueIso(r),
              created: isoNS(r.creationDate),
              modified: isoNS(r.lastModifiedDate),
              priority: Number(r.priority || 0),
              list: listName,
              completed: isComp,
              completedAt: compIso,
              _backend: "macos_eventkit",
            }});
          }}
        }}
        done = true;
      }});
      const deadline = Date.now() + 8000;
      const runLoop = $.NSRunLoop.currentRunLoop;
      while (!done && Date.now() < deadline) {{
        runLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.02));
      }}
      if (!done) incomplete = true;
      if (!incomplete) {{
        for (const id of known) {{
          if (!seenIds.has(id)) {{
            out.push({{id: id, status: "cancelled", deleted: true, completed: false, list: "Reminders", name: ""}});
          }}
        }}
      }}
      JSON.stringify({{authorized: true, items: out, incomplete: incomplete}});
    }}
    """
    rc, stdout, _ = run_cmd_safe(
        ["osascript", "-l", "JavaScript", "-e", jxa],
        timeout_s=12.0,
        stdin_text=json.dumps(pending or []),
    )
    if rc != 0:
        return None, None
    try:
        data = json.loads(stdout)
    except ValueError:
        return None, None
    if not isinstance(data, dict) or data.get("authorized") is not True:
        return None, None
    items = data.get("items")
    if not isinstance(items, list):
        return None, None
    note = "apple_reminders_eventkit_partial" if data.get("incomplete") else None
    return [x for x in items if isinstance(x, dict)], note


def query_macos_reminders_jxa(
    pending: Optional[List[str]] = None,
    *,
    prefer_eventkit: bool = False,
    include_completed: bool = False,
    days_back: int = 30,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], "apple_reminders_jxa_unavailable"
    if prefer_eventkit:
        ek_items, ek_note = query_macos_reminders_eventkit(
            pending,
            include_completed=include_completed,
            days_back=days_back,
        )
        if ek_items is not None:
            return ek_items, ek_note

    # Never interpolate local identifiers into JXA or process arguments.
    # Only verify completion/deletion for reminders acknowledged on an earlier poll.
    jxa = r"""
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
    function iso(d) {
      return d instanceof Date && isFinite(d.getTime()) ? d.toISOString() : "";
    }
    function collect(r, listName, completed) {
      const id = String(r.id() || "");
      if (!id) { incomplete = true; return; }
      const when = completed ? optional(r, "completionDate") : null;
      const due = optional(r, "dueDate");
      const created = optional(r, "creationDate");
      const modified = optional(r, "modificationDate");
      const prio = Number(optional(r, "priority") || 0);
      out.push({
        id: id, name: String(optional(r, "name")), body: String(optional(r, "body")),
        due: iso(due),
        created: iso(created),
        modified: iso(modified),
        priority: isFinite(prio) ? prio : 0,
        list: listName, completed: completed, completedAt: iso(when)
      });
      opened.add(id);
      const bare = id.replace(/^x-apple-reminder:\/\//, "");
      if (bare) {
        opened.add(bare);
        opened.add("x-apple-reminder://" + bare);
      }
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
      const bare = String(id).replace(/^x-apple-reminder:\/\//, "");
      if (opened.has(id) || (bare && (opened.has(bare) || opened.has("x-apple-reminder://" + bare)))) continue;
      try {
        let item = app.reminders.byId(id);
        if (!item.exists() && bare && id !== "x-apple-reminder://" + bare) {
          const alt = app.reminders.byId("x-apple-reminder://" + bare);
          if (alt.exists()) item = alt;
        }
        if (!item.exists()) {
          if (!incomplete) {
            out.push({id: id, status: "cancelled", deleted: true, completed: false, list: "Reminders", name: ""});
          }
          continue;
        }
        if (!item.completed()) continue;
        collect(item, item.container().name(), true);
      } catch (e) { incomplete = true; }
    }
    JSON.stringify({items: out, incomplete: incomplete});
    """
    rc, stdout, _ = run_cmd_safe(
        ["osascript", "-l", "JavaScript", "-e", jxa],
        timeout_s=15.0,
        stdin_text=json.dumps(pending or []),
    )
    if rc == 124:
        return [], "apple_reminders_jxa_timeout (请在 系统设置 -> 隐私与安全性 -> 提醒事项/自动化 中授权访问)"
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
    rsvp_status = str(raw.get("_rsvp_status") or "").strip().lower()
    if status in {"cancelled", "canceled"}:
        status = "cancelled"
        summary = summary or "Cancelled event"
    elif rsvp_status in {"declined", "decline"}:
        status = "declined"
    elif status in {"none", ""}:
        status = "confirmed"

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
    all_day = bool(raw.get("_all_day") or re.fullmatch(r"\d{8}", start_raw.strip()))
    t_end_raw = str(raw.get("DTEND") or "")
    if not t_end_raw and re.fullmatch(r"\d{8}", start_raw.strip()):
        t_end_raw = (datetime.strptime(start_raw.strip(), "%Y%m%d") + timedelta(days=1)).strftime("%Y%m%d")
    parsed_end = parse_ics_timestamp(t_end_raw, 0, str(raw.get("DTEND_TZID") or tzid)) if t_end_raw else 0
    t_end = parsed_end if parsed_end > 0 else None
    if t_end is not None and t_end < t_start:
        t_end = t_start
    cal_name = str(raw.get("_calendar") or "Calendar").strip()
    is_holiday = is_holiday_calendar_name(cal_name)
    is_birthday = is_birthday_calendar_name(cal_name) or str(raw.get("_calendar_type") or "") == "birthday"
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
    if status in {"cancelled", "declined"}:
        valid_until = min(t_start, now - 1000)
        signal_hint = "low"
    elif is_holiday or is_birthday:
        valid_until = effective_end + TWO_HOURS_MS
        signal_hint = "low"
    else:
        valid_until = effective_end + TWO_HOURS_MS
        signal_hint = "high" if (desc or loc) else "normal"

    lines = [summary] if summary else []
    if loc:
        lines.append(f"Location: {loc}")
    if desc:
        lines.append(desc)

    resolved_tz = str(raw.get("_timezone") or tzid or ("UTC" if start_raw.endswith("Z") else "")).strip()
    ctx: Dict[str, Any] = {
        "calendar": cal_name,
        "calendar_event_id": uid,
        "location": loc,
        "status": status,
        "consumption_mode": "live_state",
    }
    if all_day:
        ctx["all_day"] = True
        if re.fullmatch(r"\d{8}", start_raw.strip()):
            ctx["start_local_date"] = datetime.strptime(start_raw.strip(), "%Y%m%d").date().isoformat()
    if resolved_tz:
        ctx["timezone"] = resolved_tz
    if rsvp_status:
        ctx["rsvp_status"] = rsvp_status
    if is_holiday:
        ctx["calendar_kind"] = "holiday"
    elif is_birthday:
        ctx["calendar_kind"] = "birthday"

    hash_extra: Dict[str, Any] = {"calendar": cal_name, "location": loc, "status": status}
    if rsvp_status:
        hash_extra["rsvp_status"] = rsvp_status
    if all_day:
        hash_extra["all_day"] = True
        if ctx.get("start_local_date"):
            hash_extra["start_local_date"] = ctx["start_local_date"]

    proj_val: Optional[str] = None if (is_holiday or is_birthday) else cal_name

    return rt.make_event(
        kind="calendar_event",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=f"cal:{uid if len(uid) <= 448 else sha256_text(uid)}:{stable_start}",
        title=summary or "Calendar Event",
        text="\n\n".join(lines),
        project=proj_val,
        project_hint=proj_val,
        signal_hint=signal_hint,
        tags=[
            "calendar",
            cal_name,
            *([status] if status != "confirmed" else []),
            *(["holiday"] if is_holiday else []),
        ],
        context=ctx,
        anchors=[f"calendar:{cal_name}", f"calendar_event:{uid}"],
        locator=str(raw.get("URL") or "") or None,
        content_hash_extra=hash_extra,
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
        # A detached instance and the series master have different iTIP
        # identities. Only compare revisions within the same identity; a
        # full-series cancellation still applies across all known slots.
        origin = "instance" if raw.get("RECURRENCE-ID") else ("master" if raw.get("_expanded") else "event")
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
                if (
                    isinstance(previous, list)
                    and len(previous) in (3, 4)
                    and all(type(n) is int for n in previous[:3])
                ):
                    prev_origin = previous[3] if len(previous) == 4 else "event"
                    if origin == "master" and prev_origin == "instance":
                        continue
                    if (origin, prev_origin) != ("instance", "master") and rank < previous[:3]:
                        continue
                slots[slot] = [*rank, origin]
                versions[uid_key] = slots
            selected[source_id] = event
    return list(selected.values())


def build_reminder_event(
    rt: PluginRuntime,
    raw: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    status_raw = str(raw.get("status") or "").strip().lower()
    cancelled = raw.get("deleted") is True or status_raw in {"cancelled", "canceled"}
    completed = raw.get("completed") is True or status_raw in {"completed", "done"}

    name = str(raw.get("name") or "").strip()
    body = str(raw.get("body") or "").strip()
    if cancelled and not name:
        name = "Cancelled reminder"
    if not name and not body:
        return None
    if not cancelled and not body and name.lower() in _REM_PLACEHOLDER_NAMES:
        return None

    now = now_override if now_override is not None else now_ms()
    due_raw = str(raw.get("due") or "").strip()
    lst = str(raw.get("list") or "Reminders").strip()
    rid = str(raw.get("id") or "").strip() or sha256_text(f"{lst}|{name}")[:24]
    due_ms = parse_iso_to_ms(due_raw, 0)
    if due_ms <= 0:
        due_raw = ""
    t_start = (
        due_ms
        or parse_iso_to_ms(raw.get("created"), 0)
        or rt.first_seen_ms(f"rem:{rid}", now)
    )
    t_end = due_ms if due_ms > 0 else None
    text = name + (f"\n\n{body}" if body else "")

    if cancelled:
        valid_until = min(now - 1000, t_start)
        signal_hint = "low"
        state_fields: Dict[str, Any] = {"status": "cancelled"}
    elif completed:
        valid_until = min(now - 1000, parse_iso_to_ms(raw.get("completedAt"), now))
        signal_hint = "low"
        state_fields = {"status": "completed"}
    else:
        # Match Things/Lark urgency semantics:
        # - future due date -> due + 2h (ranks Priority 1 when within 48h)
        # - overdue open reminder -> renewable 24h lease (stays Priority 1 urgent)
        # - undated open reminder -> 14-day renewable lease
        if due_ms > now:
            valid_until = due_ms + TWO_HOURS_MS
        elif due_ms > 0:
            valid_until = now + ONE_DAY_MS
        else:
            valid_until = max(t_start, now) + TTL_14D_MS
        signal_hint = "high" if due_raw else "normal"
        state_fields = {}

    priority = int(raw.get("priority") or 0) if str(raw.get("priority") or "0").isdigit() else 0
    ctx: Dict[str, Any] = {"list": lst, "due": due_raw, "consumption_mode": "live_state", **state_fields}
    ctx["has_due_date"] = due_ms > 0
    hash_extra: Dict[str, Any] = {"list": lst, "due": due_raw, **state_fields}
    if priority:
        ctx["priority"] = priority
        hash_extra["priority"] = priority

    return rt.make_event(
        kind="reminder",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=f"rem:{rid}",
        title=name or "Reminder",
        text=text,
        project=lst,
        project_hint=lst,
        signal_hint=signal_hint,
        tags=["reminder", lst, *([state_fields["status"]] if state_fields else [])],
        context=ctx,
        anchors=[f"reminder:{lst}"],
        content_hash_extra=hash_extra,
    )


def _prune_calendar_checkpoint_state(
    first_starts: Dict[str, int],
    versions: Dict[str, Any],
    *,
    active_uids: Set[str],
    poll_time: int,
    days_back: int,
    max_first_starts: int = MAX_CHECKPOINT_FIRST_STARTS,
    max_version_uids: int = MAX_CHECKPOINT_VERSION_UIDS,
    max_slots_per_uid: int = MAX_CHECKPOINT_SLOTS_PER_UID,
) -> Tuple[Dict[str, int], Dict[str, Dict[str, Any]]]:
    """Prune expired history and cap `first_starts` & `calendar_versions` so checkpoints stay bounded."""
    cutoff_ms = poll_time - max(days_back + 30, 180) * ONE_DAY_MS

    pruned_versions: Dict[str, Dict[str, Any]] = {}
    uid_latest_ms: Dict[str, int] = {}
    for uid_key, raw_slots in versions.items():
        if not isinstance(uid_key, str) or not uid_key or not isinstance(raw_slots, dict):
            continue
        is_active = uid_key in active_uids
        scored_slots: List[Tuple[int, str, Any]] = []
        for slot, meta in raw_slots.items():
            if not isinstance(slot, str) or not slot:
                continue
            slot_ts = int(slot) if re.fullmatch(r"[0-9]{1,16}", slot) else 0
            stamp_ts = (
                meta[1]
                if isinstance(meta, list) and len(meta) >= 2 and type(meta[1]) is int
                else 0
            )
            best_ts = max(slot_ts, stamp_ts)
            if not is_active and best_ts < cutoff_ms:
                continue
            scored_slots.append((best_ts, slot, meta))
        if not scored_slots:
            continue
        if len(scored_slots) > max_slots_per_uid:
            scored_slots.sort(key=lambda item: (-item[0], item[1]))
            scored_slots = scored_slots[:max_slots_per_uid]
        pruned_versions[uid_key] = {slot: meta for _, slot, meta in scored_slots}
        uid_latest_ms[uid_key] = max(item[0] for item in scored_slots)

    if len(pruned_versions) > max_version_uids:
        keep_v_keys = sorted(
            pruned_versions.keys(),
            key=lambda k: (0 if k in active_uids else 1, -uid_latest_ms.get(k, 0), k),
        )[:max_version_uids]
        pruned_versions = {k: pruned_versions[k] for k in keep_v_keys}

    pruned_first_starts: Dict[str, int] = {}
    for uid_key, start_ms in first_starts.items():
        if not isinstance(uid_key, str) or not uid_key or type(start_ms) is not int or start_ms <= 0:
            continue
        if uid_key in active_uids or uid_key in pruned_versions or start_ms >= cutoff_ms:
            pruned_first_starts[uid_key] = start_ms

    if len(pruned_first_starts) > max_first_starts:
        keep_fs_keys = sorted(
            pruned_first_starts.keys(),
            key=lambda k: (0 if k in active_uids else 1, -pruned_first_starts[k], k),
        )[:max_first_starts]
        pruned_first_starts = {k: pruned_first_starts[k] for k in keep_fs_keys}

    return pruned_first_starts, pruned_versions


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "use_apple_calendar_jxa": True,
            "include_reminders": False,
            "include_completed_reminders": False,
            "skip_holiday_calendars": True,
            "exclude_calendars": [],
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
    open_ids = (
        {
            k: v
            for k, v in previous.items()
            if isinstance(k, str) and k and type(v) is int and v > poll_time
        }
        if isinstance(previous, dict)
        else {}
    )
    first_starts = (
        {k: v for k, v in saved.items() if type(v) is int and v > 0}
        if isinstance(saved, dict)
        else {}
    )

    records: List[Dict[str, Any]] = []
    versions = checkpoint.get("calendar_versions")
    versions = {key: dict(value) for key, value in versions.items() if isinstance(value, dict)} if isinstance(versions, dict) else {}
    initial_reminders = dict(open_ids)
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

    skip_holiday = cfg.get("skip_holiday_calendars", True) is True
    exclude_calendars = parse_csv_list(cfg.get("exclude_calendars"))
    exclude_lower = {c.lower() for c in exclude_calendars}
    include_completed_rems = cfg.get("include_completed_reminders", False) is True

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
            for item in parse_ics_file(ics_path):
                cname = str(item.get("_calendar") or "").strip()
                if cname.lower() in exclude_lower:
                    continue
                if skip_holiday and is_holiday_calendar_name(cname):
                    continue
                records.append(item)
    ics_count = len(records)
    records = expand_recurrences(records, days_back, days_ahead, notes, now=poll_time)

    # 2. Optional macOS Apple Calendar (EventKit fast path when authorized, else optimized JXA)
    jxa_cal_count = 0
    if cfg.get("use_apple_calendar_jxa", True) is True:
        cal_kwargs: Dict[str, Any] = {}
        # Pass keyword args only when using the real function so legacy 2-arg mocks still work.
        if getattr(query_macos_calendar_jxa, "__module__", "") == __name__:
            cal_kwargs = {
                "prefer_eventkit": True,
                "skip_holiday_calendars": skip_holiday,
                "exclude_calendars": exclude_calendars,
            }
        raw_evs, note = query_macos_calendar_jxa(days_back, days_ahead, **cal_kwargs)
        if note:
            notes.append(note)
        uids = [entry.get("UID") for entry in raw_evs]
        for raw in raw_evs:
            if raw.get("UID") and uids.count(raw["UID"]) > 1:
                raw["_series"] = True
            records.append(raw)
            jxa_cal_count += 1
    events = fold_events(rt, records, first_starts, versions)

    # 3. Optional macOS Apple Reminders (EventKit fast path when authorized, else JXA)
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
        rem_kwargs: Dict[str, Any] = {}
        if getattr(query_macos_reminders_jxa, "__module__", "") == __name__:
            rem_kwargs = {
                "prefer_eventkit": True,
                "include_completed": include_completed_rems,
                "days_back": days_back,
            }
        raw_rems, note = query_macos_reminders_jxa(waiting[:200], **rem_kwargs)
        if note:
            notes.append(note)
        for raw in raw_rems:
            rid = str(raw.get("id") or "").strip()
            is_cancelled = raw.get("deleted") is True or str(raw.get("status") or "").strip().lower() in {
                "cancelled",
                "canceled",
            }
            is_completed = raw.get("completed") is True
            if is_cancelled and rid not in open_ids:
                continue
            if is_completed and rid not in open_ids and not include_completed_rems:
                continue
            ev = build_reminder_event(rt, raw)
            if ev is not None:
                events.append(ev)
                rem_count += 1
                if rid and (is_completed or is_cancelled):
                    open_ids.pop(rid, None)
                elif rid:
                    open_ids[rid] = ev["valid_until"]

    submitted, page_after = rt.bounded_page(events, checkpoint)
    if page_after:
        notes.append("calendar_rate_cap_reached")
        sent = {ev["provenance"]["source_id"] for ev in submitted}
        # A skipped reminder must remain eligible for completion lookup.
        for rid in set(initial_reminders) | set(open_ids):
            if f"rem:{rid}" not in sent:
                if rid in initial_reminders:
                    open_ids[rid] = initial_reminders[rid]
                else:
                    open_ids.pop(rid, None)
        prior = checkpoint.get("calendar_versions") or {}
        for ev in events:
            sid = ev["provenance"]["source_id"]
            if sid in sent or not sid.startswith("cal:"):
                continue
            uid = sha256_text(str(ev["context"].get("calendar_event_id") or ""))
            slot = sid.rsplit(":", 1)[-1]
            if uid in versions:
                if slot in prior.get(uid, {}):
                    versions[uid][slot] = prior[uid][slot]
                else:
                    versions[uid].pop(slot, None)
                if not versions[uid]:
                    versions.pop(uid)
            if uid not in (saved or {}):
                first_starts.pop(uid, None)
        rem_count = sum(e["kind"] == "reminder" for e in submitted)
    active_cal_uids = {
        sha256_text(str((ev.get("context") or {}).get("calendar_event_id") or ""))
        for ev in events
        if ev.get("kind") == "calendar_event" and (ev.get("context") or {}).get("calendar_event_id")
    }
    first_starts, versions = _prune_calendar_checkpoint_state(
        first_starts,
        versions,
        active_uids=active_cal_uids,
        poll_time=poll_time,
        days_back=days_back,
    )
    ingest = rt.post_events(submitted)
    rt.save_checkpoint(
        {
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
            "ics": ics_count,
            "jxa_cal": jxa_cal_count,
            "reminders": rem_count,
            "first_starts": first_starts,
            "calendar_versions": versions,
            "page_after": page_after,
            "open_reminders": open_ids,
            "reminder_offset": reminder_offset,
        }
    )
    rt.emit_summary(
        status="degraded" if notes else "ok",
        ingest=ingest,
        notes=notes,
        extra={"counts": {"ics": ics_count, "apple_calendar": jxa_cal_count, "reminders": rem_count}},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
