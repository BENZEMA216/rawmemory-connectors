"""Comprehensive unit & lifecycle tests for Module 06 (Apple Calendar/Reminders, Things 3 v2, Lark Calendar/Tasks v2).

Strictly synthetic data only — zero personal titles, paths, or live OS/network calls.
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from test_delivery_and_release import ROOT, load


def _plugin_sync(slug: str):
    return load(f"ctx06_{slug.replace('-', '_')}", f"plugins/rawmemory-connector-{slug}/scripts/sync.py")


def _utc_ms(y: int, m: int, d: int, hh: int = 0, mm: int = 0, ss: int = 0) -> int:
    return int(datetime(y, m, d, hh, mm, ss, tzinfo=timezone.utc).timestamp() * 1000)


class TestAppleCalendarComplexRecurrencesAndFilters(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.cal = _plugin_sync("apple-calendar")

    def _run_sync(self, config: dict):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with (
            mock.patch.object(self.cal.PluginRuntime, "post_events", ack),
            mock.patch.object(sys, "argv", ["sync.py"]),
            redirect_stdout(out),
        ):
            self.assertEqual(self.cal.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_malformed_due_is_undated(self):
        cal = self.cal
        rt = cal.PluginRuntime(cal.PLUGIN_ID, cal.SOURCE_NS, cal.DEFAULT_PRIVACY)
        value = cal.build_reminder_event(rt, {"id": "a", "name": "Read plans", "due": "not-a-date"})
        self.assertFalse(value["context"]["has_due_date"])
        self.assertEqual(value["context"]["due"], "")
        self.assertEqual(value["signal_hint"], "normal")

    def test_large_apple_lists_rotate_and_only_track_delivered_reminders(self):
        items = [{"id": f"r{i}", "name": f"Task {i}"} for i in range(5)]
        original = self.cal.PluginRuntime.__init__

        def capped(rt, *args, **kwargs):
            original(rt, *args, **kwargs)
            rt.rate_cap = 2

        delivered = set()
        with (
            mock.patch.object(self.cal.PluginRuntime, "__init__", capped),
            mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=(items, None)),
        ):
            for _ in range(3):
                status, page = self._run_sync({"include_reminders": True, "use_apple_calendar_jxa": False})
                self.assertEqual(status["status"], "degraded")
                self.assertEqual(len(page), 2)
                delivered.update(e["provenance"]["source_id"].removeprefix("rem:") for e in page)
                state = json.loads((self.root / "state/checkpoint.json").read_text())
                self.assertEqual(set(state["open_reminders"]), delivered)
                self.assertNotIn("Task ", json.dumps(state))
                items.reverse()
        self.assertEqual(len(delivered), 5)

    def test_master_and_detached_instance_have_independent_revisions(self) -> None:
        cal = self.cal
        rt = cal.PluginRuntime(cal.PLUGIN_ID, cal.SOURCE_NS, cal.DEFAULT_PRIVACY)
        slots = {}
        first = {}
        master = {"UID": "cycle", "SUMMARY": "Standup", "DTSTART": "20261225T090000Z",
                  "RRULE": "FREQ=DAILY;COUNT=2", "SEQUENCE": "5"}
        items = cal.expand_recurrences([master], 1, 5, [], now=_utc_ms(2026, 12, 24))
        moved = {"UID": "cycle", "SUMMARY": "Moved", "DTSTART": "20261225T110000Z",
                 "RECURRENCE-ID": "20261225T090000Z", "SEQUENCE": "2"}
        expected = [_utc_ms(2026, 12, 25, 11), _utc_ms(2026, 12, 26, 9)]
        events = cal.fold_events(rt, [moved, *items], first, slots)
        self.assertEqual(sorted(e["t_start"] for e in events), expected)
        repeated = cal.fold_events(rt, items, first, slots)
        self.assertEqual([e["t_start"] for e in repeated], expected[1:])
        cancel = dict(moved, SEQUENCE="3", STATUS="CANCELLED")
        later = cal.fold_events(rt, [cancel, *items], first, slots)
        self.assertEqual(sum(e["context"]["status"] == "cancelled" for e in later), 1)
        stale = cal.fold_events(rt, [moved], first, slots)
        self.assertEqual(stale, [])
        reopened = cal.fold_events(rt, [dict(moved, SEQUENCE="4")], first, slots)
        self.assertEqual([e["t_start"] for e in reopened], expected[:1])

    def test_repeated_date_without_end_keeps_all_day_across_dst(self) -> None:
        cal = self.cal
        rt = cal.PluginRuntime(cal.PLUGIN_ID, cal.SOURCE_NS, cal.DEFAULT_PRIVACY)
        event = {"UID": "day", "SUMMARY": "Planning", "DTSTART": "20260308",
                 "DTSTART_TZID": "America/New_York", "RRULE": "FREQ=DAILY;COUNT=2"}
        items = cal.expand_recurrences([event], 1, 5, [], now=_utc_ms(2026, 3, 8))
        evs = cal.fold_events(rt, items, {}, {})
        self.assertEqual(len(evs), 2)
        self.assertTrue(all(e["context"].get("all_day") for e in evs))
        self.assertEqual([e["t_end"] - e["t_start"] for e in evs], [23 * 3600000, 24 * 3600000])

    def test_macos_12h_locale_until_parsing_does_not_degrade(self) -> None:
        notes = []
        now = _utc_ms(2026, 12, 24, 12, 0)
        records = [
            {
                "UID": "old-weekly",
                "SUMMARY": "Historical Weekly Sync",
                "DTSTART": "2021-06-07T02:00:00Z",
                "DTEND": "2021-06-07T03:00:00Z",
                "RRULE": "FREQ=WEEKLY;INTERVAL=1;UNTIL=20210830T102959\u202fAMZ",
                "_local": True,
            },
            {
                "UID": "old-daily",
                "SUMMARY": "Historical Daily Standup",
                "DTSTART": "2024-05-01T01:00:00Z",
                "DTEND": "2024-05-01T01:30:00Z",
                "RRULE": "FREQ=DAILY;INTERVAL=1;UNTIL=20240604T40000\u202fAMZ",
                "_local": True,
            },
            {
                "UID": "active-pm",
                "SUMMARY": "Active PM Until Series",
                "DTSTART": "2026-12-20T09:00:00Z",
                "DTEND": "2026-12-20T10:00:00Z",
                "RRULE": "FREQ=DAILY;INTERVAL=1;UNTIL=20261226T123000\u202fPMZ",
            },
        ]
        expanded = self.cal.expand_recurrences(records, 30, 14, notes, now=now)
        self.assertEqual(notes, [])
        self.assertEqual(len(expanded), 7)  # Dec 20..Dec 26 inclusive
        self.assertEqual(
            self.cal._normalize_ics_datetime_text("20240604T120000\u202fAMZ"),
            "20240604T000000Z",
        )
        self.assertEqual(
            self.cal._normalize_ics_datetime_text("20240604T123000 PMZ"),
            "20240604T123000Z",
        )
        self.assertEqual(
            self.cal._normalize_ics_datetime_text("20240604T40000\u202fPMZ"),
            "20240604T160000Z",
        )

    def test_ordinal_byday_monthly_and_yearly_expansion(self) -> None:
        notes = []
        now = _utc_ms(2026, 10, 15, 0, 0)
        # 2nd Monday of October (2026-10-12) and 4th Thursday of November (2026-11-26)
        yearly_oct = {
            "UID": "ord-oct",
            "SUMMARY": "Second Monday Review",
            "DTSTART": "20241014T090000Z",
            "DTEND": "20241014T100000Z",
            "RRULE": "FREQ=YEARLY;INTERVAL=1;COUNT=5;BYMONTH=10;BYDAY=2MO",
        }
        yearly_nov = {
            "UID": "ord-nov",
            "SUMMARY": "Fourth Thursday Review",
            "DTSTART": "20241128T090000Z",
            "DTEND": "20241128T100000Z",
            "RRULE": "FREQ=YEARLY;INTERVAL=1;BYMONTH=11;BYDAY=4TH",
        }
        # Last Friday of each month: Oct 30, Nov 27
        monthly_last_fri = {
            "UID": "ord-last-fri",
            "SUMMARY": "Monthly Retro",
            "DTSTART": "20260130T150000Z",
            "DTEND": "20260130T160000Z",
            "RRULE": "FREQ=MONTHLY;BYDAY=-1FR",
        }
        # Yearly without BYMONTH: last Sunday of the year (2026-12-27)
        yearly_no_month = {
            "UID": "ord-year-end",
            "SUMMARY": "Year-End Checkpoint",
            "DTSTART": "20251228T100000Z",
            "DTEND": "20251228T110000Z",
            "RRULE": "FREQ=YEARLY;BYDAY=-1SU",
        }
        out = self.cal.expand_recurrences(
            [yearly_oct, yearly_nov, monthly_last_fri, yearly_no_month],
            days_back=15,
            days_ahead=80,
            notes=notes,
            now=now,
        )
        self.assertEqual(notes, [])
        by_uid = {}
        for item in out:
            by_uid.setdefault(item["UID"], []).append(item["DTSTART"][:10])
        self.assertEqual(by_uid["ord-oct"], ["2026-10-12"])
        self.assertEqual(by_uid["ord-nov"], ["2026-11-26"])
        self.assertEqual(by_uid["ord-last-fri"], ["2026-10-30", "2026-11-27", "2026-12-25"])
        self.assertEqual(by_uid["ord-year-end"], ["2026-12-27"])

    def test_bysetpos_last_weekday_of_month_and_exdate(self) -> None:
        notes = []
        now = _utc_ms(2026, 4, 15, 0, 0)
        raw = {
            "UID": "bysetpos-eom",
            "SUMMARY": "Month-End Close",
            "DTSTART": "20260130T160000Z",
            "DTEND": "20260130T170000Z",
            "RRULE": "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
            "EXDATE": [("20260430T160000Z", "")],
        }
        out = self.cal.expand_recurrences([raw], days_back=20, days_ahead=50, notes=notes, now=now)
        self.assertEqual(notes, [])
        # Mar 31 (Tue), Apr 30 excluded by EXDATE, May 29 (Fri; May 31 is Sun)
        self.assertEqual([e["DTSTART"][:10] for e in out], ["2026-03-31", "2026-05-29"])

    def test_holiday_calendar_skipped_by_default_and_downranked_when_enabled(self) -> None:
        inbox = self.root / "data/inbox/calendar"
        inbox.mkdir(parents=True)
        (inbox / "holidays.ics").write_text(
            "BEGIN:VCALENDAR\nX-WR-CALNAME:US Holidays\nBEGIN:VEVENT\n"
            "UID:hol-1\nSUMMARY:New Year's Day\nDTSTART:20270101\nDTEND:20270102\n"
            "END:VEVENT\nEND:VCALENDAR\n",
            encoding="utf-8",
        )
        (inbox / "work.ics").write_text(
            "BEGIN:VCALENDAR\nX-WR-CALNAME:Engineering\nBEGIN:VEVENT\n"
            "UID:work-1\nSUMMARY:Sprint Planning\nLOCATION:Room 1\n"
            "DTSTART:20261228T020000Z\nDTEND:20261228T030000Z\n"
            "END:VEVENT\nEND:VCALENDAR\n",
            encoding="utf-8",
        )
        with mock.patch.object(self.cal, "now_ms", return_value=_utc_ms(2026, 12, 24, 12, 0)):
            report_skip, evs_skip = self._run_sync({"use_apple_calendar_jxa": False})
            self.assertEqual(report_skip["status"], "ok")
            self.assertEqual([e["content"]["title"] for e in evs_skip], ["Sprint Planning"])
            # Cross-module join anchor & context.calendar_event_id contract (3-pass idempotent)
            self.assertEqual(evs_skip[0]["context"]["calendar_event_id"], "work-1")
            self.assertIn("calendar_event:work-1", evs_skip[0]["anchors"])
            _, evs_skip_pass2 = self._run_sync({"use_apple_calendar_jxa": False})
            self.assertEqual(evs_skip[0]["provenance"], evs_skip_pass2[0]["provenance"])
            self.assertEqual(evs_skip_pass2[0]["context"]["calendar_event_id"], "work-1")
            self.assertIn("calendar_event:work-1", evs_skip_pass2[0]["anchors"])

            report_inc, evs_inc = self._run_sync(
                {"use_apple_calendar_jxa": False, "skip_holiday_calendars": False}
            )
            self.assertEqual(report_inc["status"], "ok")
            by_title = {e["content"]["title"]: e for e in evs_inc}
            self.assertIn("New Year's Day", by_title)
            hol = by_title["New Year's Day"]
            self.assertEqual(hol["signal_hint"], "low")
            self.assertEqual(hol["context"]["calendar_kind"], "holiday")
            self.assertNotIn("project", hol)
            self.assertNotIn("project_hint", hol)

    def test_reminder_reschedule_and_confirmed_deletion_cancel(self) -> None:
        item_v1 = {"id": "rem-001", "name": "Submit expense report", "due": "2026-12-26T09:00:00Z", "list": "Finance"}
        item_v2 = {"id": "rem-001", "name": "Submit expense report", "due": "2026-12-29T09:00:00Z", "list": "Finance"}
        item_del = {"id": "rem-001", "status": "cancelled", "deleted": True, "completed": False, "list": "Finance", "name": ""}
        cfg = {"use_apple_calendar_jxa": False, "include_reminders": True}

        with mock.patch.object(self.cal, "now_ms", return_value=_utc_ms(2026, 12, 24, 12, 0)):
            with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([item_v1], None)):
                _, ev1 = self._run_sync(cfg)
            with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([item_v2], None)):
                _, ev2 = self._run_sync(cfg)
            with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([item_del], None)):
                _, ev3 = self._run_sync(cfg)
            # Subsequent poll does not re-emit already cancelled reminder
            with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([item_del], None)):
                _, ev4 = self._run_sync(cfg)

        self.assertEqual(ev1[0]["provenance"]["source_id"], ev2[0]["provenance"]["source_id"])
        self.assertNotEqual(ev1[0]["provenance"]["content_hash"], ev2[0]["provenance"]["content_hash"])
        self.assertEqual(ev2[0]["t_start"], _utc_ms(2026, 12, 29, 9, 0))
        self.assertEqual(ev3[0]["provenance"]["source_id"], ev1[0]["provenance"]["source_id"])
        self.assertEqual(ev3[0]["context"]["status"], "cancelled")
        self.assertLess(ev3[0]["valid_until"], _utc_ms(2026, 12, 24, 12, 0))
        self.assertEqual(ev4, [])
        # Urgent reminder due within 48h uses due+2h (not +14d), so it ranks Priority 1 in live_state
        self.assertEqual(ev1[0]["valid_until"], _utc_ms(2026, 12, 26, 11, 0))

    def test_allday_utc_plus_exdate_does_not_double_exclude_previous_day(self) -> None:
        notes = []
        now = _utc_ms(2026, 5, 6, 12, 0)
        # Asia/Shanghai (UTC+8): local May 5 00:00 = 2026-05-04T16:00:00Z;
        # excluding local May 8 (2026-05-07T16:00:00Z) must NOT drop local May 7!
        raw = {
            "UID": "allday-tz-exdate",
            "SUMMARY": "Daily All-Day Sprint",
            "DTSTART": "20260505",
            "DTSTART_TZID": "Asia/Shanghai",
            "RRULE": "FREQ=DAILY;COUNT=5",
            "EXDATE": [("20260507T160000Z", "")],
            "_all_day": True,
        }
        out = self.cal.expand_recurrences([raw], days_back=5, days_ahead=10, notes=notes, now=now)
        self.assertEqual(notes, [])
        days = [item["DTSTART"][:10] for item in out]
        self.assertEqual(days, ["2026-05-05", "2026-05-06", "2026-05-07", "2026-05-09"])

    def test_historical_count_rule_does_not_hit_upfront_scan_limit(self) -> None:
        notes = []
        now = _utc_ms(2026, 12, 24, 12, 0)
        raw = {
            "UID": "old-count",
            "SUMMARY": "Short Historical Daily Series",
            "DTSTART": "19000101T090000Z",
            "RRULE": "FREQ=DAILY;COUNT=3",
        }
        out = self.cal.expand_recurrences([raw], days_back=30, days_ahead=14, notes=notes, now=now)
        self.assertEqual(out, [])
        self.assertEqual(notes, [])


class TestThingsV2Contract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.things = _plugin_sync("things")

    def test_v2_manifest_and_lifecycle_transitions(self) -> None:
        manifest = json.loads((ROOT / "plugins/rawmemory-connector-things/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["consumption_mode"], "hybrid")
        self.assertEqual(manifest["default_ttl_hours"], 336)

        rt = self.things.PluginRuntime(self.things.PLUGIN_ID, self.things.SOURCE_NS, self.things.DEFAULT_PRIVACY)
        now = _utc_ms(2026, 12, 24, 12, 0)

        open_task = {
            "id": "T-100",
            "name": "Prepare release checklist",
            "notes": "Verify connectors before tagging.",
            "status": "open",
            "list": "Today",
            "project": "Core Release",
            "area": "Engineering",
            "tags": ["release"],
            "when": "2026-12-24",
            "deadline": "2026-12-26T18:00:00Z",
        }
        ev_open = self.things.build_task_event(rt, open_task, now_override=now)
        assert ev_open is not None
        self.assertEqual(ev_open["signal_hint"], "high")
        self.assertEqual(ev_open["project_hint"], "Core Release")
        self.assertEqual(ev_open["valid_until"], _utc_ms(2026, 12, 26, 20, 0))  # deadline + 2h
        self.assertIn("When: 2026-12-24", ev_open["content"]["text"])
        self.assertIn("Deadline: 2026-12-26T18:00:00Z", ev_open["content"]["text"])

        # Reschedule deadline later -> same source_id, new content_hash & valid_until
        rescheduled = dict(open_task, deadline="2026-12-30T18:00:00Z", list="Upcoming", when="2026-12-28")
        ev_moved = self.things.build_task_event(rt, rescheduled, now_override=now)
        assert ev_moved is not None
        self.assertEqual(ev_open["provenance"]["source_id"], ev_moved["provenance"]["source_id"])
        self.assertNotEqual(ev_open["provenance"]["content_hash"], ev_moved["provenance"]["content_hash"])
        self.assertEqual(ev_moved["valid_until"], _utc_ms(2026, 12, 30, 20, 0))

        # Overdue open task stays alive on a 24h renewable lease instead of silently vanishing
        overdue = dict(open_task, deadline="2026-12-20T18:00:00Z")
        ev_overdue = self.things.build_task_event(rt, overdue, now_override=now)
        assert ev_overdue is not None
        self.assertTrue(ev_overdue["context"]["overdue"])
        self.assertEqual(ev_overdue["valid_until"], now + self.things.ONE_DAY_MS)

        # Completed and canceled tasks expire immediately from live_state
        completed = dict(open_task, status="completed", list="Logbook", completed_at="2026-12-24T11:30:00Z")
        ev_done = self.things.build_task_event(rt, completed, now_override=now)
        assert ev_done is not None
        self.assertLess(ev_done["valid_until"], now)
        self.assertEqual(ev_done["context"]["status"], "completed")

        canceled = dict(open_task, status="canceled", list="Logbook", canceled_at="2026-12-24T11:45:00Z")
        ev_cancel = self.things.build_task_event(rt, canceled, now_override=now)
        assert ev_cancel is not None
        self.assertLess(ev_cancel["valid_until"], now)
        self.assertEqual(ev_cancel["context"]["status"], "canceled")
        self.assertEqual(ev_cancel["signal_hint"], "low")

    def test_sqlite_packed_dates_and_canceled_status(self) -> None:
        db = self.root / "main.sqlite"
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("CREATE TABLE TMArea (uuid TEXT PRIMARY KEY, title TEXT)")
            conn.execute(
                "CREATE TABLE TMTask (uuid TEXT PRIMARY KEY, title TEXT, notes TEXT, status INT, type INT, "
                "trashed INT, project TEXT, area TEXT, start INT, startDate INT, deadline INT, "
                "creationDate REAL, userModificationDate REAL, stopDate REAL)"
            )
            conn.execute("INSERT INTO TMArea VALUES ('a1', 'Engineering')")
            packed_when = (2026 << 16) | (12 << 12) | (28 << 7)
            packed_deadline = (2026 << 16) | (12 << 12) | (31 << 7)
            conn.execute(
                "INSERT INTO TMTask VALUES ('t-open', 'Packed Date Task', 'notes', 0, 0, 0, NULL, 'a1', "
                "1, ?, ?, 1798000000, 1798000100, NULL)",
                (packed_when, packed_deadline),
            )
            conn.execute(
                "INSERT INTO TMTask VALUES ('t-cancel', 'Dropped Task', '', 2, 0, 0, NULL, 'a1', "
                "1, NULL, NULL, 1798000000, 1798000200, 1798000200)"
            )
            conn.commit()
        finally:
            conn.close()

        items, err = self.things.query_things_sqlite(db, include_completed=True, max_tasks=50)
        self.assertIsNone(err)
        by_id = {it["id"]: it for it in items}
        self.assertEqual(by_id["t-open"]["when"], "2026-12-28")
        self.assertEqual(by_id["t-open"]["deadline"], "2026-12-31")
        self.assertEqual(by_id["t-cancel"]["status"], "canceled")

    def test_sqlite_known_open_deleted_and_trashed_survive_max_tasks_cap(self) -> None:
        db = self.root / "capped.sqlite"
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("CREATE TABLE TMArea (uuid TEXT PRIMARY KEY, title TEXT)")
            conn.execute(
                "CREATE TABLE TMTask (uuid TEXT PRIMARY KEY, title TEXT, notes TEXT, status INT, type INT, "
                "trashed INT, project TEXT, area TEXT, creationDate REAL, userModificationDate REAL, stopDate REAL)"
            )
            for i in range(5):
                conn.execute(
                    "INSERT INTO TMTask VALUES (?, ?, '', 0, 0, 0, NULL, NULL, ?, ?, NULL)",
                    (f"open-{i}", f"Open Task {i}", 1798000000 + i, 1798000100 + i),
                )
            conn.execute(
                "INSERT INTO TMTask VALUES ('trashed-1', 'Trashed Item', '', 0, 0, 1, NULL, NULL, 1797999000, 1797999500, NULL)"
            )
            conn.commit()
        finally:
            conn.close()

        items, err = self.things.query_things_sqlite(
            db,
            include_completed=True,
            max_tasks=2,
            known_open=["trashed-1", "deleted-1"],
        )
        self.assertIsNone(err)
        by_id = {it["id"]: it for it in items}
        self.assertEqual(by_id["trashed-1"]["status"], "canceled")
        self.assertEqual(by_id["deleted-1"]["status"], "canceled")


class TestLarkCalendarV2Connector(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.lark_cal = _plugin_sync("lark-calendar")

    def _run_sync(self, config: dict):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with (
            mock.patch.object(self.lark_cal.PluginRuntime, "post_events", ack),
            mock.patch.object(sys, "argv", ["sync.py"]),
            redirect_stdout(out),
        ):
            self.assertEqual(self.lark_cal.main(), 0)
        return json.loads(out.getvalue()), captured

    def _poll(self, config, *pages):
        with (
            mock.patch.object(self.lark_cal.shutil, "which", return_value="fixture"),
            mock.patch.object(self.lark_cal, "now_ms", return_value=_utc_ms(2026, 12, 24)),
            mock.patch.object(self.lark_cal, "run_cmd_safe",
                              side_effect=[(0, json.dumps({"data": page}), "") for page in pages]),
        ):
            return self._run_sync(config)

    def test_task_rate_limit_retries_cancellations_and_never_tracks_unseen_tasks(self):
        original = self.lark_cal.PluginRuntime.__init__

        def capped(rt, *args, **kwargs):
            original(rt, *args, **kwargs)
            rt.rate_cap = 2

        cfg = {"sync_calendar": False, "sync_tasks": True}
        tasks = [{"guid": f"item-{n}", "summary": f"Plan {n}", "due": "2026-12-25T10:00:00Z"} for n in range(5)]
        delivered = set()
        with mock.patch.object(self.lark_cal.PluginRuntime, "__init__", capped):
            for _ in range(3):
                status, page = self._poll(cfg, {"items": tasks})
                self.assertEqual(len(page), 2)
                self.assertEqual(status["counts"]["tasks"], 2)
                delivered.update(e["provenance"]["source_id"].split(":")[-1] for e in page)
                state = json.loads((self.root / "state/checkpoint.json").read_text())
                self.assertEqual(set(state["tracked_tasks"]), delivered)
                self.assertNotIn("Plan ", json.dumps(state))
                tasks.reverse()
            self.assertEqual(len(delivered), 5)
            for count in (2, 2, 1):
                status, page = self._poll(cfg, {"items": []})
                self.assertEqual(len(page), count)
                self.assertEqual(status["counts"]["tasks_cancelled"], count)
                for ev in page:
                    self.assertEqual(ev["context"]["status"], "cancelled")
                    delivered.remove(ev["provenance"]["source_id"].split(":")[-1])
            self.assertFalse(delivered)

    def test_calendar_move_and_partial_pages_do_not_cancel_live_entries(self):
        cfg = {"calendar_ids": "second", "sync_tasks": False}
        item = {"event_id": "meeting", "summary": "Review", "start_time": "2026-12-25T10:00:00Z"}
        filled = {"items": [item]}
        empty = {"items": []}
        _, first = self._poll(cfg, filled, empty)
        self.assertEqual(len(first), 1)
        _, moved = self._poll(cfg, empty, filled)
        self.assertEqual(len(moved), 1)
        self.assertEqual(moved[0]["provenance"]["source_id"], first[0]["provenance"]["source_id"])
        self.assertEqual(moved[0]["context"]["status"], "confirmed")
        _, active = self._poll(cfg, {"items": [], "truncated": True}, empty)
        self.assertEqual(active, [])
        _, gone = self._poll(cfg, empty, empty)
        self.assertEqual(gone[0]["context"]["status"], "cancelled")

    def test_bad_task_does_not_close_other_tasks_in_scope(self):
        cfg = {"sync_calendar": False, "sync_tasks": True}
        task = {"guid": "open", "summary": "Review", "due": "2026-12-25T10:00:00Z"}
        _, first = self._poll(cfg, {"items": [task]})
        self.assertEqual(len(first), 1)
        for page in ({"items": [{}]}, {"items": [], "page_token": "another"}):
            _, events = self._poll(cfg, page)
            self.assertEqual(events, [])
        _, gone = self._poll(cfg, {"items": []})
        self.assertEqual(gone[0]["context"]["status"], "cancelled")

    def test_day_without_explicit_end_ends_at_next_calendar_midnight(self):
        m = self.lark_cal
        rt = m.PluginRuntime(m.PLUGIN_ID, m.SOURCE_NS, m.DEFAULT_PRIVACY)
        for day, hours in (("2026-03-08", 23), ("2026-11-01", 25)):
            ev = m.build_calendar_event(rt, {"summary": "Planning", "event_id": "one",
                "start_time": {"date": day, "timezone": "America/New_York"}})
            self.assertEqual(ev["t_end"] - ev["t_start"], hours * 3600000)
            self.assertTrue(ev["context"]["all_day"])

    def test_all_day_event_zero_timestamp_uses_date(self):
        ms, all_day, _ = self.lark_cal._parse_lark_time(
            {"date": "2026-12-25", "timestamp": "0", "timezone": "Asia/Shanghai"})
        self.assertEqual(ms, _utc_ms(2026, 12, 24, 16))
        self.assertTrue(all_day)

    def test_manifest_fail_closed_privacy_and_rsvp_all_day_semantics(self) -> None:
        manifest = json.loads(
            (ROOT / "plugins/rawmemory-connector-lark-calendar/manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["source_namespace"], "calendar.lark")
        self.assertEqual(manifest["default_privacy"], "local_only")
        self.assertEqual(manifest["consumption_mode"], "live_state")
        self.assertEqual(manifest["default_ttl_hours"], 336)

        rt = self.lark_cal.PluginRuntime(
            self.lark_cal.PLUGIN_ID, self.lark_cal.SOURCE_NS, self.lark_cal.DEFAULT_PRIVACY
        )
        now = _utc_ms(2026, 12, 24, 12, 0)

        # Inclusive all-day event in Asia/Shanghai (2026-12-26 full day -> 24h span)
        all_day = {
            "event_id": "evt-allday",
            "summary": "Planning Offsite",
            "status": "confirmed",
            "self_rsvp_status": "accept",
            "start_time": {"date": "2026-12-26", "timezone": "Asia/Shanghai"},
            "end_time": {"date": "2026-12-26", "timezone": "Asia/Shanghai"},
        }
        ev_allday = self.lark_cal.build_calendar_event(rt, all_day, now_override=now)
        assert ev_allday is not None
        self.assertEqual(ev_allday["privacy"]["tier"], "local_only")
        self.assertEqual(ev_allday["t_end"] - ev_allday["t_start"], 24 * 3600 * 1000)
        self.assertEqual(ev_allday["valid_until"], ev_allday["t_end"] + 2 * 3600 * 1000)
        self.assertEqual(ev_allday["context"]["timezone"], "Asia/Shanghai")
        self.assertEqual(ev_allday["context"]["rsvp_status"], "accepted")
        self.assertEqual(ev_allday["context"]["calendar_event_id"], "evt-allday")
        self.assertIn("calendar_event:evt-allday", ev_allday["anchors"])

        # Pass 2 identical build keeps provenance & cross-module join anchor deterministic
        ev_allday_pass2 = self.lark_cal.build_calendar_event(rt, all_day, now_override=now)
        assert ev_allday_pass2 is not None
        self.assertEqual(ev_allday["provenance"], ev_allday_pass2["provenance"])
        self.assertEqual(ev_allday_pass2["context"]["calendar_event_id"], "evt-allday")
        self.assertIn("calendar_event:evt-allday", ev_allday_pass2["anchors"])

        # RSVP accept -> decline updates same source_id with new hash and immediate expiry
        declined = dict(all_day, self_rsvp_status="decline")
        ev_dec = self.lark_cal.build_calendar_event(rt, declined, now_override=now)
        assert ev_dec is not None
        self.assertEqual(ev_dec["provenance"]["source_id"], ev_allday["provenance"]["source_id"])
        self.assertNotEqual(ev_dec["provenance"]["content_hash"], ev_allday["provenance"]["content_hash"])
        self.assertEqual(ev_dec["context"]["status"], "declined")
        self.assertEqual(ev_dec["context"]["calendar_event_id"], "evt-allday")
        self.assertIn("calendar_event:evt-allday", ev_dec["anchors"])
        self.assertLess(ev_dec["valid_until"], now)

    def test_disappeared_cancelled_event_reconciliation_and_warn_prefix_parsing(self) -> None:
        now = _utc_ms(2026, 12, 24, 12, 0)
        meeting_start = _utc_ms(2026, 12, 26, 2, 0)
        meeting_end = _utc_ms(2026, 12, 26, 3, 0)
        meeting = {
            "event_id": "evt-live-1",
            "summary": "Weekly Sync",
            "status": "confirmed",
            "self_rsvp_status": "accept",
            "start_time": {"timestamp": str(meeting_start // 1000), "timezone": "Asia/Shanghai"},
            "end_time": {"timestamp": str(meeting_end // 1000), "timezone": "Asia/Shanghai"},
        }
        warn_prefix = "[lark-cli] [WARN] proxy detected: HTTPS_PROXY=http://127.0.0.1:7897\n"
        payload_with_meeting = warn_prefix + json.dumps({"data": {"items": [meeting]}})
        payload_empty = warn_prefix + json.dumps({"data": {"items": []}})

        with (
            mock.patch.object(self.lark_cal.shutil, "which", return_value="/opt/homebrew/bin/lark-cli"),
            mock.patch.object(self.lark_cal, "now_ms", return_value=now),
        ):
            # Pass 1: active meeting tracked in checkpoint
            with mock.patch.object(
                self.lark_cal,
                "run_cmd_safe",
                side_effect=[(0, payload_with_meeting, ""), (0, payload_empty, "")],
            ):
                rep1, evs1 = self._run_sync({"sync_calendar": True, "sync_tasks": True})
            self.assertEqual(rep1["status"], "ok")
            self.assertEqual(len(evs1), 1)
            self.assertEqual(evs1[0]["context"]["status"], "confirmed")

            # Verify checkpoint holds zero personal titles
            chk_raw = (self.root / "state/checkpoint.json").read_text(encoding="utf-8")
            self.assertNotIn("Weekly Sync", chk_raw)

            # Pass 2: meeting cancelled in Lark -> omitted by +agenda -> reconciled to cancelled tombstone
            with mock.patch.object(
                self.lark_cal,
                "run_cmd_safe",
                side_effect=[(0, payload_empty, ""), (0, payload_empty, "")],
            ):
                rep2, evs2 = self._run_sync({"sync_calendar": True, "sync_tasks": True})
            self.assertEqual(rep2["status"], "ok")
            self.assertEqual(len(evs2), 1)
            self.assertEqual(evs2[0]["provenance"]["source_id"], evs1[0]["provenance"]["source_id"])
            self.assertEqual(evs2[0]["context"]["status"], "cancelled")
            self.assertLess(evs2[0]["valid_until"], now)

    def test_auth_required_and_task_completion_expiry(self) -> None:
        now = _utc_ms(2026, 12, 24, 12, 0)
        with (
            mock.patch.object(self.lark_cal.shutil, "which", return_value="/opt/homebrew/bin/lark-cli"),
            mock.patch.object(
                self.lark_cal,
                "run_cmd_safe",
                return_value=(1, "", "User identity is missing; run lark-cli auth login"),
            ),
        ):
            rep, evs = self._run_sync({"sync_calendar": True, "sync_tasks": True})
        self.assertEqual(rep["status"], "auth_required")
        self.assertEqual(evs, [])

        rt = self.lark_cal.PluginRuntime(
            self.lark_cal.PLUGIN_ID, self.lark_cal.SOURCE_NS, self.lark_cal.DEFAULT_PRIVACY
        )
        t_open = {
            "guid": "task-guid-1",
            "summary": "Review calendar schema",
            "status": "todo",
            "is_milestone": True,
            "due": {"timestamp": str(_utc_ms(2026, 12, 27, 10, 0)), "is_all_day": False},
        }
        ev_open = self.lark_cal.build_task_event(rt, t_open, now_override=now)
        assert ev_open is not None
        self.assertEqual(ev_open["valid_until"], _utc_ms(2026, 12, 27, 12, 0))
        self.assertEqual(ev_open["signal_hint"], "high")

        t_done = dict(t_open, status="done", completed_at=str(_utc_ms(2026, 12, 24, 11, 0)))
        ev_done = self.lark_cal.build_task_event(rt, t_done, now_override=now)
        assert ev_done is not None
        self.assertEqual(ev_done["provenance"]["source_id"], ev_open["provenance"]["source_id"])
        self.assertNotEqual(ev_done["provenance"]["content_hash"], ev_open["provenance"]["content_hash"])
        self.assertLess(ev_done["valid_until"], now)
        self.assertEqual(ev_done["context"]["status"], "completed")

    def test_has_more_and_related_toggle_prevent_false_task_cancellations(self) -> None:
        now = _utc_ms(2026, 12, 24, 12, 0)
        my_task = {
            "guid": "my-task-1",
            "summary": "My active task",
            "status": "todo",
            "due": {"timestamp": str(_utc_ms(2026, 12, 27, 10, 0))},
        }
        rel_task = {
            "guid": "rel-task-1",
            "summary": "Related task",
            "status": "todo",
            "due": {"timestamp": str(_utc_ms(2026, 12, 28, 10, 0))},
        }
        with (
            mock.patch.object(self.lark_cal.shutil, "which", return_value="/opt/homebrew/bin/lark-cli"),
            mock.patch.object(self.lark_cal, "now_ms", return_value=now),
        ):
            # Pass 1: both my + related tasks synced
            with mock.patch.object(
                self.lark_cal,
                "run_cmd_safe",
                side_effect=[
                    (0, json.dumps({"data": {"items": [my_task], "has_more": False}}), ""),
                    (0, json.dumps({"data": {"items": [rel_task], "has_more": False}}), ""),
                ],
            ):
                rep1, evs1 = self._run_sync({"sync_calendar": False, "sync_tasks": True, "include_related_tasks": True})
            self.assertEqual(rep1["status"], "ok")
            self.assertEqual(len(evs1), 2)

            # Pass 2: my_tasks returns has_more=True without my-task-1 AND related disabled -> ZERO false cancels!
            with mock.patch.object(
                self.lark_cal,
                "run_cmd_safe",
                side_effect=[(0, json.dumps({"data": {"items": [], "has_more": True}}), "")],
            ):
                rep2, evs2 = self._run_sync({"sync_calendar": False, "sync_tasks": True, "include_related_tasks": False})
            self.assertEqual(rep2["status"], "ok")
            self.assertEqual(evs2, [])


if __name__ == "__main__":
    unittest.main()
