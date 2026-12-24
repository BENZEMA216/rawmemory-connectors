"""Local, synthetic checks. Never consult a signed-in application."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_delivery_and_release import ROOT, load


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = mock.patch.dict(os.environ, {
            "HOME": str(self.root), "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
            "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
            "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.cal = load("calendar_fixture", "plugins/rawmemory-connector-apple-calendar/scripts/sync.py")
        self.gh = load("github_fixture", "plugins/rawmemory-connector-github/scripts/sync.py")
        self.obs = load("notes_fixture", "plugins/rawmemory-connector-obsidian/scripts/sync.py")

    def run_local(self, module, config):
        captures = []
        def ack(_rt, events, **opts):
            captures.extend(events)
            return {"created": len(events), "submitted": len(events)}
        (self.root / "config.json").write_text(json.dumps(config))
        output = io.StringIO()
        with mock.patch.object(module.PluginRuntime, "post_events", ack), redirect_stdout(output), \
                mock.patch.object(sys, "argv", ["sync.py"]):
            self.assertEqual(module.main(), 0)
        return json.loads(output.getvalue()), captures

    def test_empty_and_failed_queries_are_distinct(self):
        config = {
            "sync_prs": True,
            "sync_issues": True,
            "sync_stars": True,
            "sync_commits": False,
            "sync_workflows": False,
            "sync_releases": False,
        }
        with mock.patch.object(self.gh.shutil, "which", return_value="fake_cli"), \
                mock.patch.object(self.gh, "_gh_json", side_effect=[[], None, [], []]):
            report, _ = self.run_local(self.gh, config)
        self.assertEqual(report["status"], "degraded")
        self.assertIn("reviewed_prs_unavailable", report["notes"])
        with mock.patch.object(self.gh.shutil, "which", return_value="fake_cli"), \
                mock.patch.object(self.gh, "_gh_json", return_value=[]):
            self.assertEqual(self.run_local(self.gh, config)[0]["status"], "ok")
        with mock.patch.object(self.cal, "query_macos_calendar_jxa", return_value=([], "fixture_timeout")):
            self.assertEqual(self.run_local(self.cal, {"use_apple_calendar_jxa": True})[0]["status"], "degraded")

    def test_unavailable_vault_is_not_a_successful_empty_sync(self):
        report, _ = self.run_local(self.obs, {"vault_paths": [str(self.root / "missing")]})
        self.assertEqual(report["status"], "degraded")
        self.assertNotIn(str(self.root), json.dumps(report))
        vault = self.root / "empty"
        vault.mkdir()
        self.assertEqual(self.run_local(self.obs, {"vault_paths": [str(vault)]})[0]["status"], "ok")
        self.assertEqual(self.run_local(self.obs, {"vault_paths": []})[0]["status"], "degraded")

    def test_reminder_completion_requires_a_previously_acknowledged_open_item(self):
        item = {"name": "Check draft", "id": "fixture-plan", "due": "2030-01-01T04:30:00Z"}
        config = {"include_reminders": True, "use_apple_calendar_jxa": False}
        with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([item], None)):
            _, first = self.run_local(self.cal, config)
        self.assertEqual(len(first), 1)
        with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([], "timeout")):
            report, none = self.run_local(self.cal, config)
        self.assertEqual(report["status"], "degraded")
        self.assertFalse(none)
        closed = dict(item, completed=True)
        with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=(
            [closed, dict(closed, id="unknown")], None
        )) as probe:
            report, last = self.run_local(self.cal, config)
        self.assertIn("fixture-plan", probe.call_args[0][0])
        self.assertEqual(len(last), 1)
        self.assertEqual(first[0]["provenance"]["source_id"], last[0]["provenance"]["source_id"])
        self.assertNotEqual(first[0]["provenance"]["content_hash"], last[0]["provenance"]["content_hash"])
        self.assertLess(last[0]["valid_until"], self.cal.now_ms())
        self.assertEqual(last[0]["context"]["status"], "completed")
        with mock.patch.object(self.cal, "query_macos_reminders_jxa", return_value=([closed], None)):
            self.assertFalse(self.run_local(self.cal, config)[1])

    @unittest.skipUnless(sys.platform == "darwin", "synthetic JXA stubs use macOS")
    def test_jxa_directly_on_local_synthetic_objects(self):
        injected = """
        const date = () => new Date("2030-01-01T04:30:00Z");
        const titles = () => "Schedule update";
        const event = {uid:titles, summary:titles, description:titles, location:titles,
            startDate:date, endDate:date, status:()=>"cancelled", sequence:()=>4, stampDate:date};
        const fakeList = {name:titles, events:{whose: () => () => [event]},
            reminders:{whose: () => () => []}};
        const complete = {id:()=>"marker-fixture", name:titles, body:titles, creationDate:date,
            dueDate:date, completionDate:date, completed:()=>true, container:()=>fakeList, exists:()=>true};
        const api = {calendars:()=>[fakeList], lists:()=>[fakeList],
            reminders:{byId: id=> { if(id!=="marker-fixture") throw Error("unexpected read"); return complete; }}};
        """
        def isolated(cmd, **options):
            self.assertNotIn("marker-fixture", str(cmd))
            script = cmd[-1].replace('Application("Calendar")', 'api').replace('Application("Reminders")', 'api')
            self.assertNotIn("Application(", script)
            p = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", injected+script],
                               text=True, input=options.get("stdin_text", ""), capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.returncode, p.stdout, ""
        with mock.patch.object(self.cal, "run_cmd_safe", side_effect=isolated), \
                mock.patch.object(self.cal.shutil, "which", return_value="/usr/bin/osascript"):
            events, note = self.cal.query_macos_calendar_jxa(2, 14)
            self.assertFalse(note)
            self.assertEqual(events[0]["STATUS"], "cancelled")
            changes, note = self.cal.query_macos_reminders_jxa(["marker-fixture"])
            self.assertFalse(note)
            self.assertEqual(changes[0]["id"], "marker-fixture")
            self.assertIs(changes[0]["completed"], True)

    def test_calendar_cancellation_requires_no_title_or_time_and_resists_old_files(self):
        root = self.root / "import"
        root.mkdir()
        config = {"ics_dirs": [str(root)], "use_apple_calendar_jxa": False}
        def write(name, seq, props, method="REQUEST"):
            (root / name).write_text(
                f"BEGIN:VCALENDAR\nMETHOD:{method}\nBEGIN:VEVENT\nUID:fixture-uid\n"
                f"SEQUENCE:{seq}\nDTSTAMP:20261201T120000Z\n{props}END:VEVENT\nEND:VCALENDAR\n"
            )
        first = "DTSTART:20300101T120000Z\nSUMMARY:Old invite\n"
        write("z-original.ics", 1, first + "BEGIN:VALARM\nDESCRIPTION:Alarm only\nEND:VALARM\n")
        _, initial = self.run_local(self.cal, config)
        self.assertEqual(len(initial), 1)
        self.assertNotIn("Alarm only", str(initial))
        key = initial[0]["provenance"]["source_id"]
        write("a-cancel.ics", 3, "", "CANCEL")
        write("m-shift.ics", 2, first.replace("20300101", "20300104"))
        _, cancelled = self.run_local(self.cal, config)
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(cancelled[0]["provenance"]["source_id"], key)
        self.assertEqual(cancelled[0]["context"]["status"], "cancelled")
        self.assertLess(cancelled[0]["valid_until"], self.cal.now_ms())
        (root / "a-cancel.ics").unlink()
        self.assertFalse(self.run_local(self.cal, config)[1])
        write("m-shift.ics", 4, first.replace("20300101", "20300104"))
        _, reopen = self.run_local(self.cal, config)
        self.assertEqual(len(reopen), 1)
        self.assertEqual(reopen[0]["context"]["status"], "confirmed")
        self.assertEqual(reopen[0]["provenance"]["source_id"], key)
        self.assertGreater(reopen[0]["t_start"], initial[0]["t_start"])

    def test_bookmark_has_its_own_clock(self):
        rt = self.gh.PluginRuntime(self.gh.PLUGIN_ID, self.gh.SOURCE_NS, "shareable")
        seen = {}
        repo = {"full_name":"fixture/check", "description":"Synthetic bookmark"}
        def build(item, now):
            return self.gh.build_star_events(rt, [item], now_override=now, first_seen=seen)[0]
        first = build(repo, 1700000000000)
        second = build(dict(repo, updated_at="2026-12-08T00:00:00Z"), 1790000000000)
        self.assertEqual(first["t_start"], second["t_start"])
        self.assertEqual(first["provenance"]["content_hash"], second["provenance"]["content_hash"])
        self.assertEqual(first["context"]["time_basis"], "first_seen")
        stamped = build({"repo":repo, "starred_at":"2023-01-01T00:00:00Z"}, 1800000000000)
        self.assertEqual(stamped["t_start"], 1672531200000)
        self.assertEqual(stamped["context"]["time_basis"],"starred_at")
        self.assertNotIn("valid_until",stamped)
        self.assertEqual(first["provenance"]["source_id"],stamped["provenance"]["source_id"])
        self.assertNotIn("fixture/check",json.dumps(seen))
