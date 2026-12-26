"""Synthetic connector inputs only. No signed-in applications or external services."""
import base64
import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_delivery_and_release import load


def plugin(name):
    return load(name, f"plugins/rawmemory-connector-{name}/scripts/sync.py")


class HardeningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(os.environ, {
            "HOME": str(self.root), "RAW_MEMORY_DATA_DIR": str(self.root),
            "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
            "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.sdk = load("sdk", "sdk/rm_plugin_sdk.py")

    def run_sync(self, mod, **config):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events)}

        out = io.StringIO()
        with mock.patch.object(mod.PluginRuntime, "post_events", ack), mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(mod.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_loopback_bypasses_proxies_and_never_echoes_bad_http(self):
        server = load("verify", "scripts/verify_and_pack.py")._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        os.environ.update(ALL_PROXY="socks5h://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
        rt = self.sdk.PluginRuntime("fixture", "docs.test", "local_only")
        ev = rt.make_event(kind="note", t_start=1700000000000, source_id="item", title="Synthetic", text="")
        with mock.patch("urllib.request.proxy_bypass", return_value=False), \
                mock.patch("urllib.request.getproxies", side_effect=AssertionError("read ambient proxy")):
            for url in (server.base_url, server.base_url.replace("127.0.0.1", "localhost")):
                rt.workbench_url = url
                self.assertEqual(rt.post_events([ev])["batches"], 1)
        self.assertEqual(len(server.events), 2)
        with mock.patch("urllib.request.OpenerDirector.open", side_effect=http.client.BadStatusLine("untrusted")):
            with self.assertRaisesRegex(RuntimeError, "interrupted") as exc:
                rt.post_events([ev])
            self.assertNotIn("untrusted", str(exc.exception))

    def test_atomic_checkpoint_and_command_encoding(self):
        rt = self.sdk.PluginRuntime("fixture", "docs.test", "local_only")
        rt.save_checkpoint({"confirmed": 1})
        with mock.patch.object(os, "replace", side_effect=OSError):
            with self.assertRaises(OSError):
                rt.save_checkpoint({"confirmed": 2})
        self.assertEqual(rt.load_checkpoint(), {"confirmed": 1})
        self.assertEqual(list(rt.state_dir.iterdir()), [rt.checkpoint_path])
        cmd = [sys.executable, "-c", "import sys; sys.stderr.buffer.write(b'\\xff'); sys.stdout.buffer.write(sys.stdin.buffer.read())"]
        rc, out, _ = self.sdk.run_cmd_safe(cmd, stdin_text="\ufeff测试")
        self.assertEqual((rc, out), (0, "测试"))
        rc_bad, out_bad, _ = self.sdk.run_cmd_safe([*cmd[:2], "import sys; sys.stdout.buffer.write(b'ok\\xff')"])
        self.assertEqual((rc_bad, out_bad), (0, "ok\ufffd"))

    @unittest.skipUnless(sys.platform == "darwin", "synthetic JXA stubs use macOS")
    def test_calendar_jxa_older_master_null_and_throwing_optional_properties(self):
        cal = plugin("apple-calendar")
        injected = """
        const day = 86400000;
        const base = Date.UTC(2026, 5, 15, 12);
        const series = {
            uid: () => "series", startDate: () => new Date(base - 70 * day),
            endDate: () => new Date(base - 70 * day + 3600000),
            recurrence: () => "RRULE:FREQ=WEEKLY",
            excludedDates: () => [new Date(base + 7 * day)],
            summary: () => "Planning", description: () => null, location: () => { throw Error(); }
        };
        const single = {uid: () => "one", startDate: () => new Date(base),
            summary: () => null, description: () => "Briefing", location: () => null};
        const api = {calendars: () => [{events: {whose: query => () =>
            query._and.some(p => p.recurrence) ? [series] : [single]}}]};
        """
        def isolated(cmd, **kwargs):
            script = cmd[-1].replace('Application("Calendar")', "api")
            script = script.replace("const now = new Date();", "const now = new Date(base);")
            self.assertNotIn("Application(", script)
            p = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", injected + script],
                               capture_output=True, text=True, timeout=10, env={"TZ": "UTC"})
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.returncode, p.stdout, ""

        with mock.patch.object(cal, "run_cmd_safe", side_effect=isolated), \
                mock.patch.object(cal.shutil, "which", return_value="fake"), \
                mock.patch.object(cal, "now_ms", return_value=cal.parse_ics_timestamp("20260615T120000Z", 0)):
            rows, note = cal.query_macos_calendar_jxa(2, 9)
        self.assertIsNone(note)
        self.assertEqual([r["UID"] for r in rows], ["one", "series"])
        self.assertEqual((rows[0]["SUMMARY"], rows[1]["DESCRIPTION"], rows[1]["LOCATION"]), ("", "", ""))
        self.assertEqual(cal.parse_ics_timestamp(rows[1]["DTSTART"], 0), cal.parse_ics_timestamp("20260615T120000Z", 0))

    def test_ics_window_dst_exclusions_overrides_and_stable_ids(self):
        cal = plugin("apple-calendar")
        root = self.root / "inbox/calendar"
        root.mkdir(parents=True)
        path = root / "sample.ics"
        master = ("BEGIN:VEVENT\nUID:weekly\nSUMMARY:Standup\nDTSTART;TZID=America/New_York:20260223T090000\n"
                  "DTEND;TZID=America/New_York:20260223T100000\nRRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=7\n"
                  "EXDATE;TZID=America/New_York:20260304T090000,20260311T090000\nEND:VEVENT\n")
        exception = ("BEGIN:VEVENT\nUID:weekly\nSUMMARY:Rescheduled\n"
                     "RECURRENCE-ID;TZID=America/New_York:20260309T090000\nDTSTART:20260309T150000Z\nEND:VEVENT\n")
        path.write_text(master)
        stamp = lambda s: cal.parse_ics_timestamp(s, 0)
        with mock.patch.object(cal, "now_ms", return_value=stamp("20260307T120000Z")):
            opts = dict(use_apple_calendar_jxa=False, days_back=6, days_ahead=14)
            report, initial = self.run_sync(cal, **opts)
            self.assertEqual(report["status"], "ok")
            self.assertEqual([e["t_start"] for e in initial], list(map(stamp, [
                "20260302T140000Z", "20260309T130000Z", "20260316T130000Z"])))
            self.assertTrue(all(e["t_end"] - e["t_start"] == 3600000 for e in initial))
            path.write_text(exception + master)
            _, after = self.run_sync(cal, **opts)
        self.assertEqual(len(after), 3)
        self.assertEqual(after[1]["provenance"]["source_id"], initial[1]["provenance"]["source_id"])
        self.assertEqual(after[1]["t_start"], stamp("20260309T150000Z"))

    def test_ics_rule_boundaries_and_invalid_rules(self):
        cal = plugin("apple-calendar")
        notes = []
        now = cal.parse_ics_timestamp("20260401T000000Z", 0)
        def expand(rule):
            raw = {"DTSTART": "20260131T120000Z", "RRULE": rule}
            return cal.expand_recurrences([raw], 30, 90, notes, now=now)
        self.assertEqual(len(expand("FREQ=MONTHLY;UNTIL=20260531T120000Z")), 2)
        self.assertEqual(len(expand("FREQ=DAILY;INTERVAL=2;COUNT=17")), 2)
        self.assertEqual(len(expand("FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=5")), 1)
        self.assertEqual(len(expand("FREQ=MONTHLY;BYSETPOS=1")), 2)
        self.assertFalse(notes)
        self.assertEqual(expand("FREQ=DAILY;INTERVAL=0"), [])
        self.assertEqual(expand("FREQ=YEARLY;BYWEEKNO=1"), [])
        self.assertIn("calendar_recurrence_unsupported", notes)
        master = {"DTSTART": "20260101T000000Z", "RRULE": "FREQ=DAILY"}
        cancel = {"UID": "rescheduled", "STATUS": "cancelled"}
        limited = cal.expand_recurrences([master, cancel], 3, 3, notes, now=now, limit=2)
        self.assertIn(cancel, limited)
        self.assertEqual(len(limited), 2)
        self.assertIn("calendar_recurrence_budget_reached", notes)

    def test_undated_reminder_keeps_first_seen_while_live_ttl_refreshes(self):
        cal = plugin("apple-calendar")
        row = {"name": "Plan release", "id": "reminder"}
        opts = dict(use_apple_calendar_jxa=False, include_reminders=True)
        with mock.patch.object(cal, "query_macos_reminders_jxa", return_value=([row], None)):
            with mock.patch.object(cal, "now_ms", return_value=1700000000000):
                _, first = self.run_sync(cal, **opts)
            with mock.patch.object(cal, "now_ms", return_value=1700000002000):
                _, second = self.run_sync(cal, **opts)
        self.assertEqual(first[0]["provenance"], second[0]["provenance"])
        self.assertEqual(second[0]["valid_until"], 1700000002000 + cal.TTL_14D_MS)

    def test_github_parallel_calls_order_dedup_and_private_diagnostics(self):
        gh = plugin("github")
        manifest = json.loads((Path(gh.__file__).parents[1] / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("github_discussions", manifest["capabilities"])  # fixture builder only
        in_flight_search = 0
        max_search_concurrency = 0
        lock = threading.Lock()
        item = {"title": "Release plan", "repository": {"nameWithOwner": "fixture/work"}, "number": 1}
        def cli(args, **kwargs):
            nonlocal in_flight_search, max_search_concurrency
            is_search = len(args) > 1 and args[1] == "search"
            if is_search:
                with lock:
                    in_flight_search += 1
                    max_search_concurrency = max(max_search_concurrency, in_flight_search)
            try:
                if "prs" in args:
                    return 0, json.dumps([item]), ""
                if "issues" in args:
                    return 1, "", "HTTP 401: Bad credentials untrusted"
                return 1, "", "HTTP 403 API rate limit exceeded untrusted"
            finally:
                if is_search:
                    with lock:
                        in_flight_search -= 1

        with mock.patch.object(gh.shutil, "which", return_value="stub"), \
                mock.patch.object(gh, "run_cmd_safe", side_effect=cli):
            gh_opts = dict(sync_commits=False, sync_workflows=False, sync_releases=False)
            report, events = self.run_sync(gh, **gh_opts)
            _, retry = self.run_sync(gh, **gh_opts)
        self.assertLessEqual(max_search_concurrency, gh.GH_SEARCH_MAX_CONCURRENCY)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(report["notes"], ["issues_auth_required", "stars_rate_limited"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["context"]["role"], "authored")
        self.assertEqual(events[0]["provenance"], retry[0]["provenance"])
        state = json.loads((self.root / "state/checkpoint.json").read_text())
        self.assertEqual(state["last_sync_ms"], 0)
        self.assertGreater(state["feed_sync_ms"]["prs"], 0)
        self.assertGreater(state["feed_sync_ms"]["reviewed_prs"], 0)
        self.assertNotIn("issues", state["feed_sync_ms"])
        self.assertNotIn("stars", state["feed_sync_ms"])
        self.assertNotIn("fixture/work", json.dumps(state))
        for rc, out, reason in [(124, "", "timeout"), (0, "[null]", "invalid_response")]:
            with mock.patch.object(gh.shutil, "which", return_value="stub"), \
                    mock.patch.object(gh, "run_cmd_safe", return_value=(rc, out, "untrusted")) as cmd:
                report, _ = self.run_sync(
                    gh,
                    sync_prs=False,
                    sync_stars="false",
                    sync_commits=False,
                    sync_workflows=False,
                    sync_releases=False,
                )
            self.assertEqual(cmd.call_count, 1)
            self.assertEqual(report["notes"], ["issues_" + reason])

    def test_github_work_item_ttl_is_not_content(self):
        gh = plugin("github")
        rt = gh.PluginRuntime(gh.PLUGIN_ID, gh.SOURCE_NS, gh.DEFAULT_PRIVACY)
        item = {"title": "Release plan", "number": 1, "category": {}, "updatedAt": "invalid",
                "createdAt": "2023-01-01T00:00:00Z", "labels": ["a", "b"]}
        for build in (gh.build_pr_events, gh.build_issue_events, gh.build_discussion_events):
            a = build(rt, [item], now_override=1700000000000)[0]
            b = build(rt, [dict(item, labels=["b", "a"])], now_override=1700000010000)[0]
            self.assertEqual(a["t_start"], 1672531200000)
            self.assertEqual(a["provenance"], b["provenance"])
            self.assertEqual(b["valid_until"] - a["valid_until"], 10000)
            self.assertNotIn("None", a["content"]["tags"])

    def test_obsidian_decoding_frontmatter_and_links(self):
        obs = plugin("obsidian")
        rt = obs.PluginRuntime(obs.PLUGIN_ID, obs.SOURCE_NS, obs.DEFAULT_PRIVACY)
        note = ("---\ntitle: 发布决策\ntags: old\ntags:\n  - 标签\n---\n"
                "> [!info]- 说明\n> 参考 [[方案#章节|新设计]] 并更新记录。\n~~~\n[[example]]\n~~~")
        for encoding in ("gb18030", "utf-8-sig", "utf-16"):
            path = self.root / "a#b.md"
            path.write_bytes(note.encode(encoding))
            ev = obs.build_note_event(rt, 1700000000, "work & test", self.root, path.name)
            content = ev["content"]
            self.assertEqual(content["title"], "发布决策")
            self.assertEqual(content["tags"], ["标签"])
            self.assertEqual(content["wikilinks"], ["方案"])
            self.assertIn("参考 新设计", content["text"])
            self.assertNotIn("[!info]", content["text"])
            self.assertIn("[[example]]", content["text"])
            self.assertEqual(ev["provenance"]["locator"], "obsidian://open?vault=work%20%26%20test&file=a%23b.md")
        ordinary = "---\nSome ordinary content here.\n---"
        self.assertEqual(obs.parse_frontmatter(ordinary), ({}, ordinary))

    def test_obsidian_discovery_old_cache_and_stale_offset(self):
        obs = plugin("obsidian")
        for folder, data in [("Library/Application Support", []), (".config", {"vaults": {
            "a": {"path": "relative"}, "b": {"path": str(self.root / "vault")}}})]:
            config = self.root / folder / "obsidian/obsidian.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps(data), encoding="utf-8-sig")
        vault = self.root / "vault"
        vault.mkdir()
        self.assertEqual(obs.discover_vaults([]), [("vault", vault)])
        for i in range(2):
            (vault / f"{i}.md").write_text("Content for a synthetic decision.", encoding="utf-8")
        state = self.root / "state/checkpoint.json"
        report, events = self.run_sync(obs)
        self.assertEqual(len(events), 2)
        old = json.loads(state.read_text())
        old.pop("parser_version")
        old["offsets"][obs.sha256_text("vault")] = 100
        old["seen_hashes"] = dict.fromkeys(old["seen_hashes"], "obsolete")
        state.write_text(json.dumps(old))
        for _ in range(2):
            _, events = self.run_sync(obs, max_files=1)
            self.assertEqual(len(events), 1)
        self.assertFalse(self.run_sync(obs, max_files=1)[1])

    def test_mail_encoded_words_multipart_gb18030_html_and_attachments(self):
        mail = plugin("mail")
        rt = mail.PluginRuntime(mail.PLUGIN_ID, mail.SOURCE_NS, mail.DEFAULT_PRIVACY)
        title = base64.b64encode("发布确认".encode("gb18030"))
        text = ("<head><title>unwanted</title></head><style>unwanted</style>"
                "<div>确认&amp;发布<br>补充事项</div><script>unwanted</script>")
        raw = (b"Subject: =?GB18030?B?" + title + b"?=\r\n"
               b" =?utf-8?Q?_check?=\r\nReceived: untrusted\r\nMIME-Version: 1.0\r\n"
               b"Content-Type: multipart/mixed; boundary=sample\r\n\r\n"
               b"--sample\r\nContent-Type: text/plain\r\n\r\n \r\n"
               b"--sample\r\nContent-Type: text/html; charset=gb18030\r\n"
               b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(text.encode("gb18030")) +
               b"\r\n--sample\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\n"
               b"Subject: forwarded\r\n\r\nunwanted\r\n--sample--\r\n")
        (self.root / "sample.eml").write_bytes(raw)
        (self.root / "copy.emlx").write_bytes(str(len(raw)).encode() + b"\n" + raw + b"<plist>unwanted</plist>")
        (self.root / "empty.eml").write_bytes(b"")
        events, _ = mail.parse_mail_files(rt, self.root, 10, True)
        self.assertEqual(len(events), 2)
        for event in events:
            self.assertEqual(event["privacy"]["tier"], "local_only")
            self.assertEqual(event["content"]["title"], "发布确认 check")
            self.assertIn("确认&发布\n补充事项", event["content"]["text"])
            self.assertNotIn("unwanted", str(event))
            self.assertNotIn("untrusted", str(event))
        retry, _ = mail.parse_mail_files(rt, self.root, 10, True)
        self.assertEqual([e["provenance"] for e in events], [e["provenance"] for e in retry])

    def test_mail_broken_charset_and_plain_text_precedence(self):
        mail = plugin("mail")
        rt = mail.PluginRuntime(mail.PLUGIN_ID, mail.SOURCE_NS, mail.DEFAULT_PRIVACY)
        message = (b"From synthetic Sat Jan 01 00:00:00 2022\nSubject: =?x-unknown?B?" +
                   base64.b64encode("归档".encode("gb18030")) +
                   b"?=\nContent-Type: multipart/alternative; boundary=x\n\n"
                   b"--x\nContent-Type: text/plain; charset=unknown\n\n" + "完整说明".encode("gb18030") +
                   b"\n--x\nContent-Type: text/html\n\n<p>alternate</p>\n--x--\n")
        (self.root / "sample.mbox").write_bytes(message)
        events, _ = mail.parse_mail_files(rt, self.root, 10, False)
        self.assertEqual(events[0]["content"]["title"], "归档")
        self.assertIn("完整说明", events[0]["content"]["text"])
        self.assertNotIn("alternate", str(events))
        (self.root / "Library/Mail").mkdir(parents=True)
        with mock.patch.object(mail.os, "listdir", side_effect=AssertionError("unexpected probe")):
            self.run_sync(mail, read_apple_mail_emlx="false")
        with mock.patch.object(mail.os, "listdir", side_effect=PermissionError):
            report, _ = self.run_sync(mail, read_apple_mail_emlx=True)
        self.assertEqual(report["status"], "degraded")

    def test_lark_valid_empty_partial_errors_and_state_edits(self):
        lark = plugin("lark")
        empty = (0, '\ufeff[INFO] synthetic\n{"data":{"items":[]}}', "")
        failed = (0, '{"error":{"type":"authentication"}}', "")
        task = {"guid": "fixture", "summary": "Schedule review"}
        with mock.patch.object(lark.shutil, "which", return_value="fake"), \
                mock.patch.object(lark, "run_cmd_safe", return_value=empty):
            report, _ = self.run_sync(lark)
        self.assertEqual(report["status"], "ok")
        state = self.root / "state/checkpoint.json"
        previous = json.loads(state.read_text())["last_sync_ms"]
        with mock.patch.object(lark.shutil, "which", return_value="fake"), \
                mock.patch.object(lark, "run_cmd_safe", side_effect=[
                    (0, "malformed", ""), (0, json.dumps([task]), ""), failed]):
            report, events = self.run_sync(lark)
        self.assertEqual(report["status"], "degraded")
        self.assertIn("calendar_skipped(invalid_response)", report["notes"])
        self.assertEqual(json.loads(state.read_text())["last_sync_ms"], previous)
        self.assertNotIn("untrusted", lark._classify_cli_error(1, '{"error":{"type":"untrusted"}}', ""))
        with mock.patch.object(lark.shutil, "which", return_value="fake"), \
                mock.patch.object(lark, "run_cmd_safe", return_value=failed) as cli:
            self.assertEqual(self.run_sync(lark)[0]["status"], "auth_required")
            self.assertEqual(cli.call_count, 1)
        rt = lark.PluginRuntime(lark.PLUGIN_ID, lark.SOURCE_NS, lark.DEFAULT_PRIVACY)
        rt.load_checkpoint()
        for build, change in [(lark.build_calendar_events, {"status": "cancelled"}),
                              (lark.build_task_events, {"completed_at": "1700000000"})]:
            first = build(rt, [task])[0]
            second = build(rt, [dict(task, **change)])[0]
            self.assertEqual(first["privacy"]["tier"], "local_only")
            self.assertEqual(first["t_start"], second["t_start"])
            self.assertNotEqual(first["provenance"]["content_hash"], second["provenance"]["content_hash"])
        self.assertEqual(events[0]["t_start"], first["t_start"])

    def test_things_wal_race_and_linked_sidecar(self):
        things = plugin("things")
        db = self.root / "db.sqlite"
        db.write_bytes(b"synthetic")
        wal = self.root / "db.sqlite-wal"
        def during_copy(source, dest, **kwargs):
            if source == db:
                wal.write_bytes(b"changed")

        with mock.patch.object(things, "_copy_regular_bounded", side_effect=during_copy), \
                mock.patch.object(things.sqlite3, "connect", side_effect=AssertionError("torn copy opened")):
            self.assertEqual(things.query_things_sqlite(db, False, 5), ([], "sqlite_snapshot_busy"))
            wal.unlink()
            wal.symlink_to(db)
            self.assertEqual(things.query_things_sqlite(db, False, 5), ([], "sqlite_read_error(OSError)"))

    def test_things_json_missing_dates_and_status(self):
        things = plugin("things")
        inbox = self.root / "inbox/things"
        inbox.mkdir(parents=True)
        item = {"name": "整理发布说明", "id": "fixture", "tags": ["one"]}
        (inbox / "sample.json").write_bytes(json.dumps(
            [dict(item, id="done", status="completed"), item, item, dict(item, id="second")],
            ensure_ascii=False).encode("gb18030"))
        cfg = dict(include_completed=False, max_tasks=2, use_jxa=False)
        report, first = self.run_sync(things, **cfg)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(first), 2)
        self.assertEqual(first[0]["content"]["title"], item["name"])
        state = self.root / "state/checkpoint.json"
        before = json.loads(state.read_text())["last_sync_ms"]
        (inbox / "invalid.json").write_text("{")
        with mock.patch.object(things, "now_ms", return_value=before + 5000):
            report, second = self.run_sync(things, **cfg)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(before, json.loads(state.read_text())["last_sync_ms"])
        self.assertEqual(first[0]["provenance"], second[0]["provenance"])
        rt = things.PluginRuntime(things.PLUGIN_ID, things.SOURCE_NS, things.DEFAULT_PRIVACY)
        rt.load_checkpoint()
        changed = things.build_task_event(rt, dict(item, tags=["two"]))
        self.assertEqual(changed["t_start"], first[0]["t_start"])
        self.assertNotEqual(changed["provenance"]["content_hash"], first[0]["provenance"]["content_hash"])

    @unittest.skipUnless(sys.platform == "darwin", "synthetic JXA stubs use macOS")
    def test_optional_reminder_fields_do_not_drop_an_item(self):
        cal = plugin("apple-calendar")
        injected = """
        const item = {id: () => "synthetic", name: () => "Reminder", body: () => null,
            dueDate: () => { throw Error(); }};
        const api = {lists: () => [{name: () => "Tasks", reminders: {whose: () => () => [item]}}]};
        """
        def isolated(cmd, **kwargs):
            script = cmd[-1].replace('Application("Reminders")', "api")
            self.assertNotIn("Application(", script)
            p = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", injected + script],
                               input=kwargs["stdin_text"], capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.returncode, p.stdout, ""
        with mock.patch.object(cal, "run_cmd_safe", side_effect=isolated), \
                mock.patch.object(cal.shutil, "which", return_value="fake"):
            rows, note = cal.query_macos_reminders_jxa()
        self.assertIsNone(note)
        self.assertEqual((rows[0]["name"], rows[0]["body"], rows[0]["due"]), ("Reminder", "", ""))
