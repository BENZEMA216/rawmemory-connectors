"""Wave 3U-4 P0/P1/P2 reliability & security hardening tests across SDK and companion plugins.

Strictly synthetic fixtures only; zero raw secret literals, zero live services.
"""

from __future__ import annotations

import base64
import email
import email.policy
import io
import json
import mailbox
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_delivery_and_release import load

REPO_ROOT = Path(__file__).resolve().parents[1]


def _plugin(name: str):
    return load(f"w3u_{name.replace('-', '_')}", f"plugins/rawmemory-connector-{name}/scripts/sync.py")


class TestSdkHardening(unittest.TestCase):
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
        self.sdk = load("w3u_sdk", "sdk/rm_plugin_sdk.py")

    def test_parse_iso_to_ms_yyyymmdd_and_small_digit_strings(self) -> None:
        expected_20261226 = int(datetime(2026, 12, 26, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertEqual(self.sdk.parse_iso_to_ms("20261226", 0), expected_20261226)
        self.assertEqual(self.sdk.parse_iso_to_ms("19700101", -1), 0)
        self.assertEqual(self.sdk.parse_iso_to_ms("99999999", 77), 77)
        self.assertEqual(self.sdk.parse_iso_to_ms("123", 77), 77)
        self.assertEqual(self.sdk.parse_iso_to_ms(123, 77), 77)
        self.assertEqual(self.sdk.parse_iso_to_ms(True, 77), 77)
        self.assertEqual(self.sdk.parse_iso_to_ms("1700000000", 0), 1700000000000)
        self.assertEqual(self.sdk.parse_iso_to_ms("1700000000000", 0), 1700000000000)

    def test_run_cmd_safe_decodes_non_utf8_stdout_with_replace(self) -> None:
        rc, out, err = self.sdk.run_cmd_safe(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'caf\\xe9 \\x80\\xff')"]
        )
        self.assertEqual(rc, 0)
        self.assertIn("caf", out)
        self.assertIn("\ufffd", out)
        self.assertEqual(err, "")

    def test_read_regular_bounds_config_checkpoint_and_manifest_symlink(self) -> None:
        # Oversized config refused
        cfg_path = self.root / "config.json"
        cfg_path.write_bytes(b"{" + b" " * 128 + b"}")
        with mock.patch.object(self.sdk, "MAX_CONFIG_BYTES", 64):
            rt = self.sdk.PluginRuntime("fixture", "docs.test", "local_only")
            with self.assertRaisesRegex(RuntimeError, "size limit"):
                rt.load_config({})

        # Oversized checkpoint refused
        cfg_path.write_text("{}", encoding="utf-8")
        rt = self.sdk.PluginRuntime("fixture", "docs.test", "local_only")
        rt.state_dir.mkdir(parents=True, exist_ok=True)
        rt.checkpoint_path.write_bytes(b"{" + b" " * 128 + b"}")
        with mock.patch.object(self.sdk, "MAX_CHECKPOINT_BYTES", 64):
            with self.assertRaisesRegex(RuntimeError, "size limit"):
                rt.load_checkpoint()

        # Symlinked manifest.json refused
        pdir = self.root / "plugin"
        pdir.mkdir()
        real_manifest = self.root / "real_manifest.json"
        real_manifest.write_text(json.dumps({"id": "fixture", "schema_version": 2}), encoding="utf-8")
        (pdir / "manifest.json").symlink_to(real_manifest)
        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_DIR": str(pdir)}):
            with self.assertRaises(RuntimeError):
                self.sdk.PluginRuntime("fixture", "docs.test", "local_only")

        # Oversized regular manifest.json refused
        (pdir / "manifest.json").unlink()
        (pdir / "manifest.json").write_bytes(b"{" + b" " * 128 + b"}")
        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_DIR": str(pdir)}), \
                mock.patch.object(self.sdk, "MAX_MANIFEST_BYTES", 64):
            with self.assertRaisesRegex(RuntimeError, "size limit"):
                self.sdk.PluginRuntime("fixture", "docs.test", "local_only")

    def test_iter_files_limited_skips_sf_dataless_and_symlink_dirs(self) -> None:
        scan_root = self.root / "scan"
        scan_root.mkdir()
        normal = scan_root / "normal.json"
        dataless = scan_root / "evicted.json"
        normal.write_text("{}", encoding="utf-8")
        dataless.write_text("{}", encoding="utf-8")

        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret.json").write_text("{}", encoding="utf-8")
        (scan_root / "linked_dir").symlink_to(outside, target_is_directory=True)

        orig_lstat = Path.lstat

        def fake_lstat(path_self: Path):
            st = orig_lstat(path_self)
            if path_self.name == "evicted.json":
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_flags=self.sdk.SF_DATALESS,
                    st_size=st.st_size,
                    st_blocks=st.st_blocks,
                )
            return st

        with mock.patch.object(Path, "lstat", fake_lstat):
            found = list(self.sdk.iter_files_limited(scan_root, (".json",), max_files=20))
        self.assertEqual([p.name for p in found], ["normal.json"])


class TestLinearHardening(unittest.TestCase):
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
        self.linear = _plugin("linear")

    def test_manifest_removes_dead_api_env_option_and_field(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "plugins" / "rawmemory-connector-linear" / "manifest.json").read_text(encoding="utf-8")
        )
        schema = {field["key"]: field for field in manifest["settings_schema"]}
        self.assertNotIn("api_key_env", schema)
        auth_values = [opt["value"] for opt in schema["auth_mode"]["options"]]
        self.assertNotIn("api_env", auth_values)
        self.assertIn("auto", auth_values)
        self.assertIn("linear_cli", auth_values)

    def test_query_linear_api_env_blocks_redirects_without_leaking_auth(self) -> None:
        seen_target_auth = []

        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if self.path == "/graphql":
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/leak")
                    self.end_headers()
                    return
                seen_target_auth.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        real_req = self.linear.urllib.request.Request

        def redirect_request(url, *a, **kw):
            return real_req(f"http://127.0.0.1:{srv.server_port}/graphql", *a, **kw)

        synthetic_val = "lin_" + "synthetic_test_val_001"
        with mock.patch.dict(os.environ, {"SYNTHETIC_LINEAR_ENV": synthetic_val}), \
                mock.patch.object(self.linear.urllib.request, "Request", side_effect=redirect_request):
            data, err = self.linear._query_linear_api_env("{ viewer { id } }", {}, "SYNTHETIC_LINEAR_ENV")
        self.assertIsNone(data)
        self.assertEqual(err, "redirect_blocked")
        self.assertEqual(seen_target_auth, [])

    def test_legacy_api_env_mode_reports_sandbox_block_note(self) -> None:
        (self.root / "config.json").write_text(json.dumps({"auth_mode": "api_env"}), encoding="utf-8")
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["sync.py"]), redirect_stdout(out):
            self.assertEqual(self.linear.main(), 0)
        summary = json.loads(out.getvalue())
        self.assertEqual(summary["status"], "auth_required")
        self.assertTrue(any("api_env_blocked_by_host_sandbox" in n for n in summary.get("notes", [])))


class TestMailHardening(unittest.TestCase):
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
        self.mail = _plugin("mail")

    def test_emlx_priority_prevents_archive_and_all_mail_starvation(self) -> None:
        mail_root = self.root / "Mail" / "V10"
        acc1 = mail_root / "AAA-Account-1"
        acc2 = mail_root / "BBB-Account-2"
        all_mail_dir = acc1 / "All Mail.mbox" / "Data" / "Messages"
        archive_dir = acc1 / "Archive.mbox" / "Data" / "Messages"
        inbox1_dir = acc1 / "INBOX.mbox" / "Data" / "Messages"
        sent1_dir = acc1 / "Sent Messages.mbox" / "Data" / "Messages"
        gmail_sent_dir = acc1 / "[Gmail].mbox" / "Sent Mail.mbox" / "Data" / "Messages"
        inbox2_dir = acc2 / "INBOX.mbox" / "Data" / "Messages"
        for d in (all_mail_dir, archive_dir, inbox1_dir, sent1_dir, gmail_sent_dir, inbox2_dir):
            d.mkdir(parents=True)

        # Populate All Mail + Archive with many messages exceeding scan_cap
        for i in range(40):
            (all_mail_dir / f"old_all_{i:03d}.emlx").write_bytes(b"10\nSubject: x\n")
            (archive_dir / f"old_arc_{i:03d}.emlx").write_bytes(b"10\nSubject: y\n")

        targets = [
            inbox1_dir / "inbox1_recent.emlx",
            sent1_dir / "sent1_recent.emlx",
            gmail_sent_dir / "gmail_sent_recent.emlx",
            inbox2_dir / "inbox2_recent.emlx",
        ]
        now_s = time.time()
        for idx, fp in enumerate(targets):
            fp.write_bytes(b"10\nSubject: z\n")
            os.utime(fp, (now_s + idx + 10, now_s + idx + 10))

        picked = self.mail._iter_emlx_newest_first(mail_root, max_files=10, scan_cap=20)
        picked_names = {p.name for p in picked}
        for fp in targets:
            self.assertIn(fp.name, picked_names)

    def test_base64_attachment_size_estimated_without_decoding(self) -> None:
        orig_get_payload = email.message.Message.get_payload

        def guarded_get_payload(part_self, i=None, decode=False):
            if decode and part_self.get_content_type() == "application/pdf":
                raise AssertionError("Should not base64-decode attachment to estimate size")
            return orig_get_payload(part_self, i=i, decode=decode)

        for raw_payload in (b"Man", b"Ma", b"M", b"A" * 1025):
            b64 = base64.encodebytes(raw_payload).decode("ascii")
            raw_msg = (
                "From: a@example.invalid\r\n"
                "Subject: Attachment test\r\n"
                "MIME-Version: 1.0\r\n"
                "Content-Type: multipart/mixed; boundary=bnd\r\n\r\n"
                "--bnd\r\nContent-Type: text/plain\r\n\r\nHello\r\n"
                "--bnd\r\nContent-Type: application/pdf\r\n"
                "Content-Disposition: attachment; filename=\"report.pdf\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\n"
                + b64
                + "\r\n--bnd--\r\n"
            ).encode("utf-8")
            msg = email.message_from_bytes(raw_msg, policy=email.policy.default)
            with mock.patch.object(email.message.Message, "get_payload", guarded_get_payload):
                atts = self.mail._extract_mime_attachments(msg)
            self.assertEqual(len(atts), 1)
            self.assertEqual(atts[0]["byte_size"], len(raw_payload))

    def test_mail_ram_caps_dataless_symlinks_and_containment_fail_closed(self) -> None:
        inbox = self.root / "mail_box"
        inbox.mkdir()
        small_eml = inbox / "small.eml"
        big_eml = inbox / "big.eml"
        small_eml.write_text("From: a@example.invalid\r\nSubject: Small\r\n\r\nHi there", encoding="utf-8")
        big_eml.write_text("From: a@example.invalid\r\nSubject: Big\r\n\r\n" + ("X" * 512), encoding="utf-8")

        # mbox with one small and one oversized message
        mb_path = inbox / "archive.mbox"
        with closing(mailbox.mbox(str(mb_path), create=True)) as mb:
            mb.add(b"From a@example.invalid Mon Jan 1 00:00:00 2026\nSubject: MboxSmall\n\nBody\n")
            mb.add(b"From a@example.invalid Mon Jan 1 00:00:00 2026\nSubject: MboxBig\n\n" + b"Y" * 512 + b"\n")
            mb.flush()

        # Symlinked .eml must be refused
        outside = self.root / "outside.eml"
        outside.write_text("From: a@example.invalid\r\nSubject: Outside\r\n\r\nSecret", encoding="utf-8")
        (inbox / "link.eml").symlink_to(outside)

        rt = self.mail.PluginRuntime(self.mail.PLUGIN_ID, self.mail.SOURCE_NS, self.mail.DEFAULT_PRIVACY)
        with mock.patch.object(self.mail, "MAX_MAIL_MESSAGE_BYTES", 200):
            evs, _ = self.mail.parse_mail_files(rt, inbox, 10, False)
        titles = {e["content"]["title"] for e in evs}
        self.assertEqual(titles, {"Small", "MboxSmall"})

        # Containment escape on relative_to ValueError skips file (fail closed!)
        with mock.patch.object(Path, "relative_to", side_effect=ValueError("outside")):
            files, _ = self.mail._iter_local_mail_files([inbox])
        self.assertEqual(files, [])


class TestLarkHardening(unittest.TestCase):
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
        self.meetings = _plugin("lark-meetings")
        self.lcal = _plugin("lark-calendar")
        self.ldocs = _plugin("lark-docs")
        self.lim = _plugin("lark-im")

    def test_lark_meetings_per_meeting_partial_does_not_drop_healthy_transcriptless_sibling(self) -> None:
        (self.root / "config.json").write_text(
            json.dumps(
                {
                    "days_back": "7",
                    "max_meetings": "10",
                    "include_participants": False,
                    "include_notes": True,
                    "include_minutes": False,
                    "include_transcript": True,
                }
            ),
            encoding="utf-8",
        )

        def fake_cli(args, **kw):
            head = tuple(args[:2])
            if head == ("vc", "+search"):
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {"meeting_id": "mtg_fail", "topic": "Failing Note Meeting", "start_time": "2026-12-20T09:00:00Z"},
                                    {"meeting_id": "mtg_plain", "topic": "Healthy Transcriptless Standup", "start_time": "2026-12-20T10:00:00Z"},
                                ],
                                "has_more": False,
                            }
                        }
                    ),
                    "",
                )
            if head == ("vc", "+detail"):
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {"meeting_id": "mtg_fail", "note_id": "note_fail_01"},
                                    {"meeting_id": "mtg_plain"},
                                ]
                            }
                        }
                    ),
                    "",
                )
            if head == ("note", "+detail"):
                return 1, json.dumps({"error": {"type": "not_found", "message": "not found"}}), ""
            return 0, json.dumps({"data": {"items": []}}), ""

        captured = []

        def ack(_rt, events, **kw):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with mock.patch.object(self.meetings, "_check_lark_user_auth", return_value=(True, "ok")), \
                mock.patch.object(self.meetings, "_run_lark_cli", side_effect=fake_cli), \
                mock.patch.object(self.meetings.PluginRuntime, "post_events", ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.meetings.main(), 0)

        summary = json.loads(out.getvalue())
        self.assertEqual(summary["status"], "degraded")
        self.assertEqual(summary["preserved_transcripts"], 1)
        # Healthy transcriptless sibling WAS emitted cleanly!
        self.assertEqual([e["context"]["meeting_id"] for e in captured], ["mtg_plain"])
        ckpt = json.loads((self.root / "state" / "checkpoint.json").read_text(encoding="utf-8"))
        self.assertIn("mtg_fail", ckpt["pending_minutes_retry"])
        self.assertNotIn("mtg_plain", ckpt["pending_minutes_retry"])

    def test_lark_meetings_wall_clock_budget_stops_cleanly_and_checkpoints_completed(self) -> None:
        clock = [100.0]

        def fake_mono():
            return clock[0]

        note_calls = []

        def fake_cli(args, **kw):
            head = tuple(args[:2])
            if head == ("vc", "+search"):
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {"meeting_id": "m1", "topic": "First Done", "start_time": "2026-12-20T09:00:00Z"},
                                    {"meeting_id": "m2", "topic": "Second Deferred", "start_time": "2026-12-20T10:00:00Z"},
                                ],
                                "has_more": False,
                            }
                        }
                    ),
                    "",
                )
            if head == ("vc", "+detail"):
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {"meeting_id": "m1", "note_id": "n1"},
                                    {"meeting_id": "m2", "note_id": "n2"},
                                ]
                            }
                        }
                    ),
                    "",
                )
            if head == ("note", "+detail"):
                nid = args[args.index("--note-id") + 1]
                note_calls.append(nid)
                clock[0] += 5.0  # Exhaust 5s budget after m1!
                return 0, json.dumps({"data": {"note_id": nid, "note_display_type": "normal"}}), ""
            return 0, json.dumps({"data": {"items": []}}), ""

        notes = []
        with mock.patch.object(self.meetings.time, "monotonic", side_effect=fake_mono), \
                mock.patch.object(self.meetings, "_run_lark_cli", side_effect=fake_cli):
            recs, auth_req = self.meetings._fetch_live_meetings(
                days_back=7,
                max_meetings=10,
                include_participants=False,
                include_notes=True,
                include_minutes=False,
                include_transcript=False,
                notes=notes,
                wall_budget_s=5.0,
            )
        self.assertFalse(auth_req)
        self.assertEqual(note_calls, ["n1"])
        self.assertIn("wall_budget_reached(notes)", notes)
        by_id = {r["meeting_id"]: r for r in recs}
        self.assertNotIn("_partial_error", by_id["m1"])
        self.assertEqual(by_id["m2"].get("_partial_error"), "wall_budget_reached")

    def test_lark_meetings_inline_secret_redaction_and_local_only_demotion(self) -> None:
        # Dynamically construct synthetic token/key patterns (zero raw secret literals)
        syn_tok = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        syn_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvAIBADANBgkq\n-----END " + "PRIVATE KEY-----"
        raw_rec = {
            "meeting_id": "mtg_sec_1",
            "topic": f"Key rotation {syn_tok}",
            "start_time": "2026-12-20T09:00:00Z",
            "summary": f"Shared {syn_tok} during debug",
            "todos": [{"content": f"Rotate {syn_tok}"}],
            "chapters": [{"title": "Auth", "summary": syn_pem}],
            "transcript": f"Alex 00:00:01\nToken was {syn_tok}\n{syn_pem}",
        }
        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"}):
            rt = self.meetings.PluginRuntime(
                self.meetings.PLUGIN_ID, self.meetings.SOURCE_NS, self.meetings.DEFAULT_PRIVACY
            )
            ev = self.meetings.build_meeting_events(rt, [raw_rec])[0]
        blob = json.dumps(ev, ensure_ascii=False)
        self.assertNotIn(syn_tok, blob)
        self.assertNotIn("MIIEvAIBADANBgkq", blob)
        self.assertIn("[REDACTED_SECRET]", blob)
        self.assertEqual(ev["privacy"]["tier"], "local_only")
        self.assertIn("secret_redacted", ev["privacy"]["pii_tags"])

    def test_lark_calendar_and_docs_set_notifier_and_proxy_warn_env(self) -> None:
        # lark-docs sets env before auth check
        seen_env_docs = {}

        def fake_docs_cmd(cmd, **kw):
            seen_env_docs["update"] = os.environ.get("LARKSUITE_CLI_NO_UPDATE_NOTIFIER")
            seen_env_docs["proxy"] = os.environ.get("LARK_CLI_NO_PROXY_WARN")
            return 0, json.dumps({"identities": {"user": {"available": True}}}), ""

        with mock.patch.object(self.ldocs, "run_cmd_safe", side_effect=fake_docs_cmd):
            ok, _ = self.ldocs._check_user_auth_status()
        self.assertTrue(ok)
        self.assertEqual(seen_env_docs, {"update": "1", "proxy": "1"})

        # lark-calendar sets env in main before calling lark-cli
        os.environ.pop("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", None)
        os.environ.pop("LARK_CLI_NO_PROXY_WARN", None)
        (self.root / "config.json").write_text(
            json.dumps({"sync_calendar": True, "sync_tasks": False}), encoding="utf-8"
        )
        seen_env_cal = {}

        def fake_cal_cmd(cmd, **kw):
            seen_env_cal["update"] = os.environ.get("LARKSUITE_CLI_NO_UPDATE_NOTIFIER")
            seen_env_cal["proxy"] = os.environ.get("LARK_CLI_NO_PROXY_WARN")
            return 0, json.dumps({"data": {"items": [], "has_more": False}}), ""

        out = io.StringIO()
        with mock.patch.object(self.lcal.shutil, "which", return_value="/usr/bin/lark-cli"), \
                mock.patch.object(self.lcal, "run_cmd_safe", side_effect=fake_cal_cmd), \
                mock.patch.object(
                    self.lcal.PluginRuntime,
                    "post_events",
                    return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                ), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.lcal.main(), 0)
        self.assertEqual(seen_env_cal, {"update": "1", "proxy": "1"})

    def test_cli_leading_dash_injection_blocked_across_lark_and_releases(self) -> None:
        # lark-docs rejects leading-dash space_id and doc token without invoking CLI
        with mock.patch.object(self.ldocs, "run_cmd_safe", side_effect=AssertionError("must not invoke")):
            self.assertEqual(self.ldocs._fetch_wiki_nodes("--format"), (None, "invalid_id"))
            self.assertEqual(self.ldocs._fetch_doc_markdown("-x"), ("", None, "invalid_id"))

        # lark-calendar rejects leading-dash calendar_id without invoking CLI
        (self.root / "config.json").write_text(
            json.dumps({"sync_calendar": True, "sync_tasks": False, "calendar_ids": ["--evil"]}),
            encoding="utf-8",
        )
        cal_cmds = []

        def fake_cal(cmd, **kw):
            cal_cmds.append(cmd)
            return 0, json.dumps({"data": {"items": [], "has_more": False}}), ""

        out = io.StringIO()
        with mock.patch.object(self.lcal.shutil, "which", return_value="/usr/bin/lark-cli"), \
                mock.patch.object(self.lcal, "run_cmd_safe", side_effect=fake_cal), \
                mock.patch.object(
                    self.lcal.PluginRuntime,
                    "post_events",
                    return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                ), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.lcal.main(), 0)
        self.assertFalse(any("--evil" in c for c in cal_cmds))
        self.assertIn("calendar_skipped(invalid_id)", json.loads(out.getvalue()).get("notes", []))

        # lark-meetings rejects leading-dash note_id / minute_token / meeting_id
        self.assertFalse(self.meetings._is_safe_cli_id("--inject"))
        self.assertFalse(self.meetings._is_safe_page_token("--inject"))
        self.assertFalse(self.meetings._DOC_TOKEN_RE.match("-badtoken123"))

        # lark-im rejects leading-dash chat_id / thread_id / page_token
        self.assertIsNone(self.lim._SAFE_IM_CLI_ID_RE.match("--chat"))
        self.assertFalse(self.lim._is_safe_im_page_token("--token"))

        # releases rejects leading-dash vercel project, asc app_id, and non-numeric gh dep_id
        rel = _plugin("releases")
        with mock.patch.object(rel.shutil, "which", return_value="/usr/bin/stub"), \
                mock.patch.object(rel, "run_cmd_safe", side_effect=AssertionError("must not invoke")):
            items_v, notes_v = rel._query_vercel_deployments(["--token=leak"])
            self.assertEqual(items_v, [])
            self.assertIn("vercel_invalid_project", notes_v)

            items_a, notes_a = rel._query_appstore_connect(["--profile=prod"])
            self.assertEqual(items_a, [])
            self.assertIn("asc_invalid_app_id", notes_a)

        gh_calls = []

        def fake_gh(cmd, **kw):
            gh_calls.append(cmd)
            if "/deployments?per_page=5" in cmd[-1]:
                return 0, json.dumps([{"id": "../hooks", "environment": "production"}]), ""
            raise AssertionError(f"Should not fetch invalid dep_id: {cmd}")

        with mock.patch.object(rel.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(rel, "run_cmd_safe", side_effect=fake_gh):
            items_g, notes_g = rel._query_github_deployments(["example-org/core"], 5)
        self.assertEqual(items_g, [])
        self.assertIn("github_deployment_invalid_id", notes_g)


class TestAppleCalendarGitHubAndGitLocalHardening(unittest.TestCase):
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

    def test_apple_calendar_prunes_and_caps_checkpoint_state(self) -> None:
        cal = _plugin("apple-calendar")
        poll_time = 1798243200000  # 2026-12-26T00:00:00Z
        old_ms = poll_time - 400 * cal.ONE_DAY_MS
        recent_ms = poll_time - 5 * cal.ONE_DAY_MS

        first_starts = {
            "active_uid": old_ms,
            "expired_uid": old_ms,
            **{f"recent_{i:03d}": recent_ms + i * 1000 for i in range(20)},
        }
        versions = {
            "active_uid": {str(old_ms): [1, old_ms, 0, "event"]},
            "expired_uid": {str(old_ms): [1, old_ms, 0, "event"]},
            "many_slots": {str(recent_ms + i * 1000): [0, recent_ms + i * 1000, 0, "master"] for i in range(15)},
            **{f"recent_{i:03d}": {str(recent_ms + i * 1000): [0, recent_ms + i * 1000, 0, "event"]} for i in range(20)},
        }
        p_fs, p_ver = cal._prune_calendar_checkpoint_state(
            first_starts,
            versions,
            active_uids={"active_uid"},
            poll_time=poll_time,
            days_back=30,
            max_first_starts=10,
            max_version_uids=10,
            max_slots_per_uid=5,
        )
        self.assertIn("active_uid", p_fs)
        self.assertNotIn("expired_uid", p_fs)
        self.assertLessEqual(len(p_fs), 10)
        self.assertIn("active_uid", p_ver)
        self.assertNotIn("expired_uid", p_ver)
        self.assertLessEqual(len(p_ver), 10)
        if "many_slots" in p_ver:
            self.assertLessEqual(len(p_ver["many_slots"]), 5)

    @unittest.skipUnless(sys.platform == "darwin", "EventKit JXA script test requires macOS osascript")
    def test_apple_calendar_eventkit_prioritizes_upcoming_before_500_cap(self) -> None:
        cal = _plugin("apple-calendar")
        injected = """
        const BASE_SEC = 1798243200; // 2026-12-26T00:00:00Z
        const mockObjC = { import: () => {}, unwrap: (v) => v._val };
        function nsStr(s) { return { _val: s, isNil: () => false }; }
        function nsDate(sec) { return { timeIntervalSince1970: sec, isNil: () => false }; }
        function nsArr(arr) { return { count: arr.length, isNil: () => false, objectAtIndex: (i) => arr[i] }; }
        const calA = { title: nsStr("CalA"), type: 1, isNil: () => false };
        const calB = { title: nsStr("CalB"), type: 1, isNil: () => false };
        const allEvs = [];
        // 550 past events on CalA (5 to 25 days ago)
        for (let i = 0; i < 550; i++) {
          const s = BASE_SEC - (25 * 86400) + i * 3000;
          allEvs.push({
            startDate: nsDate(s), endDate: nsDate(s + 1800), lastModifiedDate: nsDate(s),
            occurrenceDate: null, calendar: calA, status: 1,
            calendarItemExternalIdentifier: nsStr("past-" + i), eventIdentifier: nsStr("past-" + i),
            title: nsStr("Past " + i), notes: nsStr(""), location: nsStr(""),
            URL: null, timeZone: null, attendees: null, allDay: false,
            hasRecurrenceRules: false, isDetached: false
          });
        }
        // 20 upcoming events on CalB (in the next 2 days)
        for (let i = 0; i < 20; i++) {
          const s = BASE_SEC + 3600 + i * 3600;
          allEvs.push({
            startDate: nsDate(s), endDate: nsDate(s + 1800), lastModifiedDate: nsDate(s),
            occurrenceDate: null, calendar: calB, status: 1,
            calendarItemExternalIdentifier: nsStr("upcoming-" + i), eventIdentifier: nsStr("upcoming-" + i),
            title: nsStr("Upcoming " + i), notes: nsStr(""), location: nsStr(""),
            URL: null, timeZone: null, attendees: null, allDay: false,
            hasRecurrenceRules: false, isDetached: false
          });
        }
        const mockNS = {
          EKEventStore: {
            authorizationStatusForEntityType: () => 3,
            alloc: { init: {
              calendarsForEntityType: () => nsArr([calA, calB]),
              predicateForEventsWithStartDateEndDateCalendars: () => ({}),
              eventsMatchingPredicate: () => nsArr(allEvs),
            }}
          },
          NSMutableArray: { array: (() => { const a = []; return { addObject: (x) => a.push(x), get count() { return a.length; } }; })() },
          NSDate: { dateWithTimeIntervalSince1970: (s) => nsDate(s) }
        };
        """

        def run_stub(cmd, **kw):
            script = (
                cmd[-1]
                .replace("ObjC.", "mockObjC.")
                .replace("$.", "mockNS.")
                .replace("const nowSec = Date.now() / 1000;", "const nowSec = BASE_SEC;")
            )
            p = subprocess.run(
                ["/usr/bin/osascript", "-l", "JavaScript", "-e", injected + script],
                capture_output=True,
                text=True,
                timeout=10,
                env={"TZ": "UTC"},
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.returncode, p.stdout, ""

        with mock.patch.object(cal, "run_cmd_safe", side_effect=run_stub), \
                mock.patch.object(cal.shutil, "which", return_value="osascript"):
            items, note = cal.query_macos_calendar_eventkit(30, 14)

        self.assertEqual(note, "apple_calendar_eventkit_partial")
        self.assertEqual(len(items), 500)
        uids = {it["UID"] for it in items}
        for i in range(20):
            self.assertIn(f"upcoming-{i}", uids)
        # Verify returned items are chronologically sorted
        starts = [it["DTSTART"] for it in items]
        self.assertEqual(starts, sorted(starts))

    def test_github_serializes_search_retries_secondary_and_advances_feed_watermarks(self) -> None:
        gh = _plugin("github")
        # Secondary rate limit triggers jittered retry and recovers
        sample_row = [{"number": 7, "title": "Secondary limit recovery"}]
        with mock.patch.object(
            gh,
            "run_cmd_safe",
            side_effect=[
                (1, "", "HTTP 403: You have exceeded a secondary rate limit"),
                (0, json.dumps(sample_row), ""),
            ],
        ) as cmd_m, mock.patch.object(gh.time, "sleep") as sleep_m:
            res = gh._gh_json(["search", "issues", "--author", "@me"])
        self.assertEqual(res, sample_row)
        self.assertEqual(cmd_m.call_count, 2)
        self.assertEqual(sleep_m.call_count, 1)
        self.assertGreaterEqual(sleep_m.call_args[0][0], gh.GH_SECONDARY_RATE_LIMIT_BACKOFF_S)

        # Full sync: all 4 search feeds obey GH_SEARCH_MAX_CONCURRENCY and healthy feeds advance watermarks
        active_search = 0
        max_search = 0
        lock = threading.Lock()

        def fake_gh(cmd, **kw):
            nonlocal active_search, max_search
            is_search = len(cmd) > 1 and cmd[1] == "search"
            if is_search:
                with lock:
                    active_search += 1
                    max_search = max(max_search, active_search)
                time.sleep(0.02)
            try:
                if "commits" in cmd:
                    return 1, "", "HTTP 503: Service Unavailable"
                return 0, "[]", ""
            finally:
                if is_search:
                    with lock:
                        active_search -= 1

        (self.root / "config.json").write_text(
            json.dumps(
                {
                    "sync_prs": True,
                    "sync_issues": True,
                    "sync_commits": True,
                    "sync_stars": True,
                    "sync_workflows": False,
                    "sync_releases": False,
                }
            ),
            encoding="utf-8",
        )
        out = io.StringIO()
        with mock.patch.object(gh.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(gh, "run_cmd_safe", side_effect=fake_gh), \
                mock.patch.object(gh.time, "sleep"), \
                mock.patch.object(
                    gh.PluginRuntime,
                    "post_events",
                    return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                ), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(gh.main(), 0)

        self.assertEqual(max_search, 1)
        summary = json.loads(out.getvalue())
        self.assertEqual(summary["status"], "degraded")
        ckpt = json.loads((self.root / "state" / "checkpoint.json").read_text(encoding="utf-8"))
        self.assertEqual(ckpt["last_sync_ms"], 0)
        fmap = ckpt["feed_sync_ms"]
        self.assertGreater(fmap["prs"], 0)
        self.assertGreater(fmap["reviewed_prs"], 0)
        self.assertGreater(fmap["issues"], 0)
        self.assertGreater(fmap["stars"], 0)
        self.assertNotIn("commits", fmap)

    def test_git_local_remote_locators_fsmonitor_and_bounded_rev_list(self) -> None:
        gl = _plugin("git-local")
        self.assertEqual(gl.parse_remote_repo("git@gitlab.com:team/app.git"), ("gitlab.com", "team/app"))
        self.assertEqual(gl.parse_remote_repo("https://user:pw@bitbucket.org/team/app.git"), ("bitbucket.org", "team/app"))
        self.assertEqual(gl.parse_remote_repo("https://codeberg.org/team/app"), ("codeberg.org", "team/app"))

        rt = gl.PluginRuntime(gl.PLUGIN_ID, gl.SOURCE_NS, gl.DEFAULT_PRIVACY)
        for host, exp_tree, exp_commit, exp_tag in (
            ("gitlab.com", "https://gitlab.com/team/app/-/tree/feat/a", "https://gitlab.com/team/app/-/commit/abcdef123456", "https://gitlab.com/team/app/-/tags/v1.0.0"),
            ("bitbucket.org", "https://bitbucket.org/team/app/src/feat/a", "https://bitbucket.org/team/app/commits/abcdef123456", "https://bitbucket.org/team/app/src/v1.0.0"),
            ("codeberg.org", "https://codeberg.org/team/app/src/branch/feat/a", "https://codeberg.org/team/app/commit/abcdef123456", "https://codeberg.org/team/app/releases/tag/v1.0.0"),
        ):
            snap = {
                "repo_name": "app",
                "remote_host": host,
                "remote_repo": "team/app",
                "default_branch": "main",
                "worktrees": [{"worktree_name": "app", "is_main_worktree": True, "branch": "feat/a", "head_sha": "abcdef123456"}],
                "commits": [{"sha": "abcdef123456", "subject": "Fix locator", "pushed_to_origin": True, "on_default_branch": True}],
                "tags": [{"tag": "v1.0.0", "sha": "abcdef123456", "pushed_to_origin": True}],
            }
            evs, _ = gl.build_repo_events(rt, snap, now_override=1798243200000)
            by_kind = {e["kind"]: e["provenance"].get("locator") for e in evs}
            self.assertEqual(by_kind["worktree"], exp_tree)
            self.assertEqual(by_kind["commit"], exp_commit)
            self.assertEqual(by_kind["release_tag"], exp_tag)

        # Verify _git passes -c core.fsmonitor=false and inspect_local_repo bounds rev-list
        seen_cmds = []

        def fake_run(cmd, **kw):
            seen_cmds.append(cmd)
            if "rev-parse" in cmd and "--show-toplevel" in cmd:
                return 0, str(self.root), ""
            if "rev-parse" in cmd and "--git-common-dir" in cmd:
                return 0, str(self.root / ".git"), ""
            if "remote" in cmd:
                return 0, "git@gitlab.com:team/app.git", ""
            if "for-each-ref" in cmd and "--count=1" in cmd:
                return 0, "abc refs/remotes/origin/main", ""
            if "rev-list" in cmd and "--remotes=origin" in cmd:
                # Simulate hitting rev_cap+1 (max(5, 1*20) + 1 = 21) -> must fail closed (unpushed_checked=False)
                return 0, "\n".join(f"{i:040x}" for i in range(21)), ""
            if "show-ref" in cmd:
                return 1, "", ""
            if "log" in cmd:
                return 0, "__RM_COMMIT__\x1faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x1fDev\x1f2026-12-26T00:00:00Z\x1f2026-12-26T00:00:00Z\x1fHEAD\x1fTest commit\n", ""
            return 1, "", ""

        with mock.patch.object(gl, "REV_LIST_MAX_COUNT", 5), \
                mock.patch.object(gl, "run_cmd_safe", side_effect=fake_run):
            snap = gl.inspect_local_repo(
                self.root,
                max_commits=1,
                sync_worktrees=False,
                sync_commits=True,
                sync_tags=False,
            )
        self.assertIsNotNone(snap)
        self.assertEqual(snap["remote_host"], "gitlab.com")
        self.assertTrue(all("-c" in c and "core.fsmonitor=false" in c for c in seen_cmds))
        rev_cmds = [c for c in seen_cmds if "rev-list" in c]
        self.assertTrue(rev_cmds)
        self.assertTrue(any(tok.startswith("--max-count=") for tok in rev_cmds[0]))
        # Truncated rev-list fails closed -> commit is NOT falsely marked pushed_to_origin=True
        self.assertFalse(snap["commits"][0]["pushed_to_origin"])


if __name__ == "__main__":
    unittest.main()
