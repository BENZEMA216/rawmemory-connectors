"""Synthetic unit & 3-pass contract tests for Mail v2 (`email.local`) and Lark IM v2 (`im.lark`)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_delivery_and_release import ROOT, load


def _load_plugin(name: str):
    return load(f"mod_{name.replace('-', '_')}", f"plugins/rawmemory-connector-{name}/scripts/sync.py")


class TestMailV2Contract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.mail = _load_plugin("mail")
        self.verifier = load("verify_mail_v2", "scripts/verify_and_pack.py")

    def _run_sync(self, **config):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with mock.patch.object(self.mail.PluginRuntime, "post_events", ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.mail.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_mail_v2_manifest_contract(self) -> None:
        manifest = json.loads((ROOT / "plugins/rawmemory-connector-mail/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["version"], "0.3.1")
        self.assertEqual(manifest["source_namespace"], "email.local")
        self.assertEqual(manifest["default_privacy"], "local_only")
        self.assertEqual(manifest["consumption_mode"], "hybrid")
        self.assertEqual(manifest["default_ttl_hours"], 336)

    def test_mail_rfc5322_threading_reply_state_attachments_and_3pass_update(self) -> None:
        inbox = self.root / "inbox/mail"
        inbox.mkdir(parents=True)
        m1 = (
            "From: Partner <partner@example.invalid>\r\n"
            "To: Maintainer <maintainer@example.invalid>\r\n"
            "Subject: API Freeze Review\r\n"
            "Date: Tue, 16 Jun 2026 09:00:00 +0000\r\n"
            "Message-ID: <m1@example.invalid>\r\n"
            "DKIM-Signature: v=1; b=SECRET_HEADER_MUST_NOT_LEAK\r\n"
            "Received: from mx.internal by mx.example.invalid\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=b1\r\n\r\n"
            "--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            "Could you please confirm the API freeze plan by 2026-06-19?\r\n"
            "--b1\r\nContent-Type: application/pdf; name=\"../../freeze_plan.pdf\"\r\n"
            "Content-Disposition: attachment; filename=\"../../freeze_plan.pdf\"\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n"
            "JVBERi0xLjQK\r\n"
            "--b1--\r\n"
        )
        (inbox / "01.eml").write_text(m1, encoding="utf-8")

        sandbox = self.verifier._StandaloneSandboxServer()
        sandbox.start()
        self.addCleanup(sandbox.stop)
        os.environ["RAW_MEMORY_WORKBENCH_URL"] = sandbox.base_url
        (self.root / "config.json").write_text(
            json.dumps({"self_emails": ["maintainer@example.invalid"]}),
            encoding="utf-8",
        )

        # Pass 1: single inbound email -> awaiting_reply + live TTL + sanitized attachment metadata
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.mail.main(), 0)
        self.assertEqual(sandbox.batch_results[-1]["created"], 1)
        ev1 = sandbox.events[-1]
        self.assertEqual(ev1["privacy"]["tier"], "local_only")
        self.assertEqual(ev1["context"]["direction"], "inbound")
        self.assertEqual(ev1["context"]["from_email"], "partner@example.invalid")
        self.assertEqual(ev1["context"]["sender_email"], "partner@example.invalid")
        self.assertEqual(ev1["context"]["due_at"], "2026-06-19")
        self.assertEqual(ev1["context"]["reply_state"], "awaiting_reply")
        self.assertFalse(ev1["context"]["replied"])
        self.assertEqual(ev1["context"]["commitment_stage"], "request")
        self.assertIn("2026-06-19", ev1["context"]["deadline_hints"])
        self.assertEqual(ev1["context"]["attachments"][0]["filename"], "freeze_plan.pdf")
        self.assertEqual(ev1["context"]["attachments"][0]["content_type"], "application/pdf")
        self.assertGreater(ev1["context"]["attachments"][0]["byte_size"], 0)
        self.assertNotIn("SECRET_HEADER_MUST_NOT_LEAK", json.dumps(ev1))
        self.assertNotIn("JVBERi0xLjQK", json.dumps(ev1))
        self.assertEqual(ev1["valid_until"], ev1["t_start"] + self.mail.TTL_14D_MS)

        # Pass 2: unchanged -> 0 created, 0 updated
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.mail.main(), 0)
        self.assertEqual((sandbox.batch_results[-1]["created"], sandbox.batch_results[-1]["updated"]), (0, 0))

        # Pass 3: user sends reply -> same thread_id, m1 updates in-place (awaiting_reply -> replied)!
        m2 = (
            "From: Maintainer <maintainer@example.invalid>\r\n"
            "To: Partner <partner@example.invalid>\r\n"
            "Subject: Re: API Freeze Review\r\n"
            "Date: Tue, 16 Jun 2026 11:00:00 +0000\r\n"
            "Message-ID: <m2@example.invalid>\r\n"
            "In-Reply-To: <m1@example.invalid>\r\n"
            "References: <m1@example.invalid>\r\n\r\n"
            "Confirmed, I will send the signed checklist before 2026-06-19.\r\n"
        )
        (inbox / "02.eml").write_text(m2, encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.mail.main(), 0)
        self.assertEqual(sandbox.batch_results[-1]["created"], 1)
        self.assertEqual(sandbox.batch_results[-1]["updated"], 1)

        latest_pair = sandbox.events[-2:]
        m1_after, m2_ev = latest_pair[0], latest_pair[1]
        self.assertEqual(m1_after["provenance"]["source_id"], ev1["provenance"]["source_id"])
        self.assertNotEqual(m1_after["provenance"]["content_hash"], ev1["provenance"]["content_hash"])
        self.assertEqual(m1_after["context"]["thread_id"], m2_ev["context"]["thread_id"])
        self.assertEqual(m1_after["context"]["reply_state"], "replied")
        self.assertTrue(m1_after["context"]["replied"])
        # Replied messages stay durable (valid_until omitted / None) so Core never expires cited evidence
        self.assertNotIn("valid_until", m1_after)
        self.assertEqual(m2_ev["context"]["direction"], "outbound")
        self.assertEqual(m2_ev["context"]["reply_state"], "sent_waiting_peer")
        self.assertEqual(m2_ev["context"]["in_reply_to"], "m1@example.invalid")

    def test_mail_unrelated_same_subject_roots_do_not_merge(self) -> None:
        inbox = self.root / "inbox/mail"
        inbox.mkdir(parents=True)
        for idx, day in [(1, "16"), (2, "17")]:
            (inbox / f"u{idx}.eml").write_text(
                f"From: Partner <partner@example.invalid>\r\n"
                f"To: Maintainer <maintainer@example.invalid>\r\n"
                f"Subject: Weekly Update\r\n"
                f"Date: Tue, {day} Jun 2026 09:00:00 +0000\r\n"
                f"Message-ID: <root-{idx}@example.invalid>\r\n\r\n"
                f"Independent weekly status {idx}.\r\n",
                encoding="utf-8",
            )
        rt = self.mail.PluginRuntime(self.mail.PLUGIN_ID, self.mail.SOURCE_NS, self.mail.DEFAULT_PRIVACY)
        evs, _ = self.mail.parse_mail_files(rt, inbox, 10, False, self_emails=["maintainer@example.invalid"])
        self.assertEqual(len(evs), 2)
        self.assertNotEqual(evs[0]["context"]["thread_id"], evs[1]["context"]["thread_id"])

    def test_mail_gmail_and_lark_mail_cli_adapters_and_auth_fail_safe(self) -> None:
        gmail_payload = json.dumps(
            {
                "messages": [
                    {
                        "id": "g_101",
                        "threadId": "gt_55",
                        "subject": "Quarterly Sync & OAuth authentication",
                        "from": "Partner <partner@example.invalid>",
                        "to": "Me <me@example.invalid>",
                        "internalDate": "1781600000000",
                        "body": "Please confirm OAuth authentication token expired handling by Friday.",
                        "labelIds": ["INBOX", "UNREAD"],
                        "attachments": [{"filename": "agenda.pdf", "mimeType": "application/pdf", "size": 4096}],
                    },
                    {"id": "g_empty"},
                ]
            }
        )
        with mock.patch.object(self.mail.shutil, "which", return_value="fake-gmail"), \
                mock.patch.object(self.mail, "run_cmd_safe", return_value=(0, gmail_payload, "")) as g_cmd:
            report, events = self._run_sync(enable_gmail_cli=True, days_back="7", self_emails=["me@example.invalid"])
        self.assertEqual(report["status"], "ok")
        self.assertEqual(g_cmd.call_args[0][0][1:3], ["readonly", "read"])
        self.assertIn("--json", g_cmd.call_args[0][0])
        self.assertIn("newer_than:7d", g_cmd.call_args[0][0][-1])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["context"]["origin"], "gmail_cli")
        self.assertEqual(events[0]["context"]["from_email"], "partner@example.invalid")
        self.assertEqual(events[0]["context"]["sender_email"], "partner@example.invalid")
        self.assertEqual(events[0]["context"]["reply_state"], "awaiting_reply")
        self.assertEqual(events[0]["context"]["attachments"][0]["filename"], "agenda.pdf")

        # Unauthenticated gmail CLI must NOT leak OAuth URL in notes
        auth_err = "gmail: gmail/google needs authentication (not signed in). https://accounts.google.com/o/oauth2/v2/auth?state=SECRET"
        with mock.patch.object(self.mail.shutil, "which", return_value="fake-gmail"), \
                mock.patch.object(self.mail, "run_cmd_safe", return_value=(1, "", auth_err)):
            report, events = self._run_sync(enable_gmail_cli=True)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(report["notes"], ["gmail_auth_required"])
        self.assertNotIn("SECRET", json.dumps(report))

        # Lark Mail CLI batch triage + messages (inbound + outbound in same thread)
        triage_inbox = json.dumps({"ok": True, "data": {"messages": [{"message_id": "lm_1"}]}})
        triage_sent = json.dumps({"ok": True, "data": {"messages": [{"message_id": "lm_2"}]}})
        batch_msgs = json.dumps(
            {
                "ok": True,
                "data": {
                    "messages": [
                        {
                            "message_id": "lm_1",
                            "thread_id": "lt_9",
                            "smtp_message_id": "<lm1@example.invalid>",
                            "subject": "Contract Schedule",
                            "head_from": {"mail_address": "partner@example.invalid", "name": "Partner"},
                            "to": [{"mail_address": "me@example.invalid", "name": "Me"}],
                            "internal_date": "1781600000000",
                            "message_state": 1,
                            "folder_id": "INBOX",
                            "body_plain_text": "请周三前确认合同条款",
                            "attachments": [{"filename": "contract.docx", "content_type": "application/msword", "is_inline": False}],
                        },
                        {
                            "message_id": "lm_2",
                            "thread_id": "lt_9",
                            "smtp_message_id": "<lm2@example.invalid>",
                            "in_reply_to": "<lm1@example.invalid>",
                            "subject": "Re: Contract Schedule",
                            "head_from": {"mail_address": "me@example.invalid", "name": "Me"},
                            "to": [{"mail_address": "partner@example.invalid", "name": "Partner"}],
                            "internal_date": "1781603600000",
                            "message_state": 2,
                            "folder_id": "SENT",
                            "body_plain_text": "好的，我来确认并在周三前回复",
                        },
                    ]
                },
            }
        )
        with mock.patch.object(self.mail.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.mail,
                    "run_cmd_safe",
                    side_effect=[(0, triage_inbox, ""), (0, triage_sent, ""), (0, batch_msgs, "")],
                ):
            report, events = self._run_sync(enable_lark_mail_cli=True)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["context"]["thread_id"], events[1]["context"]["thread_id"])
        self.assertEqual(events[0]["context"]["reply_state"], "replied")
        self.assertEqual(events[1]["context"]["direction"], "outbound")

    def test_apple_mail_v10_emlx_newest_first_and_mbox_folder_resolution(self) -> None:
        v10 = self.root / "Library/Mail/V10/ACCOUNT-UUID-1"
        inbox_msgs = v10 / "INBOX.mbox/MAILBOX-GUID-1/Data/0/1/Messages"
        sent_msgs = v10 / "Sent Messages.mbox/MAILBOX-GUID-2/Data/0/1/Messages"
        inbox_msgs.mkdir(parents=True)
        sent_msgs.mkdir(parents=True)

        def write_emlx(path: Path, *, msg_id: str, sender: str, subject: str, body: str, mtime: float) -> None:
            mime = (
                f"From: {sender}\r\n"
                f"To: Peer <peer@example.invalid>\r\n"
                f"Subject: {subject}\r\n"
                f"Date: Tue, 16 Jun 2026 09:00:00 +0000\r\n"
                f"Message-ID: <{msg_id}@example.invalid>\r\n\r\n"
                f"{body}\r\n"
            ).encode("utf-8")
            plist = b'<?xml version="1.0"?><plist><dict><key>flags</key><integer>1</integer></dict></plist>'
            path.write_bytes(f"{len(mime)}\n".encode("ascii") + mime + plist)
            os.utime(path, (mtime, mtime))

        # Deliberately give older messages alphabetically earlier names (100, 101) and newer ones later names (900, 901)
        write_emlx(inbox_msgs / "100.emlx", msg_id="old1", sender="Old <old@example.invalid>", subject="Old 1", body="Oldest email", mtime=1_700_000_100)
        write_emlx(inbox_msgs / "101.emlx", msg_id="old2", sender="Old <old@example.invalid>", subject="Old 2", body="Second oldest", mtime=1_700_000_200)
        write_emlx(inbox_msgs / "900.emlx", msg_id="new_in", sender="Partner <partner@example.invalid>", subject="Latest Request", body="请于2026-06-25前确认方案", mtime=1_700_000_900)
        write_emlx(sent_msgs / "901.emlx", msg_id="new_sent", sender="Me <me@example.invalid>", subject="Latest Sent", body="好的，我来确认 2026-06-26T18:00:00Z", mtime=1_700_000_950)

        # With max_messages=2, newest 2 by mtime (900 + 901) MUST be kept instead of alphabetical 100 + 101
        report, events = self._run_sync(read_apple_mail_emlx=True, max_messages="2")
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(events), 2)
        by_mid = {e["context"]["message_id"]: e for e in events}
        self.assertEqual(set(by_mid.keys()), {"new_in@example.invalid", "new_sent@example.invalid"})

        # Folder label MUST resolve from nearest *.mbox ancestor (NOT "Messages")
        self.assertEqual(by_mid["new_in@example.invalid"]["context"]["folder"], "INBOX")
        self.assertEqual(by_mid["new_in@example.invalid"]["context"]["direction"], "inbound")
        self.assertEqual(by_mid["new_in@example.invalid"]["context"]["due_at"], "2026-06-25")
        self.assertEqual(by_mid["new_in@example.invalid"]["context"]["from_email"], "partner@example.invalid")

        self.assertEqual(by_mid["new_sent@example.invalid"]["context"]["folder"], "Sent Messages")
        self.assertEqual(by_mid["new_sent@example.invalid"]["context"]["direction"], "outbound")
        self.assertEqual(by_mid["new_sent@example.invalid"]["context"]["due_at"], "2026-06-26T18:00:00Z")
        self.assertEqual(by_mid["new_sent@example.invalid"]["context"]["sender_email"], "me@example.invalid")

    def test_gmail_readonly_read_rest_parts_custom_path_and_nonblocking_path_miss(self) -> None:
        import base64

        body_b64 = base64.urlsafe_b64encode(b"Please review the Q3 budget by 2026-07-01.").decode("ascii").rstrip("=")
        rest_payload = json.dumps(
            {
                "messages": [
                    {
                        "id": "gm_rest_1",
                        "threadId": "gt_rest_9",
                        "internalDate": "1781600000000",
                        "labelIds": ["INBOX"],
                        "payload": {
                            "mimeType": "multipart/mixed",
                            "headers": [
                                {"name": "From", "value": "Finance Lead <finance@example.invalid>"},
                                {"name": "To", "value": "Me <me@example.invalid>"},
                                {"name": "Subject", "value": "Q3 Budget Signoff"},
                                {"name": "Message-ID", "value": "<gm-rest-1@example.invalid>"},
                                {"name": "DKIM-Signature", "value": "v=1; b=MUST_BE_STRIPPED"},
                            ],
                            "parts": [
                                {"mimeType": "text/plain", "body": {"data": body_b64}},
                                {"mimeType": "application/pdf", "filename": "../../q3_budget.pdf", "body": {"attachmentId": "att_1", "size": 8192}},
                            ],
                        },
                    }
                ]
            }
        )
        fake_bin = self.root / "bin/gmail"
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)

        with mock.patch.object(self.mail.shutil, "which", return_value=None), \
                mock.patch.object(self.mail, "run_cmd_safe", return_value=(0, rest_payload, "")) as g_cmd:
            report, events = self._run_sync(
                enable_gmail_cli=True,
                gmail_cli_path=str(fake_bin),
                self_emails=["me@example.invalid"],
            )
        self.assertEqual(report["status"], "ok")
        self.assertEqual(g_cmd.call_args[0][0][:5], [str(fake_bin), "readonly", "read", "--max", "200"])
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertIn("Please review the Q3 budget by 2026-07-01.", ev["content"]["text"])
        self.assertEqual(ev["context"]["from_email"], "finance@example.invalid")
        self.assertEqual(ev["context"]["sender_email"], "finance@example.invalid")
        self.assertEqual(ev["context"]["due_at"], "2026-07-01")
        self.assertEqual(ev["context"]["attachments"][0]["filename"], "q3_budget.pdf")
        self.assertEqual(ev["context"]["attachments"][0]["byte_size"], 8192)
        self.assertNotIn("MUST_BE_STRIPPED", json.dumps(ev))

        # Invalid explicit gmail_cli_path returns clear error and degrades
        with mock.patch.object(self.mail.shutil, "which", return_value=None):
            bad_report, _ = self._run_sync(enable_gmail_cli=True, gmail_cli_path=str(self.root / "missing-gmail"))
        self.assertEqual(bad_report["status"], "degraded")
        self.assertTrue(any("gmail_cli_path_invalid" in n for n in bad_report["notes"]))

        # When gmail is not on system PATH but local .eml succeeds, overall status MUST stay ok (non-blocking) with advisory note
        inbox = self.root / "inbox/mail"
        inbox.mkdir(parents=True, exist_ok=True)
        (inbox / "local.eml").write_text(
            "From: Peer <peer@example.invalid>\r\n"
            "To: Me <me@example.invalid>\r\n"
            "Subject: Local Mail Still Works\r\n"
            "Date: Tue, 16 Jun 2026 09:00:00 +0000\r\n"
            "Message-ID: <local-ok@example.invalid>\r\n\r\n"
            "Local archive mail.\r\n",
            encoding="utf-8",
        )
        with mock.patch.object(self.mail.shutil, "which", return_value=None):
            ok_report, local_events = self._run_sync(enable_gmail_cli=True)
        self.assertEqual(ok_report["status"], "ok")
        self.assertEqual(len(local_events), 1)
        self.assertTrue(any("gmail_cli_not_in_path" in n for n in ok_report["notes"]))
        cp = json.loads((self.root / "state/checkpoint.json").read_text(encoding="utf-8"))
        self.assertGreater(cp["last_sync_ms"], 0)


class TestLarkIMV2Contract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.lark_im = _load_plugin("lark-im")

    def _run_sync(self, **config):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with mock.patch.object(self.lark_im.PluginRuntime, "post_events", ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.lark_im.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_lark_im_v2_manifest_and_commitment_lifecycle_edit_recall(self) -> None:
        manifest = json.loads((ROOT / "plugins/rawmemory-connector-lark-im/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["source_namespace"], "im.lark")
        self.assertEqual(manifest["default_privacy"], "local_only")
        self.assertEqual(manifest["consumption_mode"], "hybrid")
        self.assertIn("im_threads", manifest["ui_views"])

        rt = self.lark_im.PluginRuntime(self.lark_im.PLUGIN_ID, self.lark_im.SOURCE_NS, self.lark_im.DEFAULT_PRIVACY)
        base_msgs = [
            {
                "message_id": "om_1",
                "thread_id": "omt_1",
                "msg_type": "text",
                "create_time": "1781600000000",
                "sender": {"id": "ou_peer", "name": "Partner"},
                "content": '{"text":"@_user_1 请帮我周四前确认方案"}',
                "mentions": [{"key": "@_user_1", "name": "Me"}],
                "thread_replies": [
                    {
                        "message_id": "om_1",
                        "msg_type": "text",
                        "create_time": "1781600000000",
                        "sender": {"id": "ou_peer", "name": "Partner"},
                        "content": '{"text":"duplicate root from threads-messages-list must be ignored"}',
                    },
                    {
                        "message_id": "om_2",
                        "parent_id": "om_1",
                        "msg_type": "text",
                        "create_time": "1781600600000",
                        "sender": {"id": "ou_self", "name": "Me"},
                        "content": '{"text":"好的，我来整理后周四前发你"}',
                    },
                    {
                        "message_id": "om_3",
                        "parent_id": "om_2",
                        "msg_type": "text",
                        "create_time": "1781603600000",
                        "sender": {"id": "ou_peer", "name": "Partner"},
                        "content": '{"text":"需求变了，推迟到下周一 2026-06-22"}',
                    },
                ],
            },
            {
                "message_id": "om_4",
                "msg_type": "file",
                "create_time": "1781604000000",
                "sender": {"id": "ou_peer", "name": "Partner"},
                "content": '{"file_key":"file_1","file_name":"nested/plan_v2.pdf","file_size":20480}',
            },
        ]
        evs = self.lark_im.build_chat_events(
            rt,
            chat_id="oc_group_1",
            chat_name="Project Sync",
            chat_type="group",
            messages=base_msgs,
            self_open_id="ou_self",
        )
        self.assertEqual(len(evs), 4)
        self.assertTrue(all(e["privacy"]["tier"] == "local_only" for e in evs))
        by_id = {e["context"]["message_id"]: e for e in evs}
        self.assertEqual(by_id["om_1"]["context"]["thread_id"], "omt_1")
        self.assertNotIn("reply_to_id", by_id["om_1"]["context"])
        self.assertNotIn("valid_until", by_id["om_1"])
        self.assertEqual(by_id["om_2"]["context"]["thread_id"], "omt_1")
        self.assertNotIn("valid_until", by_id["om_2"])
        self.assertEqual(by_id["om_3"]["context"]["thread_id"], "omt_1")
        self.assertEqual(by_id["om_2"]["context"]["reply_to_id"], "om_1")
        self.assertEqual(by_id["om_3"]["context"]["reply_to_id"], "om_2")
        self.assertEqual(by_id["om_1"]["context"]["reply_state"], "replied")
        self.assertEqual(by_id["om_1"]["context"]["commitment_stage"], "request")
        self.assertIn("@Me", by_id["om_1"]["content"]["text"])
        self.assertEqual(by_id["om_2"]["actor"], "self")
        self.assertEqual(by_id["om_2"]["context"]["commitment_stage"], "promise")
        self.assertEqual(by_id["om_3"]["context"]["commitment_stage"], "reschedule_or_cancel")
        self.assertEqual(by_id["om_3"]["context"]["reply_state"], "awaiting_reply")
        self.assertEqual(by_id["om_4"]["context"]["attachments"][0]["filename"], "plan_v2.pdf")

        # Simulate recall of om_3 -> same source_id, new content_hash, recalled=True, expired valid_until
        recalled_msgs = json.loads(json.dumps(base_msgs))
        recalled_msgs[0]["thread_replies"][2]["deleted"] = True
        evs_after = self.lark_im.build_chat_events(
            rt,
            chat_id="oc_group_1",
            chat_name="Project Sync",
            chat_type="group",
            messages=recalled_msgs,
            self_open_id="ou_self",
        )
        by_id_after = {e["context"]["message_id"]: e for e in evs_after}
        self.assertEqual(by_id["om_3"]["provenance"]["source_id"], by_id_after["om_3"]["provenance"]["source_id"])
        self.assertNotEqual(by_id["om_3"]["provenance"]["content_hash"], by_id_after["om_3"]["provenance"]["content_hash"])
        self.assertTrue(by_id_after["om_3"]["context"]["recalled"])
        self.assertEqual(by_id_after["om_3"]["valid_until"], by_id_after["om_3"]["t_start"])

    def test_lark_im_cli_auth_preflight_allowlist_and_hashed_cursors(self) -> None:
        # 1. Missing user identity returns clean auth_required
        bot_only = json.dumps({"identities": {"user": {"available": False}, "bot": {"available": True}}})
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(self.lark_im, "run_cmd_safe", return_value=(0, bot_only, "")) as cli:
            report, events = self._run_sync()
        self.assertEqual(report["status"], "auth_required")
        self.assertEqual(events, [])
        self.assertEqual(cli.call_count, 1)

        # 2. Authorized user pulls only allowlisted chats, excludes blacklisted, stores hashed cursors
        auth_ok = json.dumps({"identities": {"user": {"available": True, "openId": "ou_self_secret"}}})
        chats = json.dumps(
            {
                "ok": True,
                "data": {
                    "items": [
                        {"chat_id": "oc_allow", "name": "Allowed DM", "chat_mode": "p2p"},
                        {"chat_id": "oc_block", "name": "Muted Noise", "chat_mode": "group"},
                    ]
                },
            }
        )
        msgs = json.dumps(
            {
                "ok": True,
                "data": {
                    "messages": [
                        {
                            "message_id": "om_dm_1",
                            "msg_type": "text",
                            "create_time": "1781620000000",
                            "sender": {"id": "ou_other", "name": "Peer"},
                            "content": '{"text":"请明天前确认发布窗口"}',
                        }
                    ]
                },
            }
        )
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, msgs, "")],
                ):
            report, events = self._run_sync(allow_chat_ids=["oc_allow"], exclude_chat_ids=["oc_block"])
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["context"]["session_id"], "oc_allow")
        self.assertEqual(events[0]["context"]["chat_type"], "p2p")
        self.assertEqual(events[0]["privacy"]["tier"], "local_only")
        cp_text = (self.root / "state/checkpoint.json").read_text(encoding="utf-8")
        self.assertNotIn("oc_allow", cp_text)
        self.assertNotIn("ou_self_secret", cp_text)
        self.assertNotIn("Allowed DM", cp_text)

    def test_lark_im_bounded_page_token_pagination_and_cycle_guard(self) -> None:
        auth_ok = json.dumps({"identities": {"user": {"available": True, "openId": "ou_self"}}})
        chats = json.dumps(
            {
                "ok": True,
                "data": {"items": [{"chat_id": "oc_busy", "name": "Active Group", "chat_mode": "group"}]},
            }
        )
        page1 = json.dumps(
            {
                "ok": True,
                "data": {
                    "has_more": True,
                    "page_token": "tok_p2",
                    "messages": [
                        {
                            "message_id": "om_p1",
                            "msg_type": "text",
                            "create_time": "1781620000000",
                            "sender": {"id": "ou_a", "name": "Alice"},
                            "content": '{"text":"请帮忙确认第一页需求"}',
                        }
                    ],
                },
            }
        )
        page2 = json.dumps(
            {
                "ok": True,
                "data": {
                    "has_more": True,
                    "page_token": "tok_p3",
                    "messages": [
                        {
                            "message_id": "om_p2",
                            "msg_type": "text",
                            "create_time": "1781620060000",
                            "sender": {"id": "ou_self", "name": "Me"},
                            "content": '{"text":"好的，我来跟进"}',
                        }
                    ],
                },
            }
        )
        page3 = json.dumps(
            {
                "ok": True,
                "data": {
                    "has_more": False,
                    "messages": [
                        {
                            "message_id": "om_p3",
                            "msg_type": "text",
                            "create_time": "1781620120000",
                            "sender": {"id": "ou_a", "name": "Alice"},
                            "content": '{"text":"改成下周二同步"}',
                        }
                    ],
                },
            }
        )
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, page1, ""), (0, page2, ""), (0, page3, "")],
                ) as cli:
            report, events = self._run_sync(max_pages_per_chat="4", messages_per_chat="100")
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(events), 3)
        self.assertEqual([e["context"]["message_id"] for e in events], ["om_p1", "om_p2", "om_p3"])
        # Verify --page-token progression across pages 2 and 3
        msg_calls = [c[0][0] for c in cli.call_args_list if "+chat-messages-list" in c[0][0]]
        self.assertEqual(len(msg_calls), 3)
        self.assertNotIn("--page-token", msg_calls[0])
        self.assertIn("tok_p2", msg_calls[1])
        self.assertIn("tok_p3", msg_calls[2])

        # Verify max_pages_per_chat hard cap and duplicate token cycle guard
        loop_page = json.dumps(
            {
                "ok": True,
                "data": {
                    "has_more": True,
                    "page_token": "tok_repeat",
                    "messages": [
                        {
                            "message_id": "om_loop",
                            "msg_type": "text",
                            "create_time": "1781620180000",
                            "sender": {"id": "ou_a", "name": "Alice"},
                            "content": '{"text":"repeating token test"}',
                        }
                    ],
                },
            }
        )
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, loop_page, ""), (0, loop_page, "")],
                ) as cli_loop:
            report_loop, events_loop = self._run_sync(max_pages_per_chat="5")
        self.assertEqual(report_loop["status"], "degraded")
        self.assertIn("chat_partial(pagination_stalled)", report_loop["notes"])
        self.assertEqual(len(events_loop), 1)
        loop_msg_calls = [c[0][0] for c in cli_loop.call_args_list if "+chat-messages-list" in c[0][0]]
        self.assertEqual(len(loop_msg_calls), 2)


if __name__ == "__main__":
    unittest.main()
