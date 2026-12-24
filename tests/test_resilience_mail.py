"""Standalone regression tests for mail connector pagination, provider fairness, error retry, and full-ack advancement."""

from __future__ import annotations

import importlib.util
import io
import json
import mailbox
import os
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest import mock


def _load_mail_sync():
    here = Path(__file__).resolve()
    candidates = [here.parent, *here.parents, Path.cwd().resolve()]
    for base in candidates:
        sync_path = base / "plugins" / "rawmemory-connector-mail" / "scripts" / "sync.py"
        if sync_path.is_file():
            spec = importlib.util.spec_from_file_location("mail_sync_regression", str(sync_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("Could not locate plugins/rawmemory-connector-mail/scripts/sync.py")


def _eml_text(msg_id: str, subject: str, day: str, body: str) -> str:
    return (
        f"From: Partner <partner@example.invalid>\r\n"
        f"To: Maintainer <maintainer@example.invalid>\r\n"
        f"Subject: {subject}\r\n"
        f"Date: Tue, {day} Jun 2026 09:00:00 +0000\r\n"
        f"Message-ID: <{msg_id}@example.invalid>\r\n\r\n"
        f"{body}\r\n"
    )


def _gmail_record(mail_mod, rt, gid: str, subject: str, ts_ms: int):
    source_id = f"mail:{mail_mod.sha256_text(gid)[:32]}"
    return {
        "source_id": source_id,
        "message_id": f"{gid}@gmail.invalid",
        "in_reply_to": "",
        "references": [],
        "provider_thread_id": f"gmail:thr_{gid}",
        "subject": subject,
        "sender": "Remote <remote@example.invalid>",
        "sender_addr": "remote@example.invalid",
        "recipients": "Maintainer <maintainer@example.invalid>",
        "cc": "",
        "t_start": ts_ms,
        "body": f"Remote body for {subject}",
        "folder": "inbox",
        "labels": ["INBOX"],
        "direction": "inbound",
        "is_automated": False,
        "attachments": [],
        "locator": f"gmail://message/{gid}",
        "origin": "gmail_cli",
    }


class TestMailConnectorFairnessAndAck(unittest.TestCase):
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
        self.mail = _load_mail_sync()

    def _run_sync(self, config, ack_fn, gmail_fn=None):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def _post(_rt, events, **kwargs):
            captured.extend(events)
            return ack_fn(events)

        out = io.StringIO()
        patches = [
            mock.patch.object(self.mail.PluginRuntime, "post_events", _post),
            mock.patch.object(sys, "argv", ["sync.py"]),
        ]
        if gmail_fn is not None:
            patches.append(mock.patch.object(self.mail, "fetch_gmail_cli_records", gmail_fn))
        for p in patches:
            p.start()
        try:
            with redirect_stdout(out):
                self.assertEqual(self.mail.main(), 0)
        finally:
            for p in reversed(patches):
                p.stop()
        return json.loads(out.getvalue()), captured

    def test_starvation_fixed_across_local_eml_mbox_and_gmail_including_limit_one(self) -> None:
        inbox = self.root / "inbox" / "mail"
        inbox.mkdir(parents=True)
        # 3 local messages: 1 .eml + 2 inside .mbox
        (inbox / "01.eml").write_text(_eml_text("local-1", "Local One", "16", "First local body."), encoding="utf-8")
        mbox_path = inbox / "02.mbox"
        with closing(mailbox.mbox(str(mbox_path), create=True)) as mb:
            mb.add(_eml_text("local-2", "Local Two", "17", "Second local body.").encode("utf-8"))
            mb.add(_eml_text("local-3", "Local Three", "18", "Third local body.").encode("utf-8"))
            mb.flush()

        rt = self.mail.PluginRuntime(self.mail.PLUGIN_ID, self.mail.SOURCE_NS, self.mail.DEFAULT_PRIVACY)
        remote_all = [
            _gmail_record(self.mail, rt, "g-1", "Remote One", 1781600000000),
            _gmail_record(self.mail, rt, "g-2", "Remote Two", 1781686400000),
        ]

        def fake_gmail(_rt, *, query, max_messages, days_back=14, gmail_cli_path="", timeout_s=15.0):
            return remote_all[:max_messages], None

        def full_ack(events):
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        cfg_limit2 = {"enable_gmail_cli": True, "max_messages": "2"}
        seen_titles = []
        for _ in range(3):
            summary, evs = self._run_sync(cfg_limit2, full_ack, gmail_fn=fake_gmail)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(len(evs), 2)
            for ev in evs:
                self.assertEqual(ev["privacy"]["tier"], "local_only")
                seen_titles.append(ev["content"]["title"])

        self.assertTrue({"Local One", "Local Two", "Local Three", "Remote One", "Remote Two"}.issubset(set(seen_titles)))

        # Checkpoint persists only opaque progress hashes (no raw emails or credentials)
        ckpt_text = (self.root / "state" / "checkpoint.json").read_text(encoding="utf-8")
        self.assertNotIn("partner@example.invalid", ckpt_text)
        self.assertNotIn("01.eml", ckpt_text)

        # Reset state and verify fairness rotation even at limit 1
        (self.root / "state" / "checkpoint.json").unlink()
        cfg_limit1 = {"enable_gmail_cli": True, "max_messages": "1"}
        origins = []
        titles_l1 = []
        for _ in range(5):
            summary, evs = self._run_sync(cfg_limit1, full_ack, gmail_fn=fake_gmail)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["privacy"]["tier"], "local_only")
            origins.append(evs[0]["context"]["origin"])
            titles_l1.append(evs[0]["content"]["title"])

        self.assertIn("gmail_cli", origins[:2])
        self.assertTrue(any(o in {"eml", "mbox"} for o in origins[:2]))
        self.assertTrue({"Local One", "Local Two", "Local Three", "Remote One", "Remote Two"}.issubset(set(titles_l1)))

    def test_retry_after_errors_and_advance_only_on_full_ack(self) -> None:
        inbox = self.root / "inbox" / "mail"
        inbox.mkdir(parents=True)
        (inbox / "01.eml").write_text(_eml_text("m-1", "Alpha", "16", "Alpha body."), encoding="utf-8")
        (inbox / "02.eml").write_text(_eml_text("m-2", "Beta", "17", "Beta body."), encoding="utf-8")
        (inbox / "03.eml").write_text(_eml_text("m-3", "Gamma", "18", "Gamma body."), encoding="utf-8")

        rt = self.mail.PluginRuntime(self.mail.PLUGIN_ID, self.mail.SOURCE_NS, self.mail.DEFAULT_PRIVACY)
        remote_all = [_gmail_record(self.mail, rt, "g-9", "Remote Nine", 1781600000000)]
        gmail_should_fail = [False]

        def fake_gmail(_rt, *, query, max_messages, days_back=14, gmail_cli_path="", timeout_s=15.0):
            if gmail_should_fail[0]:
                return [], "gmail_cli_timeout"
            return remote_all[:max_messages], None

        def full_ack(events):
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        def partial_ack(events):
            return {"submitted": len(events), "created": max(0, len(events) - 1), "updated": 0, "existing": 0}

        cfg = {"enable_gmail_cli": True, "max_messages": "2"}

        # Sync 1: partial ack -> degraded and progress must NOT advance
        summary1, evs1 = self._run_sync(cfg, partial_ack, gmail_fn=fake_gmail)
        self.assertEqual(summary1["status"], "degraded")
        self.assertIn("ingest_incomplete_ack", summary1.get("notes", []))
        ids1 = [e["provenance"]["source_id"] for e in evs1]
        self.assertEqual(len(ids1), 2)

        # Sync 2: full ack -> retries exact same batch with stable IDs and advances
        summary2, evs2 = self._run_sync(cfg, full_ack, gmail_fn=fake_gmail)
        self.assertEqual(summary2["status"], "ok")
        ids2 = [e["provenance"]["source_id"] for e in evs2]
        self.assertEqual(ids2, ids1)

        # Sync 3: remote provider errors -> local still progresses without skipping remaining local messages
        gmail_should_fail[0] = True
        summary3, evs3 = self._run_sync(cfg, full_ack, gmail_fn=fake_gmail)
        self.assertEqual(summary3["status"], "degraded")
        self.assertIn("gmail_cli_timeout", summary3.get("notes", []))
        titles3 = {e["content"]["title"] for e in evs3}
        self.assertEqual(titles3, {"Beta", "Gamma"})

        # Sync 4: remote recovers -> retries and delivers remote message cleanly under local_only
        gmail_should_fail[0] = False
        summary4, evs4 = self._run_sync(cfg, full_ack, gmail_fn=fake_gmail)
        self.assertEqual(summary4["status"], "ok")
        self.assertIn("Remote Nine", {e["content"]["title"] for e in evs4})
        for ev in evs4:
            self.assertEqual(ev["privacy"]["tier"], "local_only")


if __name__ == "__main__":
    unittest.main()
