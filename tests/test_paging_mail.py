"""Standalone regression tests for remote Lark Mail incremental paging and cursor preservation."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


def _load_mail_sync():
    here = Path(__file__).resolve()
    candidates = [here.parent, *here.parents, Path.cwd().resolve()]
    for base in candidates:
        sync_path = base / "plugins" / "rawmemory-connector-mail" / "scripts" / "sync.py"
        if sync_path.is_file():
            spec = importlib.util.spec_from_file_location("mail_sync_lark_paging_regression", str(sync_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("Could not locate plugins/rawmemory-connector-mail/scripts/sync.py")


def _lark_msg(mid: str, subject: str, folder: str, ts_iso: str) -> dict:
    is_sent = folder == "sent"
    return {
        "message_id": mid,
        "smtp_message_id": f"<{mid}@lark.invalid>",
        "thread_id": f"thr_{mid}",
        "subject": subject,
        "head_from": {"name": "Maintainer" if is_sent else "Partner", "mail_address": "maintainer@example.invalid" if is_sent else "partner@example.invalid"},
        "to": [{"name": "Partner" if is_sent else "Maintainer", "mail_address": "partner@example.invalid" if is_sent else "maintainer@example.invalid"}],
        "body_plain_text": f"Body for {subject}",
        "internal_date": ts_iso,
        "folder_id": "SENT" if is_sent else "INBOX",
        "message_state": 2 if is_sent else 1,
        "message_state_text": "sent" if is_sent else "received",
        "label_ids": ["SENT"] if is_sent else ["INBOX"],
    }


class TestLarkMailIncrementalPaging(unittest.TestCase):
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

    def _make_lark_cli_mock(self, inbox_msgs, sent_msgs, fail_sent_ref=None):
        by_id = {m["message_id"]: m for m in list(inbox_msgs) + list(sent_msgs)}

        def _fake_run_cmd(argv, timeout_s=15.0):
            if argv[:3] == ["lark-cli", "mail", "+triage"]:
                filt = json.loads(argv[argv.index("--filter") + 1])
                max_n = int(argv[argv.index("--max") + 1])
                folder = filt["folder"]
                if folder == "sent" and fail_sent_ref and fail_sent_ref[0]:
                    return 1, "", "temporary upstream failure"
                src = inbox_msgs if folder == "inbox" else sent_msgs
                rows = [{"message_id": m["message_id"]} for m in src[:max_n]]
                return 0, json.dumps({"ok": True, "data": {"messages": rows}}), ""
            if argv[:3] == ["lark-cli", "mail", "+messages"]:
                mids = [x for x in argv[argv.index("--message-ids") + 1].split(",") if x]
                msgs = [by_id[mid] for mid in mids if mid in by_id]
                return 0, json.dumps({"ok": True, "data": {"messages": msgs}}), ""
            raise AssertionError(f"Unexpected command: {argv}")

        return _fake_run_cmd

    def _run_sync(self, config, run_cmd_fn):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def _post(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with (
            mock.patch.object(self.mail.shutil, "which", side_effect=lambda name: "/usr/bin/lark-cli" if name == "lark-cli" else None),
            mock.patch.object(self.mail, "run_cmd_safe", side_effect=run_cmd_fn),
            mock.patch.object(self.mail.PluginRuntime, "post_events", _post),
            mock.patch.object(sys, "argv", ["sync.py"]),
            redirect_stdout(out),
        ):
            self.assertEqual(self.mail.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_inbox_only_mailbox_advances_cursor_at_limit_one(self) -> None:
        inbox_msgs = [
            _lark_msg("lm-1", "Inbox One", "inbox", "2026-06-16T09:00:00Z"),
            _lark_msg("lm-2", "Inbox Two", "inbox", "2026-06-16T10:00:00Z"),
            _lark_msg("lm-3", "Inbox Three", "inbox", "2026-06-16T11:00:00Z"),
            _lark_msg("lm-4", "Inbox Four", "inbox", "2026-06-16T12:00:00Z"),
        ]
        run_cmd = self._make_lark_cli_mock(inbox_msgs, [])
        cfg = {"enable_lark_mail_cli": True, "max_messages": "1"}

        seen_titles = []
        for _ in range(4):
            summary, evs = self._run_sync(cfg, run_cmd)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["privacy"]["tier"], "local_only")
            seen_titles.append(evs[0]["content"]["title"])

        self.assertEqual(seen_titles, ["Inbox One", "Inbox Two", "Inbox Three", "Inbox Four"])

    def test_odd_fetch_limit_interleaves_inbox_and_sent_without_skipping(self) -> None:
        inbox_msgs = [
            _lark_msg("in-1", "In 1", "inbox", "2026-06-16T09:00:00Z"),
            _lark_msg("in-2", "In 2", "inbox", "2026-06-16T10:00:00Z"),
            _lark_msg("in-3", "In 3", "inbox", "2026-06-16T11:00:00Z"),
        ]
        sent_msgs = [
            _lark_msg("st-1", "Sent 1", "sent", "2026-06-16T09:30:00Z"),
            _lark_msg("st-2", "Sent 2", "sent", "2026-06-16T10:30:00Z"),
            _lark_msg("st-3", "Sent 3", "sent", "2026-06-16T11:30:00Z"),
        ]
        run_cmd = self._make_lark_cli_mock(inbox_msgs, sent_msgs)
        cfg = {"enable_lark_mail_cli": True, "max_messages": "2"}

        seen_titles = []
        for _ in range(3):
            summary, evs = self._run_sync(cfg, run_cmd)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(len(evs), 2)
            for ev in evs:
                self.assertEqual(ev["privacy"]["tier"], "local_only")
                seen_titles.append(ev["content"]["title"])

        self.assertEqual(set(seen_titles), {"In 1", "In 2", "In 3", "Sent 1", "Sent 2", "Sent 3"})
        self.assertEqual(seen_titles[:2], ["In 1", "Sent 1"])

    def test_triage_failure_preserves_cursor_for_retry(self) -> None:
        inbox_msgs = [
            _lark_msg("f-1", "First", "inbox", "2026-06-16T09:00:00Z"),
            _lark_msg("f-2", "Second", "inbox", "2026-06-16T10:00:00Z"),
            _lark_msg("f-3", "Third", "inbox", "2026-06-16T11:00:00Z"),
        ]
        fail_sent = [False]
        run_cmd = self._make_lark_cli_mock(inbox_msgs, [], fail_sent_ref=fail_sent)
        cfg = {"enable_lark_mail_cli": True, "max_messages": "1"}

        s1, evs1 = self._run_sync(cfg, run_cmd)
        self.assertEqual(s1["status"], "ok")
        self.assertEqual([e["content"]["title"] for e in evs1], ["First"])

        fail_sent[0] = True
        s2, evs2 = self._run_sync(cfg, run_cmd)
        self.assertEqual(s2["status"], "degraded")
        self.assertEqual(evs2, [])

        fail_sent[0] = False
        s3, evs3 = self._run_sync(cfg, run_cmd)
        self.assertEqual(s3["status"], "ok")
        self.assertEqual([e["content"]["title"] for e in evs3], ["Second"])

        s4, evs4 = self._run_sync(cfg, run_cmd)
        self.assertEqual(s4["status"], "ok")
        self.assertEqual([e["content"]["title"] for e in evs4], ["Third"])


if __name__ == "__main__":
    unittest.main()
