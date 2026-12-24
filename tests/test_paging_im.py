#!/usr/bin/env python3
"""Additional standalone regression tests for Lark IM connector audit fixes."""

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

ROOT = Path(__file__).resolve().parent.parent
SYNC_PATH = ROOT / "plugins" / "rawmemory-connector-lark-im" / "scripts" / "sync.py"


def _load_lark_im():
    spec = importlib.util.spec_from_file_location("lark_im_audit_regression", SYNC_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_msg(idx: int, ts_ms: int, sender=None, text: str = "", **extra):
    if sender is None:
        sender = {"id": "ou_peer", "name": "Peer"}
    msg = {
        "message_id": f"om_{idx:03d}",
        "msg_type": "text",
        "create_time": str(ts_ms),
        "sender": sender,
        "content": json.dumps({"text": text or f"message body {idx}"}),
    }
    msg.update(extra)
    return msg


class TestLarkIMAuditFixes(unittest.TestCase):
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
        self.lark_im = _load_lark_im()

    def _run_main(self, raw_cfg=None, ack_fn=None):
        cfg_path = self.root / "config.json"
        if raw_cfg is not None:
            cfg_path.write_text(raw_cfg, encoding="utf-8")
        captured = []

        def default_ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0, "deleted_skipped": 0}

        out = io.StringIO()
        with mock.patch.object(self.lark_im.PluginRuntime, "post_events", ack_fn or default_ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            rc = self.lark_im.main()
        self.assertEqual(rc, 0)
        return json.loads(out.getvalue()), captured

    def test_blank_allowlist_and_directory_config_fail_closed(self) -> None:
        bad_configs = [
            json.dumps({"allow_chat_ids": [""]}),
            json.dumps({"allow_chat_ids": ["   "]}),
            json.dumps({"allow_chat_ids": ["oc_1", ""]}),
            json.dumps({"allow_chat_ids": " , "}),
            json.dumps({"allow_chat_ids": "oc_1,"}),
            json.dumps({"exclude_chat_ids": ["  "]}),
        ]
        for raw_cfg in bad_configs:
            for bak in self.root.glob("config.json.corrupt-*"):
                bak.unlink()
            with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                    mock.patch.object(self.lark_im, "run_cmd_safe") as cli:
                report, events = self._run_main(raw_cfg)
            self.assertEqual(report["status"], "degraded", msg=raw_cfg)
            self.assertEqual(events, [])
            self.assertEqual(cli.call_count, 0)
            self.assertTrue(any("invalid_config(" in n for n in report["notes"]))

        (self.root / "config.json").unlink()
        (self.root / "config.json").mkdir()
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(self.lark_im, "run_cmd_safe") as cli:
            report, events = self._run_main()
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(events, [])
        self.assertEqual(cli.call_count, 0)
        self.assertIn("invalid_config(config_not_file)", report["notes"])

    def test_chat_list_pagination_finds_allowlisted_chat_on_page_two(self) -> None:
        t0 = 1781640000000
        auth_ok = json.dumps({"identities": {"user": {"available": True, "openId": "ou_self"}}})
        chats_p1 = json.dumps({
            "ok": True,
            "data": {
                "has_more": True,
                "page_token": "tok_c2",
                "items": [{"chat_id": "oc_other", "name": "Other", "chat_mode": "group"}],
            },
        })
        chats_p2 = json.dumps({
            "ok": True,
            "data": {
                "has_more": False,
                "items": [{"chat_id": "oc_target", "name": "Target", "chat_mode": "p2p"}],
            },
        })
        msgs_p = json.dumps({"ok": True, "data": {"has_more": False, "messages": [_make_msg(1, t0 + 1000, text="hello")]}})
        cfg = json.dumps({"allow_chat_ids": ["oc_target"], "max_chats": "1"})
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(self.lark_im, "run_cmd_safe", side_effect=[(0, auth_ok, ""), (0, chats_p1, ""), (0, chats_p2, ""), (0, msgs_p, "")]) as cli:
            report, events = self._run_main(cfg)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["context"]["session_id"], "oc_target")
        chat_cmds = [c[0][0] for c in cli.call_args_list if "+chat-list" in c[0][0]]
        self.assertEqual(len(chat_cmds), 2)
        self.assertIn("--page-token", chat_cmds[1])
        self.assertEqual(chat_cmds[1][chat_cmds[1].index("--page-token") + 1], "tok_c2")

    def test_stalled_message_pagination_does_not_advance_cursor_and_invalid_resume_ttl_expires(self) -> None:
        t0 = 1781650000000
        auth_ok = json.dumps({"identities": {"user": {"available": True, "openId": "ou_self"}}})
        chats = json.dumps({"ok": True, "data": {"items": [{"chat_id": "oc_stall", "name": "Stall", "chat_mode": "group"}]}})
        stalled_page = json.dumps({
            "ok": True,
            "data": {"has_more": True, "page_token": "", "messages": [_make_msg(1, t0 + 1000)]},
        })
        state_dir = self.root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        ckey = self.lark_im.sha256_text("oc_stall")[:16]
        (state_dir / "checkpoint.json").write_text(
            json.dumps({
                "chat_cursors": {},
                "resume_cursors": {ckey: {"start_iso": "2026-01-01T00:00:00Z", "page_token": "stale_tok", "updated_ms": True}},
            }),
            encoding="utf-8",
        )
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(self.lark_im, "run_cmd_safe", side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, stalled_page, "")]) as cli:
            report, events = self._run_main(json.dumps({}))
        self.assertEqual(report["status"], "degraded")
        self.assertIn("chat_partial(pagination_stalled)", report["notes"])
        self.assertEqual(len(events), 1)
        msg_cmd = [c[0][0] for c in cli.call_args_list if "+chat-messages-list" in c[0][0]][0]
        self.assertNotIn("--page-token", msg_cmd)
        cp = json.loads((state_dir / "checkpoint.json").read_text(encoding="utf-8"))
        self.assertEqual(cp["chat_cursors"], {})

    def test_ingest_ack_handles_deleted_skipped_and_rejects_bool_or_mismatch(self) -> None:
        ack = self.lark_im._is_ingest_acked
        self.assertTrue(ack({"submitted": 5, "created": 3, "updated": 0, "existing": 0, "deleted_skipped": 2}, 5))
        self.assertFalse(ack({"submitted": 1, "created": True, "updated": 0, "existing": 0}, 1))
        self.assertFalse(ack({"submitted": 2, "created": 3, "updated": -1, "existing": 0}, 2))
        self.assertFalse(ack({"submitted": 2, "created": 1, "updated": 0, "existing": 0, "failed": True}, 2))
        self.assertFalse(ack({"submitted": 2, "created": 2, "updated": 0, "existing": 0}, 3))

    def test_identity_matching_and_account_switch_isolation(self) -> None:
        rt = self.lark_im.PluginRuntime(self.lark_im.PLUGIN_ID, self.lark_im.SOURCE_NS, self.lark_im.DEFAULT_PRIVACY)
        t0 = 1781660000000
        msgs = [
            _make_msg(1, t0 + 1000, sender={"id": "u_self", "open_id": "ou_self", "name": "Me"}, text="open_id match"),
            _make_msg(2, t0 + 2000, sender={"sender_id": {"open_id": "ou_self"}, "sender_type": "user"}, text="nested match"),
            _make_msg(3, t0 + 3000, sender={"id": "u_self", "sender_type": "user"}, text="user_id match"),
            _make_msg(4, t0 + 4000, sender={"id": "ou_self", "sender_type": "app", "name": "Bot"}, text="bot not self"),
        ]
        evs = self.lark_im.build_chat_events(
            rt,
            chat_id="oc_id",
            chat_name="Identity",
            chat_type="group",
            messages=msgs,
            self_open_id="ou_self",
            self_ids={"ou_self", "u_self"},
        )
        by_mid = {e["context"]["message_id"]: e for e in evs}
        for mid in ("om_001", "om_002", "om_003"):
            self.assertEqual(by_mid[mid]["context"]["direction"], "outbound")
            self.assertEqual(by_mid[mid]["actor"], "self")
        self.assertEqual(by_mid["om_004"]["context"]["direction"], "inbound")
        self.assertEqual(by_mid["om_004"]["actor"], "Bot")

        # Malformed auth identities and non-bool available fail closed
        for bad_auth in (
            json.dumps({"identities": []}),
            json.dumps({"identities": {"user": {"available": "false", "openId": "ou_self"}}}),
        ):
            with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                    mock.patch.object(self.lark_im, "run_cmd_safe", return_value=(0, bad_auth, "")):
                rep, _ = self._run_main(json.dumps({}))
            self.assertEqual(rep["status"], "auth_required")

        # Account switch ignores previous account cursors and does not persist raw openId
        state_dir = self.root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        ckey = self.lark_im.sha256_text("oc_sw")[:16]
        (state_dir / "checkpoint.json").write_text(
            json.dumps({
                "account_hash": self.lark_im.sha256_text("ou_acct_1")[:16],
                "chat_cursors": {ckey: t0 + 999999},
                "resume_cursors": {ckey: {"start_iso": "2026-01-01T00:00:00Z", "page_token": "tok_old", "updated_ms": self.lark_im.now_ms()}},
            }),
            encoding="utf-8",
        )
        auth_2 = json.dumps({"identities": {"user": {"available": True, "openId": "ou_acct_2"}}})
        chats = json.dumps({"ok": True, "data": {"items": [{"chat_id": "oc_sw", "name": "Switch", "chat_mode": "p2p"}]}})
        msgs_p = json.dumps({"ok": True, "data": {"has_more": False, "messages": [_make_msg(1, t0 + 1000)]}})
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(self.lark_im, "run_cmd_safe", side_effect=[(0, auth_2, ""), (0, chats, ""), (0, msgs_p, "")]) as cli:
            rep, _ = self._run_main(json.dumps({}))
        self.assertEqual(rep["status"], "ok")
        msg_cmd = [c[0][0] for c in cli.call_args_list if "+chat-messages-list" in c[0][0]][0]
        self.assertNotIn("--page-token", msg_cmd)
        cp_text = (state_dir / "checkpoint.json").read_text(encoding="utf-8")
        self.assertNotIn("ou_acct_2", cp_text)

    def test_recall_precision_thread_root_preservation_and_reply_hash_update(self) -> None:
        rt = self.lark_im.PluginRuntime(self.lark_im.PLUGIN_ID, self.lark_im.SOURCE_NS, self.lark_im.DEFAULT_PRIVACY)
        t0 = 1781670000000

        # Normal outbound reply mentioning recall phrase must NOT be marked recalled and MUST mark target replied
        msgs = [
            _make_msg(1, t0 + 1000, {"id": "ou_peer", "name": "Alice"}, "Please send the doc"),
            _make_msg(2, t0 + 2000, {"id": "ou_self", "name": "Me"}, "I saw you 撤回了一条消息 earlier, sending now", parent_id="om_001", root_id="om_001"),
            _make_msg(3, t0 + 3000, {"id": "ou_peer", "name": "Alice"}, "secret", deleted=True, update_time=str(t0 + 4000), attachments=[{"filename": "secret.pdf"}]),
        ]
        evs = self.lark_im.build_chat_events(rt, chat_id="oc_rec", chat_name="Rec", chat_type="group", messages=msgs, self_open_id="ou_self")
        by_mid = {e["context"]["message_id"]: e for e in evs}
        self.assertFalse(by_mid["om_002"]["context"]["recalled"])
        self.assertEqual(by_mid["om_001"]["context"]["reply_state"], "replied")
        self.assertEqual(by_mid["om_001"]["context"]["reply_message_id"], "om_002")
        self.assertTrue(by_mid["om_003"]["context"]["recalled"])
        self.assertFalse(by_mid["om_003"]["context"]["edited"])
        self.assertEqual(by_mid["om_003"]["context"]["attachments"], [])
        self.assertEqual(by_mid["om_003"]["content"]["text"], "[已撤回消息]")

        # Flattening child with thread_replies containing root must NOT corrupt root parent_id
        root_msg = _make_msg(10, t0 + 10000, {"id": "ou_peer", "name": "Alice"}, "Root", thread_id="omt_1")
        child_msg = _make_msg(11, t0 + 11000, {"id": "ou_self", "name": "Me"}, "Child", thread_id="omt_1", root_id="om_010", thread_replies=[root_msg])
        flat = self.lark_im._flatten_chat_messages([root_msg, child_msg])
        flat_by_id = {m["message_id"]: m for m in flat}
        self.assertNotIn("parent_id", flat_by_id["om_010"])

        # Replacing recalled reply with a newer reply updates parent content_hash
        msgs_v2 = [
            _make_msg(1, t0 + 1000, {"id": "ou_peer", "name": "Alice"}, "Please send the doc"),
            _make_msg(2, t0 + 2000, {"id": "ou_self", "name": "Me"}, "recalled", parent_id="om_001", root_id="om_001", deleted=True),
            _make_msg(4, t0 + 5000, {"id": "ou_self", "name": "Me"}, "Updated reply", parent_id="om_001", root_id="om_001"),
        ]
        evs_v2 = self.lark_im.build_chat_events(rt, chat_id="oc_rec", chat_name="Rec", chat_type="group", messages=msgs_v2, self_open_id="ou_self")
        by_mid_v2 = {e["context"]["message_id"]: e for e in evs_v2}
        self.assertEqual(by_mid_v2["om_001"]["context"]["reply_message_id"], "om_004")
        self.assertNotEqual(by_mid_v2["om_001"]["provenance"]["content_hash"], by_mid["om_001"]["provenance"]["content_hash"])


if __name__ == "__main__":
    unittest.main()
