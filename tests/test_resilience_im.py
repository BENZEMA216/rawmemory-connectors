#!/usr/bin/env python3
"""Standalone regression tests for Lark IM v2 fail-closed allowlists, resumable cursors, and targeted replies."""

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
    spec = importlib.util.spec_from_file_location("lark_im_sync_regression", SYNC_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_msg(idx: int, ts_ms: int, sender_id: str = "ou_peer", text: str = "", **extra):
    msg = {
        "message_id": f"om_{idx:03d}",
        "msg_type": "text",
        "create_time": str(ts_ms),
        "sender": {"id": sender_id, "name": "Me" if sender_id == "ou_self" else f"User{idx % 3}"},
        "content": json.dumps({"text": text or f"message body {idx}"}),
    }
    msg.update(extra)
    return msg


class TestLarkIMRegressions(unittest.TestCase):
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

    def _run_raw_config(self, raw_text: str, ack_fn=None):
        cfg_path = self.root / "config.json"
        cfg_path.write_text(raw_text, encoding="utf-8")
        captured = []

        def default_ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with mock.patch.object(self.lark_im.PluginRuntime, "post_events", ack_fn or default_ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            rc = self.lark_im.main()
        self.assertEqual(rc, 0)
        return json.loads(out.getvalue()), captured

    def test_malformed_allowlist_and_config_fail_closed_before_chat_reads_with_backup(self) -> None:
        bad_configs = [
            json.dumps({"allow_chat_ids": {"oc_1": True}}),
            json.dumps({"allow_chat_ids": True}),
            json.dumps({"allow_chat_ids": False}),
            json.dumps({"allow_chat_ids": None}),
            json.dumps({"allow_chat_ids": ["oc_1", None]}),
            json.dumps({"allow_chat_ids": [True]}),
            json.dumps({"exclude_chat_ids": None}),
            json.dumps({"exclude_chat_ids": {"oc_2": 1}}),
            json.dumps({"exclude_chat_ids": False}),
            "{not-valid-json",
        ]
        for raw_cfg in bad_configs:
            for old_bak in self.root.glob("config.json.corrupt-*"):
                old_bak.unlink()
            with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                    mock.patch.object(self.lark_im, "run_cmd_safe") as cli:
                report, events = self._run_raw_config(raw_cfg)
            self.assertEqual(report["status"], "degraded", msg=f"failed for {raw_cfg}")
            self.assertEqual(events, [], msg=f"events leaked for {raw_cfg}")
            self.assertEqual(cli.call_count, 0, msg=f"CLI called before config fail-closed for {raw_cfg}")
            self.assertTrue(any("invalid_config(" in n for n in report["notes"]))
            backups = list(self.root.glob("config.json.corrupt-*"))
            self.assertEqual(len(backups), 1, msg=f"missing backup for {raw_cfg}")
            self.assertEqual(backups[0].read_text(encoding="utf-8"), raw_cfg)
            # Original invalid config stays on disk so next run still fails closed
            self.assertEqual((self.root / "config.json").read_text(encoding="utf-8"), raw_cfg)

    def test_dense_121_messages_resume_across_runs_commit_after_ack_and_preserve_late_edits(self) -> None:
        base_ts = 1781620000000
        all_121 = [_make_msg(i, base_ts + i * 1000) for i in range(1, 122)]
        auth_ok = json.dumps({"identities": {"user": {"available": True, "openId": "ou_self"}}})
        chats = json.dumps(
            {
                "ok": True,
                "data": {"items": [{"chat_id": "oc_dense_1", "name": "Dense Group", "chat_mode": "group"}]},
            }
        )
        page1 = json.dumps({"ok": True, "data": {"has_more": True, "page_token": "tok_p2", "messages": all_121[0:50]}})
        page2 = json.dumps({"ok": True, "data": {"has_more": True, "page_token": "tok_p3", "messages": all_121[50:100]}})
        page3 = json.dumps({"ok": True, "data": {"has_more": False, "messages": all_121[100:121]}})
        cfg_json = json.dumps({"messages_per_chat": "100", "max_pages_per_chat": "4"})

        # 1. Unacked ingest must NOT commit resume_cursors or chat_cursors
        def fail_ack(_rt, events, **kwargs):
            return {"submitted": len(events), "created": 0, "updated": 0, "existing": 0, "error": "storage_unavailable"}

        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, page1, ""), (0, page2, "")],
                ):
            rep_unacked, _ = self._run_raw_config(cfg_json, ack_fn=fail_ack)
        self.assertEqual(rep_unacked["status"], "degraded")
        self.assertIn("ingest_unacked", rep_unacked["notes"])
        self.assertFalse((self.root / "state" / "checkpoint.json").exists())

        # 2. Run 1 (acked): ingests first 100 messages and saves bounded resumable cursor tok_p3
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, page1, ""), (0, page2, "")],
                ) as cli1:
            rep1, evs1 = self._run_raw_config(cfg_json)
        self.assertEqual(rep1["status"], "ok")
        self.assertEqual(len(evs1), 100)
        cp1_text = (self.root / "state" / "checkpoint.json").read_text(encoding="utf-8")
        self.assertNotIn("oc_dense_1", cp1_text)
        cp1 = json.loads(cp1_text)
        self.assertEqual(cp1["chat_cursors"], {})
        self.assertEqual(len(cp1["resume_cursors"]), 1)
        saved_resume = next(iter(cp1["resume_cursors"].values()))
        self.assertEqual(saved_resume["page_token"], "tok_p3")
        run1_start = next(c[0][0][c[0][0].index("--start") + 1] for c in cli1.call_args_list if "+chat-messages-list" in c[0][0])
        self.assertEqual(saved_resume["start_iso"], run1_start)

        # 3. Run 2 (acked): resumes from tok_p3 with same --start, finishes 101..121, clears resume_cursors
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, page3, "")],
                ) as cli2:
            rep2, evs2 = self._run_raw_config(cfg_json)
        self.assertEqual(rep2["status"], "ok")
        self.assertEqual(len(evs2), 21)
        msg_cmd2 = [c[0][0] for c in cli2.call_args_list if "+chat-messages-list" in c[0][0]][0]
        self.assertIn("--page-token", msg_cmd2)
        self.assertEqual(msg_cmd2[msg_cmd2.index("--page-token") + 1], "tok_p3")
        self.assertEqual(msg_cmd2[msg_cmd2.index("--start") + 1], run1_start)
        seen_ids = {e["context"]["message_id"] for e in (evs1 + evs2)}
        self.assertEqual(len(seen_ids), 121)
        cp2 = json.loads((self.root / "state" / "checkpoint.json").read_text(encoding="utf-8"))
        self.assertEqual(cp2["resume_cursors"], {})
        self.assertEqual(next(iter(cp2["chat_cursors"].values())), base_ts + 121 * 1000)

        # 4. Run 3: late edit on message #5 within overlap window updates content_hash with same source_id
        edited_msg5 = _make_msg(
            5,
            base_ts + 5 * 1000,
            text="message body 5 (edited late)",
            updated=True,
            update_time=str(base_ts + 180 * 1000),
        )
        page_late = json.dumps({"ok": True, "data": {"has_more": False, "messages": [edited_msg5]}})
        with mock.patch.object(self.lark_im.shutil, "which", return_value="fake-lark"), \
                mock.patch.object(
                    self.lark_im,
                    "run_cmd_safe",
                    side_effect=[(0, auth_ok, ""), (0, chats, ""), (0, page_late, "")],
                ):
            rep3, evs3 = self._run_raw_config(cfg_json)
        self.assertEqual(rep3["status"], "ok")
        self.assertEqual(len(evs3), 1)
        orig_ev5 = next(e for e in evs1 if e["context"]["message_id"] == "om_005")
        self.assertEqual(evs3[0]["provenance"]["source_id"], orig_ev5["provenance"]["source_id"])
        self.assertNotEqual(evs3[0]["provenance"]["content_hash"], orig_ev5["provenance"]["content_hash"])
        self.assertTrue(evs3[0]["context"]["edited"])

    def test_targeted_reply_marks_only_target_no_broad_group_or_unrelated_inference(self) -> None:
        rt = self.lark_im.PluginRuntime(self.lark_im.PLUGIN_ID, self.lark_im.SOURCE_NS, self.lark_im.DEFAULT_PRIVACY)
        t0 = 1781630000000

        # Group chat: untargeted outbound message must NOT mark unrelated inbound messages replied;
        # targeted parent_id and root_id replies mark ONLY their explicit target.
        group_msgs = [
            _make_msg(1, t0 + 1000, "ou_alice", "Alice request A"),
            _make_msg(2, t0 + 2000, "ou_bob", "Bob request B"),
            _make_msg(3, t0 + 3000, "ou_carol", "Carol request C"),
            _make_msg(4, t0 + 4000, "ou_self", "General group announcement"),
            _make_msg(5, t0 + 5000, "ou_self", "Replying specifically to Bob", parent_id="om_002", root_id="om_002"),
            _make_msg(6, t0 + 6000, "ou_self", "Root reply to Alice", root_id="om_001"),
            # Explicit thread with two inbound messages; outbound reply targets only root om_010
            _make_msg(10, t0 + 10000, "ou_alice", "Thread root question", thread_id="omt_99"),
            _make_msg(11, t0 + 11000, "ou_bob", "Unrelated thread follow-up", thread_id="omt_99", root_id="om_010"),
            _make_msg(12, t0 + 12000, "ou_self", "Answer to root only", thread_id="omt_99", parent_id="om_010", root_id="om_010"),
        ]
        group_evs = self.lark_im.build_chat_events(
            rt,
            chat_id="oc_grp_strict",
            chat_name="Engineering",
            chat_type="group",
            messages=group_msgs,
            self_open_id="ou_self",
        )
        by_id = {e["context"]["message_id"]: e for e in group_evs}
        self.assertEqual(by_id["om_001"]["context"]["reply_state"], "replied")
        self.assertEqual(by_id["om_001"]["context"]["reply_message_id"], "om_006")
        self.assertEqual(by_id["om_002"]["context"]["reply_state"], "replied")
        self.assertEqual(by_id["om_002"]["context"]["reply_message_id"], "om_005")
        self.assertEqual(by_id["om_003"]["context"]["reply_state"], "awaiting_reply")
        self.assertEqual(by_id["om_010"]["context"]["reply_state"], "replied")
        self.assertEqual(by_id["om_010"]["context"]["reply_message_id"], "om_012")
        self.assertEqual(by_id["om_011"]["context"]["reply_state"], "awaiting_reply")

        # P2P chat: targeted reply marks only targeted message; untargeted sequential reply still works
        p2p_msgs = [
            _make_msg(20, t0 + 20000, "ou_peer", "First DM question"),
            _make_msg(21, t0 + 21000, "ou_peer", "Second DM question"),
            _make_msg(22, t0 + 22000, "ou_self", "Targeted answer to first", parent_id="om_020"),
        ]
        p2p_evs = self.lark_im.build_chat_events(
            rt,
            chat_id="oc_p2p_strict",
            chat_name="Peer DM",
            chat_type="p2p",
            messages=p2p_msgs,
            self_open_id="ou_self",
        )
        p2p_by_id = {e["context"]["message_id"]: e for e in p2p_evs}
        self.assertEqual(p2p_by_id["om_020"]["context"]["reply_state"], "replied")
        self.assertEqual(p2p_by_id["om_021"]["context"]["reply_state"], "awaiting_reply")


if __name__ == "__main__":
    unittest.main()
