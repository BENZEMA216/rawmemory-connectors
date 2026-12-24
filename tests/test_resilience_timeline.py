"""Regression tests for Lark Calendar partial-agenda cancellation safety and Lark Meetings transcript preservation/retry/revocation."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _utc_ms(y: int, m: int, d: int, hh: int = 0, mm: int = 0, ss: int = 0) -> int:
    return int(datetime(y, m, d, hh, mm, ss, tzinfo=timezone.utc).timestamp() * 1000)


class TestLarkCalendarAgendaPartialSafety(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cal = _load_module(
            "reg_lark_cal_sync",
            "plugins/rawmemory-connector-lark-calendar/scripts/sync.py",
        )

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        (self.root / "config.json").write_text(
            json.dumps({"sync_calendar": True, "sync_tasks": False, "days_back": "7", "days_ahead": "7"}),
            encoding="utf-8",
        )
        self.poll_ms = _utc_ms(2026, 12, 20, 10, 0, 0)
        self.ev_a = {
            "event_id": "evt_alpha_001",
            "summary": "Synthetic Planning",
            "start_time": {"timestamp": str(_utc_ms(2026, 12, 21, 9, 0, 0) // 1000)},
            "end_time": {"timestamp": str(_utc_ms(2026, 12, 21, 10, 0, 0) // 1000)},
            "status": "confirmed",
        }
        self.ev_b = {
            "event_id": "evt_beta_002",
            "summary": "Synthetic Design Review",
            "start_time": {"timestamp": str(_utc_ms(2026, 12, 22, 9, 0, 0) // 1000)},
            "end_time": {"timestamp": str(_utc_ms(2026, 12, 22, 10, 0, 0) // 1000)},
            "status": "confirmed",
        }
        self.ev_c = {
            "event_id": "evt_gamma_003",
            "summary": "Synthetic Retro",
            "start_time": {"timestamp": str(_utc_ms(2026, 12, 23, 9, 0, 0) // 1000)},
            "end_time": {"timestamp": str(_utc_ms(2026, 12, 23, 10, 0, 0) // 1000)},
            "status": "confirmed",
        }

    def _run_sync(self, run_cmd_side_effect):
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with (
            mock.patch.object(self.cal.shutil, "which", return_value="/usr/local/bin/lark-cli"),
            mock.patch.object(self.cal, "now_ms", return_value=self.poll_ms),
            mock.patch.object(self.cal, "run_cmd_safe", side_effect=run_cmd_side_effect),
            mock.patch.object(self.cal.PluginRuntime, "post_events", ack),
            mock.patch.object(sys, "argv", ["sync.py"]),
            redirect_stdout(out),
        ):
            self.assertEqual(self.cal.main(), 0)
        return json.loads(out.getvalue()), captured

    def _load_checkpoint(self) -> dict:
        rt = self.cal.PluginRuntime(self.cal.PLUGIN_ID, self.cal.SOURCE_NS, self.cal.DEFAULT_PRIVACY)
        return rt.load_checkpoint()

    def test_has_more_without_page_token_never_cancels_missing_event(self) -> None:
        summary1, events1 = self._run_sync(
            lambda cmd, **kw: (0, json.dumps({"data": {"items": [self.ev_a, self.ev_b], "has_more": False}}), "")
        )
        self.assertEqual(summary1["status"], "ok")
        self.assertEqual(len(events1), 2)
        self.assertIn("evt_beta_002", self._load_checkpoint()["tracked_events"])

        summary2, events2 = self._run_sync(
            lambda cmd, **kw: (0, json.dumps({"data": {"items": [self.ev_a], "has_more": True}}), "")
        )
        self.assertEqual(summary2["status"], "degraded")
        self.assertEqual(summary2["counts"]["calendar_cancelled"], 0)
        self.assertEqual([e["provenance"]["source_id"] for e in events2], ["larkcal:event:evt_alpha_001"])
        self.assertIn("evt_beta_002", self._load_checkpoint()["tracked_events"])

        summary3, events3 = self._run_sync(
            lambda cmd, **kw: (0, json.dumps({"data": {"items": [self.ev_a], "has_more": False}}), "")
        )
        self.assertEqual(summary3["status"], "ok")
        self.assertEqual(summary3["counts"]["calendar_cancelled"], 1)
        cancelled = [e for e in events3 if e["provenance"]["source_id"] == "larkcal:event:evt_beta_002"]
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(cancelled[0]["context"]["status"], "cancelled")
        self.assertLessEqual(cancelled[0]["valid_until"], self.poll_ms - 1000)
        self.assertNotIn("evt_beta_002", self._load_checkpoint()["tracked_events"])

    def test_unknown_start_never_creates_an_appointment_or_cancels_another(self) -> None:
        def sync(*items):
            return self._run_sync(
                lambda cmd, **kw: (0, json.dumps({"data": {"items": items, "has_more": False}}), "")
            )

        sync(self.ev_a, self.ev_b)
        for value in (None, {"timestamp": "invalid"}):
            summary, events = sync(dict(self.ev_a, start_time=value))
            self.assertEqual(summary["status"], "degraded")
            self.assertEqual(events, [])
            self.assertEqual(len(self._load_checkpoint()["tracked_events"]), 2)

        summary, events = sync({"event_id": self.ev_a["event_id"], "deleted": True}, self.ev_b)
        self.assertEqual(summary["status"], "ok")
        closed = [e for e in events if e["context"]["status"] == "cancelled"]
        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0]["t_start"], int(self.ev_a["start_time"]["timestamp"]) * 1000)
        self.assertEqual(closed[0]["provenance"]["source_id"], "larkcal:event:evt_alpha_001")

    def test_truncated_agenda_never_cancels_missing_event(self) -> None:
        self._run_sync(
            lambda cmd, **kw: (0, json.dumps({"data": {"items": [self.ev_a, self.ev_b], "has_more": False}}), "")
        )
        summary2, events2 = self._run_sync(
            lambda cmd, **kw: (
                0,
                json.dumps({"data": {"items": [self.ev_a], "has_more": False, "truncated": True}}),
                "",
            )
        )
        self.assertEqual(summary2["status"], "degraded")
        self.assertEqual(summary2["counts"]["calendar_cancelled"], 0)
        self.assertEqual([e["provenance"]["source_id"] for e in events2], ["larkcal:event:evt_alpha_001"])
        self.assertIn("evt_beta_002", self._load_checkpoint()["tracked_events"])

    def test_unavailable_second_page_never_cancels_missing_event(self) -> None:
        self._run_sync(
            lambda cmd, **kw: (0, json.dumps({"data": {"items": [self.ev_a, self.ev_b], "has_more": False}}), "")
        )

        def paged_fail(cmd, **kw):
            if "--page-token" not in cmd:
                return (0, json.dumps({"data": {"items": [self.ev_a], "has_more": True, "page_token": "pg2"}}), "")
            return (124, "", "timeout")

        summary2, events2 = self._run_sync(paged_fail)
        self.assertEqual(summary2["status"], "degraded")
        self.assertEqual(summary2["counts"]["calendar_cancelled"], 0)
        self.assertEqual([e["provenance"]["source_id"] for e in events2], ["larkcal:event:evt_alpha_001"])
        self.assertIn("evt_beta_002", self._load_checkpoint()["tracked_events"])

    def test_complete_multipage_agenda_cancels_absent_event(self) -> None:
        self._run_sync(
            lambda cmd, **kw: (
                0,
                json.dumps({"data": {"items": [self.ev_a, self.ev_b, self.ev_c], "has_more": False}}),
                "",
            )
        )

        def paged_ok(cmd, **kw):
            if "--page-token" not in cmd:
                return (0, json.dumps({"data": {"items": [self.ev_a], "has_more": True, "page_token": "pg2"}}), "")
            return (0, json.dumps({"data": {"items": [self.ev_b], "has_more": False}}), "")

        summary2, events2 = self._run_sync(paged_ok)
        self.assertEqual(summary2["status"], "ok")
        self.assertEqual(summary2["counts"]["calendar_cancelled"], 1)
        cancelled = [e for e in events2 if e["provenance"]["source_id"] == "larkcal:event:evt_gamma_003"]
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(cancelled[0]["context"]["status"], "cancelled")
        self.assertNotIn("evt_gamma_003", self._load_checkpoint()["tracked_events"])


class TestLarkMeetingsTranscriptPreservationAndRevocation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module(
            "reg_lark_meetings_sync",
            "plugins/rawmemory-connector-lark-meetings/scripts/sync.py",
        )

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        (self.root / "config.json").write_text(
            json.dumps(
                {
                    "days_back": "7",
                    "max_meetings": "20",
                    "include_participants": False,
                    "include_notes": False,
                    "include_minutes": True,
                    "include_transcript": True,
                }
            ),
            encoding="utf-8",
        )

    def _run_sync(self, cli_handler):
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with (
            mock.patch.object(self.mod, "_check_lark_user_auth", return_value=(True, "ok")),
            mock.patch.object(self.mod, "_run_lark_cli", side_effect=cli_handler),
            mock.patch.object(self.mod.PluginRuntime, "post_events", ack),
            mock.patch.object(sys, "argv", ["sync.py"]),
            redirect_stdout(out),
        ):
            self.assertEqual(self.mod.main(), 0)
        return json.loads(out.getvalue()), captured

    def _load_checkpoint(self) -> dict:
        rt = self.mod.PluginRuntime(self.mod.PLUGIN_ID, self.mod.SOURCE_NS, self.mod.DEFAULT_PRIVACY)
        return rt.load_checkpoint()

    def test_minutes_timeout_preserves_delivered_transcript_and_retries_until_recovery(self) -> None:
        transcript_v1 = "Alex 00:00:01\nSynthetic kickoff transcript v1."
        transcript_v2 = "Alex 00:00:01\nSynthetic kickoff transcript v2 updated."
        minutes_calls = []

        def make_cli(mode: str):
            def _cli(args, **kw):
                head = tuple(args[:2])
                if head == ("vc", "+search"):
                    if mode == "timeout_aged_out":
                        return 0, json.dumps({"data": {"items": [], "has_more": False}}), ""
                    return (
                        0,
                        json.dumps({"data": {"items": [{"meeting_id": "mtg_syn_001", "topic": "Synthetic Sync"}], "has_more": False}}),
                        "",
                    )
                if head == ("vc", "+detail"):
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "items": [
                                        {
                                            "meeting_id": "mtg_syn_001",
                                            "topic": "Synthetic Sync",
                                            "minute_token": "obcn_syn_001",
                                            "start_time": "2026-12-20T09:00:00Z",
                                            "end_time": "2026-12-20T09:30:00Z",
                                        }
                                    ]
                                }
                            }
                        ),
                        "",
                    )
                if head == ("minutes", "+detail"):
                    minutes_calls.append(list(args))
                    if mode in {"timeout", "timeout_aged_out"}:
                        return 124, "", "command timed out after 25.0s"
                    tr = transcript_v1 if mode == "ok_v1" else transcript_v2
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "minutes": [
                                        {
                                            "minute_token": "obcn_syn_001",
                                            "artifacts": {"summary": "Synthetic summary", "transcript": tr},
                                        }
                                    ]
                                }
                            }
                        ),
                        "",
                    )
                return 0, json.dumps({"data": {"items": []}}), ""

            return _cli

        s1, evs1 = self._run_sync(make_cli("ok_v1"))
        self.assertEqual(s1["status"], "ok")
        self.assertEqual(len(evs1), 1)
        self.assertEqual(evs1[0]["provenance"]["source_id"], "lark:meeting:mtg_syn_001")
        self.assertTrue(evs1[0]["context"]["has_transcript"])
        self.assertIn(transcript_v1, evs1[0]["content"]["text"])
        ckpt1 = self._load_checkpoint()
        self.assertIn("mtg_syn_001", ckpt1["delivered_transcripts"])
        self.assertNotIn(transcript_v1, json.dumps(ckpt1))

        s2, evs2 = self._run_sync(make_cli("timeout"))
        self.assertEqual(s2["status"], "degraded")
        self.assertEqual(len(evs2), 0)
        self.assertEqual(s2["preserved_transcripts"], 1)
        ckpt2 = self._load_checkpoint()
        self.assertIn("mtg_syn_001", ckpt2["delivered_transcripts"])
        self.assertEqual(ckpt2["pending_minutes_retry"]["mtg_syn_001"]["attempts"], 1)

        s3, evs3 = self._run_sync(make_cli("timeout_aged_out"))
        self.assertEqual(s3["status"], "degraded")
        self.assertEqual(len(evs3), 0)
        self.assertEqual(len(minutes_calls), 3)
        ckpt3 = self._load_checkpoint()
        self.assertEqual(ckpt3["pending_minutes_retry"]["mtg_syn_001"]["attempts"], 2)

        s4, evs4 = self._run_sync(make_cli("ok_v2"))
        self.assertEqual(s4["status"], "ok")
        self.assertEqual(len(evs4), 1)
        self.assertTrue(evs4[0]["context"]["has_transcript"])
        self.assertIn(transcript_v2, evs4[0]["content"]["text"])
        ckpt4 = self._load_checkpoint()
        self.assertEqual(ckpt4["pending_minutes_retry"], {})
        self.assertIn("mtg_syn_001", ckpt4["delivered_transcripts"])

    def test_explicit_revocation_clears_transcript_and_stops_retrying(self) -> None:
        def make_cli(revoked_mode: str):
            def _cli(args, **kw):
                head = tuple(args[:2])
                if head == ("vc", "+search"):
                    return (
                        0,
                        json.dumps({"data": {"items": [{"meeting_id": "mtg_rev_002", "topic": "Synthetic Review"}], "has_more": False}}),
                        "",
                    )
                if head == ("vc", "+detail"):
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "items": [
                                        {
                                            "meeting_id": "mtg_rev_002",
                                            "topic": "Synthetic Review",
                                            "minute_token": "obcn_rev_002",
                                            "start_time": "2026-12-20T11:00:00Z",
                                            "end_time": "2026-12-20T11:30:00Z",
                                        }
                                    ]
                                }
                            }
                        ),
                        "",
                    )
                if head == ("minutes", "+detail"):
                    if revoked_mode == "ok":
                        return (
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "minutes": [
                                            {
                                                "minute_token": "obcn_rev_002",
                                                "artifacts": {"transcript": "Sam 00:00:02\nSynthetic private note."},
                                            }
                                        ]
                                    }
                                }
                            ),
                            "",
                        )
                    if revoked_mode == "permission_denied":
                        return 1, json.dumps({"error": {"type": "permission", "message": "permission denied"}}), ""
                    return (
                        0,
                        json.dumps({"data": {"minutes": [{"minute_token": "obcn_rev_002", "revoked": True}]}}),
                        "",
                    )
                return 0, json.dumps({"data": {"items": []}}), ""

            return _cli

        _, evs1 = self._run_sync(make_cli("ok"))
        self.assertEqual(len(evs1), 1)
        self.assertTrue(evs1[0]["context"]["has_transcript"])
        hash_before = evs1[0]["provenance"]["content_hash"]

        s2, evs2 = self._run_sync(make_cli("permission_denied"))
        self.assertEqual(s2["status"], "ok")
        self.assertEqual(s2["revoked_transcripts"], 1)
        self.assertEqual(len(evs2), 1)
        ev_rev = evs2[0]
        self.assertEqual(ev_rev["provenance"]["source_id"], "lark:meeting:mtg_rev_002")
        self.assertNotEqual(ev_rev["provenance"]["content_hash"], hash_before)
        self.assertFalse(ev_rev["context"]["has_transcript"])
        self.assertTrue(ev_rev["context"]["transcript_revoked"])
        self.assertEqual(ev_rev["context"]["transcript_source"], "revoked")
        self.assertIn("transcript_revoked", ev_rev["content"]["tags"])
        self.assertNotIn("has_transcript", ev_rev["content"]["tags"])
        self.assertNotIn("## Transcript", ev_rev["content"]["text"])
        ckpt = self._load_checkpoint()
        self.assertNotIn("mtg_rev_002", ckpt["delivered_transcripts"])
        self.assertNotIn("mtg_rev_002", ckpt["pending_minutes_retry"])

    def test_batch_revocation_isolates_revoked_item_from_healthy_sibling(self) -> None:
        def make_cli(second_pass: bool):
            def _cli(args, **kw):
                head = tuple(args[:2])
                if head == ("vc", "+search"):
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "items": [
                                        {"meeting_id": "mtg_batch_a", "topic": "Synthetic Batch A"},
                                        {"meeting_id": "mtg_batch_b", "topic": "Synthetic Batch B"},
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
                                        {
                                            "meeting_id": "mtg_batch_a",
                                            "topic": "Synthetic Batch A",
                                            "minute_token": "obcn_batch_a",
                                            "start_time": "2026-12-20T12:00:00Z",
                                        },
                                        {
                                            "meeting_id": "mtg_batch_b",
                                            "topic": "Synthetic Batch B",
                                            "minute_token": "obcn_batch_b",
                                            "start_time": "2026-12-20T13:00:00Z",
                                        },
                                    ]
                                }
                            }
                        ),
                        "",
                    )
                if head == ("minutes", "+detail"):
                    tok_arg = args[args.index("--minute-tokens") + 1]
                    if not second_pass:
                        return (
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "minutes": [
                                            {"minute_token": "obcn_batch_a", "artifacts": {"transcript": "A 00:00:01\nText A"}},
                                            {"minute_token": "obcn_batch_b", "artifacts": {"transcript": "B 00:00:01\nText B"}},
                                        ]
                                    }
                                }
                            ),
                            "",
                        )
                    if "," in tok_arg:
                        return 1, json.dumps({"error": {"type": "permission", "message": "permission denied"}}), ""
                    if tok_arg == "obcn_batch_a":
                        return 1, json.dumps({"error": {"type": "permission", "message": "permission denied"}}), ""
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "minutes": [
                                        {"minute_token": "obcn_batch_b", "artifacts": {"transcript": "B 00:00:01\nText B"}}
                                    ]
                                }
                            }
                        ),
                        "",
                    )
                return 0, json.dumps({"data": {"items": []}}), ""

            return _cli

        self._run_sync(make_cli(False))
        summary2, evs2 = self._run_sync(make_cli(True))
        self.assertEqual(summary2["revoked_transcripts"], 1)
        by_id = {e["context"]["meeting_id"]: e for e in evs2}
        self.assertTrue(by_id["mtg_batch_a"]["context"]["transcript_revoked"])
        self.assertFalse(by_id["mtg_batch_a"]["context"]["has_transcript"])
        self.assertTrue(by_id["mtg_batch_b"]["context"]["has_transcript"])
        self.assertNotIn("transcript_revoked", by_id["mtg_batch_b"]["context"])


if __name__ == "__main__":
    unittest.main()
