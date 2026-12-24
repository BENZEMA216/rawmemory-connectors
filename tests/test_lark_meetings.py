"""Unit, 3-pass idempotency, privacy & mocked live-CLI tests for `rawmemory-connector-lark-meetings`."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugins" / "rawmemory-connector-lark-meetings"


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLarkMeetingsConnector(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk = _load_module("rm_sdk_meetings_test", "sdk/rm_plugin_sdk.py")
        cls.verifier = _load_module("verify_meetings_test", "scripts/verify_and_pack.py")
        cls.mod = _load_module(
            "lark_meetings_sync",
            "plugins/rawmemory-connector-lark-meetings/scripts/sync.py",
        )

    def test_manifest_v2_contract_and_fail_closed_privacy(self) -> None:
        manifest = json.loads((PLUGIN_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["id"], "rawmemory-connector-lark-meetings")
        self.assertEqual(manifest["source_namespace"], "meetings.lark")
        self.assertEqual(manifest["default_privacy"], "local_only")
        self.assertEqual(manifest["consumption_mode"], "narrative")
        self.assertGreaterEqual(manifest["max_body_chars"], 32768)
        self.assertGreaterEqual(manifest["rate_cap_per_sync"], 100)

    def test_build_meeting_events_normalized_anchors_and_privacy_override(self) -> None:
        fixture = json.loads(
            (PLUGIN_DIR / "fixtures" / "lark_meetings_sample.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.json"
            with mock.patch.dict(
                os.environ,
                {"RAW_MEMORY_DATA_DIR": td, "RAW_MEMORY_PLUGIN_CONFIG": str(cfg)},
                clear=False,
            ):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime(
                    "rawmemory-connector-lark-meetings", "meetings.lark", "local_only"
                )
                events = self.mod.build_meeting_events(rt, fixture["meetings"])
                self.assertEqual(len(events), 2)

                ev0 = events[0]
                self.assertEqual(ev0["source"], "meetings.lark")
                self.assertEqual(ev0["kind"], "meeting_record")
                self.assertEqual(ev0["privacy"]["tier"], "local_only")
                self.assertEqual(ev0["provenance"]["source_id"], "lark:meeting:mtg_demo_20261220_01")
                self.assertRegex(ev0["provenance"]["content_hash"], r"^[0-9a-f]{16}$")

                ctx = ev0["context"]
                self.assertEqual(ctx["meeting_id"], "mtg_demo_20261220_01")
                self.assertEqual(ctx["calendar_event_id"], "cal_evt_demo_sprint42")
                self.assertEqual(ctx["participant_names"], ["Alex Chen", "Sam Rivera", "Jordan Lin"])
                self.assertEqual(ctx["participant_ids"], ["ou_demo_alex", "ou_demo_sam", "ou_demo_jordan"])
                self.assertEqual(len(ctx["participants"]), 3)
                self.assertIn("doxcn_demo_note_001", ctx["doc_tokens"])
                self.assertIn("doxcn_demo_rfc_042", ctx["doc_tokens"])
                self.assertEqual(ctx["transcript_speakers"], ["Alex Chen", "Sam Rivera", "Jordan Lin"])
                self.assertEqual(len(ctx["todos"]), 2)
                self.assertEqual(len(ctx["chapters"]), 2)

                self.assertIn("meeting:mtg_demo_20261220_01", ev0["anchors"])
                self.assertIn("calendar_event:cal_evt_demo_sprint42", ev0["anchors"])
                self.assertIn("doc:lark:doxcn_demo_rfc_042", ev0["anchors"])
                self.assertNotIn("doc:doxcn_demo_rfc_042", ev0["anchors"])
                self.assertIn("minute:obcn_demo_min_001", ev0["anchors"])

            # Explicit user override respected cleanly
            with mock.patch.dict(
                os.environ,
                {
                    "RAW_MEMORY_DATA_DIR": td,
                    "RAW_MEMORY_PLUGIN_CONFIG": str(cfg),
                    "RAW_MEMORY_PLUGIN_PRIVACY": "shareable",
                },
                clear=False,
            ):
                rt_share = self.sdk.PluginRuntime(
                    "rawmemory-connector-lark-meetings", "meetings.lark", "local_only"
                )
                evs_share = self.mod.build_meeting_events(rt_share, fixture["meetings"])
                self.assertTrue(all(e["privacy"]["tier"] == "shareable" for e in evs_share))

    def test_three_pass_idempotency_and_in_place_update(self) -> None:
        fixture = json.loads(
            (PLUGIN_DIR / "fixtures" / "lark_meetings_sample.json").read_text(encoding="utf-8")
        )
        sandbox = self.verifier._StandaloneSandboxServer()
        sandbox.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {
                    "RAW_MEMORY_WORKBENCH_URL": sandbox.base_url,
                    "RAW_MEMORY_DATA_DIR": td,
                    "RAW_MEMORY_PLUGIN_CONFIG": str(Path(td) / "config.json"),
                }
                with mock.patch.dict(os.environ, env, clear=False):
                    os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                    rt = self.sdk.PluginRuntime(
                        "rawmemory-connector-lark-meetings", "meetings.lark", "local_only"
                    )
                    # Pass 1: initial create
                    ev_p1 = self.mod.build_meeting_events(rt, fixture["meetings"])
                    r1 = rt.post_events(ev_p1)
                    self.assertEqual((r1["created"], r1["updated"], r1["existing"]), (2, 0, 0))

                    # Pass 2: unchanged -> 0 created, 0 updated
                    ev_p2 = self.mod.build_meeting_events(rt, fixture["meetings"])
                    r2 = rt.post_events(ev_p2)
                    self.assertEqual((r2["created"], r2["updated"], r2["existing"]), (0, 0, 2))

                    # Pass 3: edited summary, new participant & new doc token -> same source_id, 1 updated
                    edited = json.loads(json.dumps(fixture["meetings"]))
                    edited[0]["summary"] += " Added explicit privacy redaction audit."
                    edited[0]["participants"].append({"name": "Taylor Wu", "open_id": "ou_demo_taylor"})
                    edited[0]["shared_doc_tokens"].append("doxcn_demo_audit_099")
                    ev_p3 = self.mod.build_meeting_events(rt, edited)
                    self.assertEqual(
                        ev_p1[0]["provenance"]["source_id"],
                        ev_p3[0]["provenance"]["source_id"],
                    )
                    self.assertNotEqual(
                        ev_p1[0]["provenance"]["content_hash"],
                        ev_p3[0]["provenance"]["content_hash"],
                    )
                    r3 = rt.post_events(ev_p3)
                    self.assertEqual((r3["created"], r3["updated"], r3["existing"]), (0, 1, 1))
        finally:
            sandbox.stop()

    def test_graceful_not_configured_when_cli_or_user_auth_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base_env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": td,
                "RAW_MEMORY_DATA_DIR": str(Path(td) / "hub"),
                "RAW_MEMORY_PLUGIN_DIR": str(PLUGIN_DIR),
                "RAW_MEMORY_PLUGIN_CONFIG": str(Path(td) / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(Path(td) / "state"),
                "RAW_MEMORY_WORKBENCH_URL": "http://127.0.0.1:8765",
            }
            # 1. Missing CLI binary (empty PATH) -> status=not_configured, rc=0
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "scripts" / "sync.py")],
                cwd=str(PLUGIN_DIR),
                env={**base_env, "PATH": ""},
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout.strip())
            self.assertEqual(out["status"], "not_configured")
            self.assertEqual(out["auth_state"], "cli_missing")

            # 2. Bot-only / missing user auth -> status=not_configured, rc=0
            with mock.patch.object(self.mod.shutil, "which", return_value="/usr/local/bin/lark-cli"), \
                 mock.patch.object(
                     self.mod,
                     "_run_lark_cli",
                     return_value=(
                         0,
                         json.dumps(
                             {
                                 "identity": "bot",
                                 "identities": {
                                     "bot": {"status": "ready", "available": True},
                                     "user": {"status": "missing", "available": False},
                                 },
                             }
                         ),
                         "",
                     ),
                 ):
                ok, reason = self.mod._check_lark_user_auth()
                self.assertFalse(ok)
                self.assertEqual(reason, "user_auth_missing")

    def test_mocked_live_pipeline_handles_normal_unified_minutes_and_partial_errors(self) -> None:
        def fake_cli(args, *, timeout_s=20.0, cwd=None):
            cmd = list(args)
            if cmd[:2] == ["vc", "+search"]:
                if "--page-token" in cmd:
                    return 0, json.dumps({"data": {"items": [], "has_more": False}}), ""
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {
                                        "meeting_id": "m_live_1",
                                        "topic": "Live Sync Demo",
                                        "start_time": "2026-12-22T03:00:00Z",
                                        "end_time": "2026-12-22T03:30:00Z",
                                    }
                                ],
                                "has_more": False,
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["vc", "+detail"]:
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {
                                        "meeting_id": "m_live_1",
                                        "meeting_no": "123456789",
                                        "note_id": "n_live_1",
                                        "minute_token": "obcn_live_1",
                                    }
                                ]
                            }
                        }
                    ),
                    "",
                )
            if cmd[:3] == ["vc", "meeting", "get"]:
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "meeting": {
                                    "meeting_id": "m_live_1",
                                    "calendar_event_id": "cal_live_1",
                                    "participants": [
                                        {"user_name": "Alex Chen", "open_id": "ou_1", "is_host": True},
                                        {"user_name": "Sam Rivera", "open_id": "ou_2"},
                                    ],
                                }
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["minutes", "+detail"]:
                assert cwd is not None
                out_file = Path(cwd) / "minutes_out" / "obcn_live_1" / "transcript.txt"
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(
                    "Alex Chen 00:00:01.000\nWe will ship the correlator on Friday.\n",
                    encoding="utf-8",
                )
                return (
                    0,
                    json.dumps(
                        {
                            "minutes": [
                                {
                                    "minute_token": "obcn_live_1",
                                    "title": "Live Sync Demo",
                                    "note_id": "n_live_1",
                                    "artifacts": {
                                        "summary": "Correlator ships Friday.",
                                        "todos": [{"content": "Ship correlator", "owner": "Alex Chen"}],
                                        "chapters": [{"title": "Schedule", "summary": "Friday target"}],
                                        "keywords": ["correlator"],
                                        "transcript_file": "minutes_out/obcn_live_1/transcript.txt",
                                    },
                                }
                            ]
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["note", "+detail"]:
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "note_id": "n_live_1",
                                "note_display_type": "unified",
                                "note_doc_token": "doxcn_live_note_1",
                                "shared_doc_tokens": ["doxcn_live_shared_1"],
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["docs", "+fetch"]:
                # Simulate graceful partial permission error on docs fetch
                return (
                    1,
                    "",
                    json.dumps({"ok": False, "error": {"type": "permission", "message": "permission deny"}}),
                )
            return 1, "", "unexpected command"

        notes = []
        with mock.patch.object(self.mod, "_run_lark_cli", side_effect=fake_cli):
            records, auth_req = self.mod._fetch_live_meetings(
                days_back=7,
                max_meetings=10,
                include_participants=True,
                include_notes=True,
                include_minutes=True,
                include_transcript=True,
                notes=notes,
            )
        self.assertFalse(auth_req)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["calendar_event_id"], "cal_live_1")
        self.assertEqual(rec["summary"], "Correlator ships Friday.")
        self.assertIn("We will ship the correlator on Friday.", rec["transcript"])
        self.assertIn("docs_fetch_skipped(permission_denied)", notes)

    def test_timeout_degrades_gracefully(self) -> None:
        notes = []
        with mock.patch.object(self.mod, "_run_lark_cli", return_value=(124, "", "command timed out")):
            records, auth_req = self.mod._fetch_live_meetings(
                days_back=7,
                max_meetings=5,
                include_participants=True,
                include_notes=True,
                include_minutes=True,
                include_transcript=True,
                notes=notes,
            )
        self.assertFalse(auth_req)
        self.assertEqual(records, [])
        self.assertIn("vc_search_skipped(timeout)", notes)

    def test_docs_fetch_nested_document_vc_schema_and_unified_transcript_paths(self) -> None:
        def fake_cli(args, *, timeout_s=20.0, cwd=None):
            cmd = list(args)
            if cmd[:2] == ["vc", "+search"]:
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {
                                        "meeting_id": "m_norm",
                                        "topic": "Normal Note Meeting",
                                        "start_time": "2026-12-22T02:00:00Z",
                                        "end_time": "2026-12-22T02:30:00Z",
                                    },
                                    {
                                        "meeting_id": "m_uni",
                                        "topic": "Unified Note Meeting",
                                        "start_time": "2026-12-22T04:00:00Z",
                                        "end_time": "2026-12-22T04:30:00Z",
                                    },
                                ],
                                "has_more": False,
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["vc", "+detail"]:
                return 0, json.dumps({"data": {"items": []}}), ""
            if cmd[:3] == ["vc", "meeting", "get"]:
                params = json.loads(cmd[cmd.index("--params") + 1])
                mid = params["meeting_id"]
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "meeting": {
                                    "meeting_id": mid,
                                    "note_id": f"note_{mid}",
                                    "participants": [
                                        {
                                            "user_name": "Alex Chen",
                                            "open_id": "ou_1",
                                            "is_host": True,
                                            "first_join_time": "1797904800",
                                            "final_leave_time": "1797906600",
                                        },
                                        {
                                            "user_name": "Sam Rivera",
                                            "open_id": "ou_2",
                                            "is_cohost": True,
                                            "first_join_time": "1797904860",
                                            "final_leave_time": "1797906500",
                                        },
                                    ],
                                }
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["vc", "+recording"]:
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "items": [
                                    {
                                        "meeting_id": "m_norm",
                                        "minute_token": "obcn_rec_1",
                                        "recording_url": "https://example.feishu.invalid/minutes/obcn_rec_1",
                                    }
                                ]
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["minutes", "+detail"]:
                return 0, json.dumps({"minutes": []}), ""
            if cmd[:2] == ["note", "+detail"]:
                nid = cmd[cmd.index("--note-id") + 1]
                if nid == "note_m_norm":
                    return (
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "note_id": nid,
                                    "note_display_type": "normal",
                                    "note_doc_token": "doxcn_main_norm",
                                    "verbatim_doc_token": "doxcn_verb_norm",
                                }
                            }
                        ),
                        "",
                    )
                return (
                    0,
                    json.dumps(
                        {
                            "data": {
                                "note_id": nid,
                                "note_display_type": "unified",
                                "note_doc_token": "doxcn_main_uni",
                            }
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["docs", "+fetch"]:
                self.assertIn("--format", cmd)
                tok = cmd[cmd.index("--doc") + 1]
                content = (
                    "Alex Chen 00:00:05.000\nNormal verbatim dialogue text."
                    if tok == "doxcn_verb_norm"
                    else f"# AI Summary for {tok}\nConfirmed milestone."
                )
                return (
                    0,
                    json.dumps(
                        {
                            "ok": True,
                            "identity": "user",
                            "data": {
                                "document": {
                                    "document_id": tok,
                                    "title": f"Title {tok}",
                                    "content": content,
                                }
                            },
                        }
                    ),
                    "",
                )
            if cmd[:2] == ["note", "+transcript"]:
                assert cwd is not None
                out_rel = cmd[cmd.index("--output") + 1]
                target = Path(cwd) / out_rel
                self.assertTrue(target.parent.is_dir())
                target.write_text(
                    "Sam Rivera 00:00:10.000\nUnified transcript line.",
                    encoding="utf-8",
                )
                return 0, json.dumps({"ok": True, "data": {"output": out_rel}}), ""
            return 1, "", f"unexpected: {cmd}"

        notes = []
        with mock.patch.object(self.mod, "_run_lark_cli", side_effect=fake_cli):
            records, auth_req = self.mod._fetch_live_meetings(
                days_back=7,
                max_meetings=10,
                include_participants=True,
                include_notes=True,
                include_minutes=True,
                include_transcript=True,
                notes=notes,
            )
        self.assertFalse(auth_req)
        self.assertEqual(notes, [])
        self.assertEqual(len(records), 2)

        by_id = {r["meeting_id"]: r for r in records}
        norm = by_id["m_norm"]
        self.assertEqual(norm["note_id"], "note_m_norm")
        self.assertEqual(norm["minute_url"], "https://example.feishu.invalid/minutes/obcn_rec_1")
        self.assertIn("Confirmed milestone.", norm["note_markdown"])
        self.assertEqual(norm["transcript_source"], "note_verbatim")
        self.assertIn("Normal verbatim dialogue text.", norm["transcript"])

        uni = by_id["m_uni"]
        self.assertEqual(uni["transcript_source"], "note_unified")
        self.assertIn("Unified transcript line.", uni["transcript"])

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(
                os.environ,
                {"RAW_MEMORY_DATA_DIR": td, "RAW_MEMORY_PLUGIN_CONFIG": str(Path(td) / "cfg.json")},
                clear=False,
            ):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime(
                    "rawmemory-connector-lark-meetings", "meetings.lark", "local_only"
                )
                evs = self.mod.build_meeting_events(rt, records)
                p_list = evs[0]["context"]["participants"]
                self.assertEqual(p_list[0]["role"], "host")
                self.assertEqual(p_list[0]["join_time_ms"], 1797904800000)
                self.assertEqual(p_list[0]["leave_time_ms"], 1797906600000)
                self.assertEqual(p_list[1]["role"], "cohost")

    def test_read_contained_text_blocks_traversal_symlinks_and_bounds_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "sandbox"
            outside = Path(td) / "outside"
            base.mkdir()
            outside.mkdir()
            secret = outside / "secret.txt"
            secret.write_text("TOP SECRET", encoding="utf-8")

            good = base / "sub" / "ok.txt"
            good.parent.mkdir()
            good.write_text("0123456789ABCDEF", encoding="utf-8")

            leaf_link = base / "leaf_link.txt"
            leaf_link.symlink_to(secret)
            dir_link = base / "linked_dir"
            dir_link.symlink_to(outside, target_is_directory=True)

            # Bounded read inside base succeeds
            self.assertEqual(self.mod._read_contained_text(base, "sub/ok.txt", max_bytes=10), "0123456789")
            # Traversal, external absolute path, leaf symlink, intermediate dir symlink all rejected
            self.assertEqual(self.mod._read_contained_text(base, "../outside/secret.txt"), "")
            self.assertEqual(self.mod._read_contained_text(base, str(secret)), "")
            self.assertEqual(self.mod._read_contained_text(base, "leaf_link.txt"), "")
            self.assertEqual(self.mod._read_contained_text(base, "linked_dir/secret.txt"), "")

    def test_opaque_open_ids_never_pollute_participant_names_or_actor(self) -> None:
        """Real `vc.meeting.get` payloads return only `ou_*` / `on_*` IDs without human names."""
        raw_meeting = {
            "meeting_id": "mtg_real_schema_1",
            "topic": "Real Schema VC Sync",
            "start_time": "2026-12-23T02:00:00Z",
            "end_time": "2026-12-23T02:30:00Z",
            "host_user": {"id": "ou_1122334455667788", "user_type": 1},
            "participants": [
                {
                    "id": "ou_1122334455667788",
                    "is_host": True,
                    "first_join_time": "1797991200",
                    "final_leave_time": "1797993000",
                },
                {
                    "id": "on_aabbccddeeff0011",
                    "is_cohost": True,
                    "first_join_time": "1797991260",
                    "final_leave_time": "1797992900",
                },
                {
                    "id": "0123456789abcdef0123",
                    "user_type": 1,
                },
            ],
            "transcript": "Alex Chen 00:00:04.000\nLet us confirm the v2 release gate.\nSam Rivera 00:00:12.000\nSounds good.",
        }
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(
                os.environ,
                {"RAW_MEMORY_DATA_DIR": td, "RAW_MEMORY_PLUGIN_CONFIG": str(Path(td) / "cfg.json")},
                clear=False,
            ):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime(
                    "rawmemory-connector-lark-meetings", "meetings.lark", "local_only"
                )
                ev = self.mod.build_meeting_events(rt, [raw_meeting])[0]
                ctx = ev["context"]
                # Opaque IDs stay in participant_ids / participants[].id, NEVER participant_names or actor
                self.assertEqual(ctx["participant_names"], [])
                self.assertEqual(
                    ctx["participant_ids"],
                    ["ou_1122334455667788", "on_aabbccddeeff0011", "0123456789abcdef0123"],
                )
                self.assertTrue(all("name" not in p for p in ctx["participants"]))
                self.assertEqual(ctx["transcript_speakers"], ["Alex Chen", "Sam Rivera"])
                self.assertEqual(ev["actor"], "Alex Chen")
                self.assertNotIn("ou_1122334455667788", ev["content"]["text"])
                self.assertNotIn("on_aabbccddeeff0011", ev["content"]["text"])

                # Without transcript either, actor falls back to "participants", never an opaque ID
                no_tr = dict(raw_meeting, meeting_id="mtg_real_schema_2", transcript="")
                ev2 = self.mod.build_meeting_events(rt, [no_tr])[0]
                self.assertEqual(ev2["actor"], "participants")
                self.assertEqual(ev2["context"]["participant_names"], [])

        # Contact lookup resolves readable names while still filtering cross-tenant open_id fallbacks
        recs = [json.loads(json.dumps(raw_meeting))]
        with mock.patch.object(
            self.mod,
            "_run_lark_cli",
            return_value=(
                0,
                json.dumps(
                    {
                        "data": {
                            "users": [
                                {"open_id": "ou_1122334455667788", "localized_name": "Alex Chen"},
                                {"open_id": "ou_cross_tenant_9999", "localized_name": "ou_cross_tenant_9999"},
                            ]
                        }
                    }
                ),
                "",
            ),
        ):
            self.mod._resolve_open_id_names(recs)
        self.assertEqual(recs[0]["host_user"].get("localized_name"), "Alex Chen")
        self.assertEqual(recs[0]["participants"][0].get("localized_name"), "Alex Chen")
        self.assertIsNone(recs[0]["participants"][1].get("localized_name"))

    def test_parse_cli_json_and_error_classifier_survive_proxy_warning_prefix(self) -> None:
        noisy_stderr = (
            "[lark-cli] [WARN] proxy detected (HTTPS_PROXY=http://127.0.0.1:7890); set LARK_CLI_NO_PROXY_WARN=1\n"
            '{"ok":false,"error":{"type":"authentication","message":"need_user_authorization"}}'
        )
        parsed = self.mod._parse_cli_json(noisy_stderr)
        self.assertIsInstance(parsed, dict)
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error"]["type"], "authentication")
        self.assertEqual(self.mod._classify_cli_error(1, "", noisy_stderr), "auth_required")

        noisy_stdout = (
            "[lark-cli] [WARN] proxy detected\n"
            '{"ok":true,"data":{"items":[{"meeting_id":"m1"}]}}\n'
            "[lark-cli] [INFO] done\n"
        )
        parsed_ok = self.mod._parse_cli_json(noisy_stdout)
        self.assertEqual(parsed_ok["data"]["items"][0]["meeting_id"], "m1")

        # Verify _run_lark_cli injects LARK_CLI_NO_PROXY_WARN=1
        captured_env = {}

        def _fake_run(cmd, **kwargs):
            captured_env.update(kwargs.get("env") or {})
            return subprocess.CompletedProcess(cmd, 0, b'{"ok":true}', b"")

        with mock.patch.object(self.mod.subprocess, "run", side_effect=_fake_run):
            rc, out, _ = self.mod._run_lark_cli(["auth", "status", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured_env.get("LARK_CLI_NO_PROXY_WARN"), "1")
        self.assertEqual(captured_env.get("LARKSUITE_CLI_NO_UPDATE_NOTIFIER"), "1")


if __name__ == "__main__":
    unittest.main()
