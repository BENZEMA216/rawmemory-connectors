"""Regression tests for publish-evidence gating, read-vs-edit separation, and cloud doc reopen tracking."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPublishEvidenceAndReadVsEdit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.notes = _load_module("notes_reg", "plugins/rawmemory-connector-obsidian/scripts/sync.py")
        cls.fs = _load_module("fs_sync_reg", "plugins/rawmemory-connector-filesystem/scripts/sync.py")
        cls.lark = _load_module("lark_sync_reg", "plugins/rawmemory-connector-lark-docs/scripts/sync.py")

    def test_downloads_vendor_final_pdf_is_downloaded_not_published(self) -> None:
        hint, strength, stage = self.fs.classify_artifact_signal(
            "Downloads/vendor-final.pdf",
            "workspace",
            ".pdf",
            {},
            [],
            "[PDF · 12.0 KB] Downloads/vendor-final.pdf",
        )
        self.assertEqual(stage, "downloaded")
        self.assertEqual(strength, "passive")
        self.assertEqual(hint, "low")

    def test_drafts_budget_final_md_is_draft_not_published(self) -> None:
        hint, strength, stage = self.fs.classify_artifact_signal(
            "drafts/budget-final.md",
            "workspace",
            ".md",
            {},
            [],
            "Working notes for Q4 budget reconciliation.",
        )
        self.assertEqual(stage, "draft")
        self.assertEqual(strength, "authored")
        self.assertEqual(hint, "low")

    def test_plain_final_filename_without_publish_evidence_is_edited(self) -> None:
        hint, strength, stage = self.fs.classify_artifact_signal(
            "notes/budget-final.md",
            "workspace",
            ".md",
            {},
            [],
            "Internal budget calculation notes.",
        )
        self.assertEqual(stage, "edited")
        self.assertEqual(strength, "authored")
        self.assertEqual(hint, "normal")

    def test_actual_publish_evidence_marks_published(self) -> None:
        cases = [
            ("published/q4-launch.md", {"stage": "published"}),
            ("notes/v2-notes.md", {"published_at": "2026-01-01T01:00:00Z"}),
            ("notes/q4-launch.md", {"published": "true"}),
            ("notes/q4-launch.md", {"status": "published"}),
            ("notes/q4-launch.md", {"published_url": "https://example.com/posts/q4"}),
        ]
        for rel, fm in cases:
            with self.subTest(rel=rel, fm=fm):
                hint, strength, stage = self.fs.classify_artifact_signal(
                    rel, "workspace", ".md", fm, [], "Release announcement body."
                )
                self.assertEqual(stage, "published")
                self.assertEqual(strength, "published")
                self.assertEqual(hint, "high")

    def test_publication_needs_positive_unambiguous_evidence(self) -> None:
        for meta in ({}, {"status": "final"}, {"canonical_url": "https://example.invalid"},
                     {"draft": "1", "published": True}, {"published": False, "status": "published"},
                     {"published_at": "later"}, {"published_url": "missing"}, {"publish": True},
                     {"signal_strength": "published"}, {"status": "draft", "stage": "published"}):
            for rel in ("releases/final.md", "published/approved.md", "articles/draft.md"):
                for result in (
                    self.fs.classify_artifact_signal(rel, "project", ".md", meta, [], "draft"),
                    self.notes.classify_note_signal_detail(meta, rel, "draft", [], []),
                ):
                    self.assertNotIn("published", result, (meta, rel))
        for channels in (["wiki_node"], ["wiki_node", "edited"], ["commented"], ["edited"]):
            result = self.lark.classify_lark_doc_signal(
                {"title": "Official Release", "channels": channels}, "Internal doc"
            )
            self.assertNotIn("published", result)
        for rel in ("docs/quarterly-report.pdf", "slides/paper.pdf"):
            self.assertEqual(self.fs.classify_artifact_signal(rel, "project", ".pdf", {}, [], ""),
                             ("low", "passive", "viewed"))
        self.assertEqual(self.fs.classify_artifact_signal("exports/spec.pdf", "p", ".pdf", {}, [], "")[1:],
                         ("authored", "exported"))

    def test_draft_inside_blog_remains_draft(self) -> None:
        _hint, _strength, stage = self.fs.classify_artifact_signal(
            "blog/drafts/launch-final.md",
            "workspace",
            ".md",
            {},
            [],
            "Early outline for launch post.",
        )
        self.assertEqual(stage, "draft")

    def test_viewed_local_file_is_passive_not_authored(self) -> None:
        hint, strength, stage = self.fs.classify_artifact_signal(
            "notes/rfc-reference.md",
            "workspace",
            ".md",
            {"stage": "viewed"},
            [],
            "Reference RFC read for background.",
        )
        self.assertEqual(stage, "viewed")
        self.assertEqual(strength, "passive")
        self.assertEqual(hint, "low")

    def test_lark_opened_only_doc_is_reading_not_editing(self) -> None:
        rec = {
            "channels": {"opened"},
            "title": "Architecture RFC Final",
            "space_name": "",
            "edit_ms": 1700000000000,
            "open_ms": 1700001000000,
        }
        hint, strength, stage = self.lark.classify_lark_doc_signal(rec, "Long content " * 80)
        self.assertEqual(stage, "viewed")
        self.assertEqual(strength, "passive")
        self.assertEqual(hint, "low")

    def test_lark_draft_final_title_not_published(self) -> None:
        rec = {
            "channels": {"edited"},
            "title": "Draft budget-final",
            "space_name": "",
        }
        _hint, strength, stage = self.lark.classify_lark_doc_signal(rec, "Draft numbers")
        self.assertEqual(stage, "draft")
        self.assertEqual(strength, "authored")

    def test_reopened_cloud_doc_advances_open_time_and_stays_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "sync_edited_docs": False,
                        "sync_commented_docs": False,
                        "sync_opened_docs": True,
                        "sync_wiki_spaces": False,
                        "fetch_doc_body": False,
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "RAW_MEMORY_DATA_DIR": str(root / "hub"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(root / "state"),
            }
            edit_ts = 1700000000000
            open_ts_1 = 1700001000000
            open_ts_2 = 1700005000000
            posted_batches = []

            def _fake_post(_self, events, chunk_size=40, timeout_s=15.0):
                posted_batches.append(list(events))
                return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

            def _run_once(current_open_ts: int) -> None:
                item = {
                    "obj_token": "doccnSynthReopen01",
                    "obj_type": "docx",
                    "title": "Vendor Review Spec",
                    "url": "https://example.feishu.cn/docx/doccnSynthReopen01",
                    "edit_time": edit_ts,
                    "open_time": current_open_ts,
                    "snippet": "Read-only review notes.",
                }
                with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(self.lark.shutil, "which", return_value="/usr/bin/lark-cli"), \
                    mock.patch.object(self.lark, "_check_user_auth_status", return_value=(True, None)), \
                    mock.patch.object(self.lark, "_run_drive_search", return_value=([item], None)), \
                    mock.patch.object(self.lark.PluginRuntime, "post_events", _fake_post):
                    with redirect_stdout(io.StringIO()):
                        rc = self.lark.main()
                    self.assertEqual(rc, 0)

            # Sync 1: initial open
            _run_once(open_ts_1)
            self.assertEqual(len(posted_batches[-1]), 1)
            ev1 = posted_batches[-1][0]
            self.assertEqual(ev1["context"]["open_time_ms"], open_ts_1)
            self.assertEqual(ev1["context"]["edit_time_ms"], edit_ts)
            self.assertEqual(ev1["context"]["artifact_stage"], "viewed")
            self.assertEqual(ev1["context"]["signal_strength"], "passive")
            self.assertEqual(ev1["privacy"]["tier"], "local_only")
            h1 = ev1["provenance"]["content_hash"]
            sid1 = ev1.get("source_id") or (ev1.get("provenance") or {}).get("source_id")
            t1 = ev1.get("t_start") or (ev1.get("time") or {}).get("start_ms")
            self.assertEqual(t1, open_ts_1)

            # Sync 2: unchanged -> idempotent (0 events)
            _run_once(open_ts_1)
            self.assertEqual(len(posted_batches[-1]), 0)

            # Sync 3: re-opened with unchanged edit_time -> advances observed open time
            _run_once(open_ts_2)
            self.assertEqual(len(posted_batches[-1]), 1)
            ev2 = posted_batches[-1][0]
            self.assertEqual(ev2["context"]["open_time_ms"], open_ts_2)
            self.assertEqual(ev2["context"]["edit_time_ms"], edit_ts)
            self.assertEqual(ev2["context"]["artifact_stage"], "viewed")
            self.assertEqual(ev2["context"]["signal_strength"], "passive")
            self.assertEqual(ev2["privacy"]["tier"], "local_only")
            h2 = ev2["provenance"]["content_hash"]
            sid2 = ev2.get("source_id") or (ev2.get("provenance") or {}).get("source_id")
            t2 = ev2.get("t_start") or (ev2.get("time") or {}).get("start_ms")
            self.assertEqual(sid1, sid2)
            self.assertEqual(t2, open_ts_2)
            self.assertNotEqual(h1, h2)

            # Sync 4: unchanged after re-open -> idempotent (0 events)
            _run_once(open_ts_2)
            self.assertEqual(len(posted_batches[-1]), 0)


if __name__ == "__main__":
    unittest.main()
