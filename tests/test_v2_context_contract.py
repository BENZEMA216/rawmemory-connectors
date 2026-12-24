"""Unit & 3-pass sandbox tests for the v2 Context Contract SDK and flagship connectors."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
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


class TestV2SdkContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk = _load_module("rm_plugin_sdk_v2", "sdk/rm_plugin_sdk.py")
        cls.verifier = _load_module("verify_and_pack_v2", "scripts/verify_and_pack.py")

    def test_receipt_requires_consistent_integer_totals(self) -> None:
        ack = self.sdk.fully_acknowledged
        self.assertTrue(ack({"created": 1, "existing": 1, "updated": 2, "deleted_skipped": 1}, 5))
        for bad in ({"submitted": 1}, {"created": True}, {"created": 2, "updated": -1},
                    {"created": 1, "submitted": 0}, {"updated": 1, "error": "fixture"},
                    {"created": 1, "rejected": 1}, {"existing": 1, "ok": False},
                    {"updated": 1, "status": "degraded"}, {"existing": 1, "status": ["ok"]},
                    {"existing": 1, "errors": ["fixture"]}, {"created": 1, "spooled": 1}):
            self.assertFalse(ack(bad, 1), bad)

    def test_checkpoint_config_and_atomic_replacement_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"RAW_MEMORY_DATA_DIR": tmp}, clear=True
        ):
            rt = self.sdk.PluginRuntime("example", "dev.example", "local_only")
            rt.save_checkpoint({"cursor": 1})
            path = rt.checkpoint_path
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with mock.patch.object(self.sdk.os, "replace", side_effect=OSError("full")):
                with self.assertRaises(OSError):
                    rt.save_checkpoint({"cursor": 2})
            self.assertEqual(rt.load_checkpoint(), {"cursor": 1})
            self.assertFalse(list(path.parent.glob("*.tmp")))
            for file, read in [(path, rt.load_checkpoint), (rt.config_path, lambda: rt.load_config({}))]:
                file.write_bytes(b"{invalid")
                for _ in range(2):
                    with self.assertRaises(RuntimeError):
                        read()
                copies = list(file.parent.glob(file.name + ".corrupt-*"))
                self.assertEqual(len(copies), 1)
                self.assertEqual(copies[0].read_bytes(), file.read_bytes())
                self.assertEqual(copies[0].stat().st_mode & 0o777, 0o600)
                original = file.with_suffix(".original")
                file.rename(original)
                file.symlink_to(original)
                with self.assertRaises(RuntimeError):
                    read()
                if file == path:
                    with self.assertRaises(RuntimeError):
                        rt.save_checkpoint({"cursor": 3})
                self.assertEqual(original.read_bytes(), b"{invalid")

    def test_compute_content_hash_deterministic_and_sensitive(self) -> None:
        h1 = self.sdk.compute_content_hash("Title", "Body text", 1700000000000, 1700003600000, extra={"b": 2, "a": 1})
        h2 = self.sdk.compute_content_hash("Title", "Body text", 1700000000000, 1700003600000, extra={"a": 1, "b": 2})
        self.assertEqual(len(h1), 16)
        self.assertEqual(h1, h2)
        self.assertRegex(h1, r"^[0-9a-f]{16}$")

        h_body = self.sdk.compute_content_hash("Title", "Edited body", 1700000000000, 1700003600000, extra={"a": 1, "b": 2})
        h_time = self.sdk.compute_content_hash("Title", "Body text", 1700000000000, 1700007200000, extra={"a": 1, "b": 2})
        h_extra = self.sdk.compute_content_hash("Title", "Body text", 1700000000000, 1700003600000, extra={"a": 1, "b": 3})
        self.assertNotEqual(h1, h_body)
        self.assertNotEqual(h1, h_time)
        self.assertNotEqual(h1, h_extra)

    def test_is_low_signal_empty_filters_blank_and_templates(self) -> None:
        # Blank / template-only / placeholders -> True
        self.assertTrue(self.sdk.is_low_signal_empty("", ""))
        self.assertTrue(self.sdk.is_low_signal_empty("Untitled", ""))
        self.assertTrue(self.sdk.is_low_signal_empty("Untitled 1", "# Untitled 1\n"))
        self.assertTrue(
            self.sdk.is_low_signal_empty(
                "Daily Template",
                "# {{date}}\n\n## Tasks\n- [ ] \n\n## Notes\n<% tp.file.cursor() %>\n---\n",
            )
        )
        self.assertTrue(self.sdk.is_low_signal_empty("Draft", "TODO"))
        self.assertTrue(self.sdk.is_low_signal_empty("2026-12-10", "TBD..."))
        self.assertTrue(self.sdk.is_low_signal_empty("Project", "Project"))

        # Substantive English & CJK notes -> False
        self.assertFalse(self.sdk.is_low_signal_empty("DNS Fix", "Flush cache via dscacheutil -flushcache"))
        self.assertFalse(self.sdk.is_low_signal_empty("备忘录", "周五前完成发布校验并同步文档"))
        self.assertFalse(
            self.sdk.is_low_signal_empty(
                "Checklist",
                "# Checklist\n\n- [ ] Verify 3-pass content_hash update contract\n",
            )
        )

    def test_make_event_and_build_event_emit_v2_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {
                "RAW_MEMORY_DATA_DIR": td,
                "RAW_MEMORY_PLUGIN_CONFIG": str(Path(td) / "config.json"),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime("rawmemory-connector-test", "docs.test", "shareable")
                ev = rt.build_event(
                    kind="note",
                    t_start=1700000000000,
                    t_end=1700003600000,
                    source_id="test:1",
                    title="Architecture Spec",
                    text="Detailed architecture notes for v2 context contract.",
                    valid_until=1700010800000,
                    signal_hint="high",
                    project_hint="raw-memory",
                )
                self.assertEqual(ev["provenance"]["content_hash"], self.sdk.compute_content_hash(
                    "Architecture Spec",
                    "Detailed architecture notes for v2 context contract.",
                    1700000000000,
                    1700003600000,
                ))
                self.assertEqual(ev["valid_until"], 1700010800000)
                self.assertEqual(ev["context"]["valid_until"], 1700010800000)
                self.assertEqual(ev["signal_hint"], "high")
                self.assertEqual(ev["context"]["signal_hint"], "high")
                self.assertEqual(ev["project_hint"], "raw-memory")
                self.assertEqual(ev["project"], "raw-memory")
                self.assertEqual(ev["privacy"]["tier"], "shareable")

                with self.assertRaises(ValueError):
                    rt.make_event(
                        kind="note",
                        t_start=1700000000000,
                        source_id="test:2",
                        title="Bad",
                        text="Invalid signal hint check",
                        signal_hint="urgent",
                    )

    def test_privacy_override_env_and_config_respect_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"

            # 1. Fail-closed when default_privacy == local_only and no explicit override exists
            with mock.patch.dict(os.environ, {"RAW_MEMORY_DATA_DIR": td, "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path)}, clear=False):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime("p-local", "im.test", "local_only")
                ev = rt.make_event(
                    kind="msg",
                    t_start=1700000000000,
                    source_id="m:1",
                    title="Hello",
                    text="Must stay local_only without explicit override",
                    privacy_tier="shareable",
                )
                self.assertEqual(ev["privacy"]["tier"], "local_only")

            # 2. Config default_privacy_override respected
            cfg_path.write_text(json.dumps({"default_privacy_override": "redacted"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"RAW_MEMORY_DATA_DIR": td, "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path)}, clear=False):
                os.environ.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)
                rt = self.sdk.PluginRuntime("p-local", "im.test", "local_only")
                rt.load_config({})
                ev = rt.make_event(
                    kind="msg",
                    t_start=1700000000000,
                    source_id="m:2",
                    title="Hello",
                    text="Honors user config override",
                    privacy_tier="local_only",
                )
                self.assertEqual(ev["privacy"]["tier"], "redacted")

            # 3. RAW_MEMORY_PLUGIN_PRIVACY env takes precedence over config override and hardcoded script tier
            with mock.patch.dict(
                os.environ,
                {
                    "RAW_MEMORY_DATA_DIR": td,
                    "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path),
                    "RAW_MEMORY_PLUGIN_PRIVACY": "shareable",
                },
                clear=False,
            ):
                rt = self.sdk.PluginRuntime("p-local", "im.test", "local_only")
                rt.load_config({})
                ev = rt.make_event(
                    kind="msg",
                    t_start=1700000000000,
                    source_id="m:3",
                    title="Hello",
                    text="Honors env override",
                    privacy_tier="local_only",
                )
                self.assertEqual(ev["privacy"]["tier"], "shareable")

            # 4. Shareable plugin downgraded via env override to local_only
            with mock.patch.dict(
                os.environ,
                {
                    "RAW_MEMORY_DATA_DIR": td,
                    "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path),
                    "RAW_MEMORY_PLUGIN_PRIVACY": "local_only",
                },
                clear=False,
            ):
                rt = self.sdk.PluginRuntime("p-share", "notes.test", "shareable")
                ev = rt.make_event(
                    kind="note",
                    t_start=1700000000000,
                    source_id="n:1",
                    title="Private Note",
                    text="Downgraded via Workbench privacy toggle",
                )
                self.assertEqual(ev["privacy"]["tier"], "local_only")

    def test_sandbox_three_pass_update_contract(self) -> None:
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
                    rt = self.sdk.PluginRuntime("rawmemory-connector-test", "notes.test", "shareable")
                    ev_v1 = rt.make_event(
                        kind="note",
                        t_start=1700000000000,
                        source_id="note:doc-1",
                        title="Roadmap",
                        text="Initial roadmap draft for Q3.",
                    )
                    # Pass 1: create
                    r1 = rt.post_events([ev_v1])
                    self.assertEqual((r1["created"], r1["updated"], r1["existing"]), (1, 0, 0))

                    # Pass 2: unchanged -> idempotent
                    r2 = rt.post_events([ev_v1])
                    self.assertEqual((r2["created"], r2["updated"], r2["existing"]), (0, 0, 1))

                    # Pass 3: edited body with same source_id -> updated
                    ev_v2 = rt.make_event(
                        kind="note",
                        t_start=1700000000000,
                        source_id="note:doc-1",
                        title="Roadmap",
                        text="Updated roadmap draft with v2 Context Contract milestones.",
                    )
                    self.assertNotEqual(ev_v1["provenance"]["content_hash"], ev_v2["provenance"]["content_hash"])
                    r3 = rt.post_events([ev_v2])
                    self.assertEqual((r3["created"], r3["updated"], r3["existing"]), (0, 1, 0))
        finally:
            sandbox.stop()


class TestFlagshipConnectorsV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.obsidian = _load_module("obsidian_sync_v2", "plugins/rawmemory-connector-obsidian/scripts/sync.py")
        cls.github = _load_module("github_sync_v2", "plugins/rawmemory-connector-github/scripts/sync.py")
        cls.calendar = _load_module("calendar_sync_v2", "plugins/rawmemory-connector-apple-calendar/scripts/sync.py")

    def test_obsidian_v2_manifest_noise_filter_and_update_hash(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "plugins/rawmemory-connector-obsidian/manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest.get("consumption_mode"), "narrative")

        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "work-vault"
            vault.mkdir()
            (vault / "blank.md").write_text("# Untitled\n\n- [ ] \n{{date}}\n", encoding="utf-8")
            (vault / "template.md").write_text("---\ntemplate: true\n---\nReal looking template text.\n", encoding="utf-8")
            rfc = vault / "architecture-rfc.md"
            rfc.write_text(
                "---\ntitle: RFC 01\ntags: [architecture, decision]\nproject: core-engine\n---\n\n"
                "# RFC 01\n\nAdopt deterministic content_hash for 3-pass sync. See [[Design]] and [[Benchmarks]].\n",
                encoding="utf-8",
            )

            rt = self.obsidian.PluginRuntime("rawmemory-connector-obsidian", "notes.obsidian", "shareable")
            self.assertIsNone(self.obsidian.build_note_event(rt, 1700000000.0, "work-vault", vault, "blank.md"))
            self.assertIsNone(self.obsidian.build_note_event(rt, 1700000000.0, "work-vault", vault, "template.md"))

            ev1 = self.obsidian.build_note_event(rt, 1700000000.0, "work-vault", vault, "architecture-rfc.md")
            self.assertIsNotNone(ev1)
            assert ev1 is not None
            self.assertEqual(ev1["signal_hint"], "high")
            self.assertEqual(ev1["project_hint"], "core-engine")
            self.assertRegex(ev1["provenance"]["content_hash"], r"^[0-9a-f]{16}$")

            # Editing the note changes content_hash while keeping source_id stable
            rfc.write_text(
                "---\ntitle: RFC 01\ntags: [architecture, decision]\nproject: core-engine\n---\n\n"
                "# RFC 01\n\nUpdated decision: enforce 3-pass sync and TTL live_state. See [[Design]].\n",
                encoding="utf-8",
            )
            ev2 = self.obsidian.build_note_event(rt, 1700000100.0, "work-vault", vault, "architecture-rfc.md")
            assert ev2 is not None
            self.assertEqual(ev1["provenance"]["source_id"], ev2["provenance"]["source_id"])
            self.assertNotEqual(ev1["provenance"]["content_hash"], ev2["provenance"]["content_hash"])

    def test_github_v2_manifest_ttl_signal_and_project_hint(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "plugins/rawmemory-connector-github/manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest.get("consumption_mode"), "hybrid")
        self.assertEqual(manifest.get("default_ttl_hours"), 336)

        rt = self.github.PluginRuntime("rawmemory-connector-github", "dev.github", "shareable")
        fixed_now = 1781514900000  # 2026-06-15T09:15:00Z
        open_pr = {
            "number": 77,
            "title": "feat: add v2 context contract",
            "body": "Implements content_hash and TTL support.",
            "state": "OPEN",
            "updatedAt": "2026-06-15T08:00:00Z",
            "repository": {"nameWithOwner": "example-org/core"},
            "labels": [{"name": "enhancement"}],
        }
        merged_pr = dict(open_pr, state="MERGED", mergedAt="2026-06-15T09:00:00Z")

        ev_open = self.github.build_pr_events(rt, [open_pr], role="authored", now_override=fixed_now)[0]
        ev_merged = self.github.build_pr_events(rt, [merged_pr], role="authored", now_override=fixed_now)[0]
        ev_reviewed = self.github.build_pr_events(rt, [open_pr], role="reviewed", now_override=fixed_now)[0]

        self.assertEqual(ev_open["project_hint"], "example-org/core")
        self.assertEqual(ev_open["signal_hint"], "high")
        self.assertEqual(ev_reviewed["signal_hint"], "high")
        self.assertEqual(ev_open["valid_until"], fixed_now + 336 * 3600 * 1000)
        self.assertLess(ev_merged["valid_until"], fixed_now)
        self.assertEqual(ev_open["provenance"]["source_id"], ev_merged["provenance"]["source_id"])
        self.assertNotEqual(ev_open["provenance"]["content_hash"], ev_merged["provenance"]["content_hash"])

        disc = {
            "number": 9,
            "title": "RFC: Connector v2 lifecycle",
            "body": "Proposal for live_state TTL expiration.",
            "state": "OPEN",
            "updatedAt": "2026-06-15T08:30:00Z",
            "repository": {"nameWithOwner": "example-org/core"},
            "category": {"name": "RFC"},
        }
        ev_disc = self.github.build_discussion_events(rt, [disc], now_override=fixed_now)[0]
        self.assertEqual(ev_disc["signal_hint"], "high")
        self.assertEqual(ev_disc["project_hint"], "example-org/core")
        self.assertGreater(ev_disc["valid_until"], fixed_now)

        star = {
            "full_name": "example-org/tool",
            "description": "Useful CLI utility",
            "language": "Python",
            "pushed_at": "2026-06-10T08:00:00Z",
        }
        ev_star = self.github.build_star_events(rt, [star], now_override=fixed_now)[0]
        self.assertEqual(ev_star["signal_hint"], "normal")
        self.assertEqual(ev_star["project_hint"], "example-org/tool")

    def test_apple_calendar_v2_manifest_valid_until_and_updates(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "plugins/rawmemory-connector-apple-calendar/manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest.get("consumption_mode"), "live_state")
        self.assertEqual(manifest.get("default_ttl_hours"), 336)
        self.assertEqual(manifest.get("default_privacy"), "shareable")

        rt = self.calendar.PluginRuntime("rawmemory-connector-apple-calendar", "calendar.local", "shareable")
        fixed_now = 1781600000000
        raw_meeting = {
            "UID": "mtg-001",
            "SUMMARY": "Weekly Architecture Sync",
            "LOCATION": "Room A",
            "DESCRIPTION": "Review connector TTL behavior.",
            "DTSTART": "20260616T020000Z",
            "DTEND": "20260616T030000Z",
            "_calendar": "Engineering",
        }
        ev1 = self.calendar.build_cal_event(rt, raw_meeting, now_override=fixed_now)
        assert ev1 is not None
        self.assertEqual(ev1["valid_until"], ev1["t_end"] + 2 * 3600 * 1000)
        self.assertEqual(ev1["project_hint"], "Engineering")
        self.assertEqual(ev1["signal_hint"], "high")
        self.assertRegex(ev1["provenance"]["content_hash"], r"^[0-9a-f]{16}$")

        # Location update changes content_hash while keeping source_id identical
        raw_moved = dict(raw_meeting, LOCATION="Room B")
        ev2 = self.calendar.build_cal_event(rt, raw_moved, now_override=fixed_now)
        assert ev2 is not None
        self.assertEqual(ev1["provenance"]["source_id"], ev2["provenance"]["source_id"])
        self.assertNotEqual(ev1["provenance"]["content_hash"], ev2["provenance"]["content_hash"])

        # Cancelled meeting expires immediately
        raw_cancelled = dict(raw_meeting, STATUS="CANCELLED")
        ev_cancel = self.calendar.build_cal_event(rt, raw_cancelled, now_override=fixed_now)
        assert ev_cancel is not None
        self.assertLess(ev_cancel["valid_until"], fixed_now)
        self.assertEqual(ev_cancel["signal_hint"], "low")


if __name__ == "__main__":
    unittest.main()
