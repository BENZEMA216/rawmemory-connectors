"""Synthetic opt-in roots, older capture caps and real loopback acknowledgements."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_delivery_and_release import ROOT, load

sdk = load("long_note_sdk", "sdk/rm_plugin_sdk.py")
driver = ROOT / "plugins" / "rawmemory-connector-obsidian"


class FullNoteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.vault = self.home / "Notes"
        self.vault.mkdir()
        self.state = self.home / "state" / "checkpoint.json"
        self.server = load("full_note_verify", "scripts/verify_and_pack.py")._StandaloneSandboxServer()
        self.server.start()
        self.addCleanup(self.server.stop)

    def sync(self, plugin=driver, *, fail=False, cap=500):
        config = self.home / "config.json"
        config.write_text(json.dumps({
            "vault_paths": [str(self.vault)], "exclude_folders": ["Private"], "max_files": cap,
        }))
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "RAW_MEMORY_DATA_DIR": str(self.home / "hub"),
            "RAW_MEMORY_PLUGIN_CONFIG": str(config),
            "RAW_MEMORY_PLUGIN_DIR": str(plugin),
            "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.state.parent),
            "RAW_MEMORY_WORKBENCH_URL": self.server.base_url + ("/unavailable" if fail else ""),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        result = subprocess.run([sys.executable, str(plugin / "scripts/sync.py")],
                                cwd=plugin, env=env, timeout=30, capture_output=True, text=True)
        if fail:
            self.assertNotEqual(result.returncode, 0)
            return
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def test_upgrade_uses_full_digest_without_backfilling_unchanged_or_excluded_notes(self):
        old = self.home / "prior"
        shutil.copytree(driver, old)
        path = old / "manifest.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), max_body_chars=120000)))
        body = "# Map\n\n" + "forest path " * 24000 + "BirchAtTheEnd"
        long_note = self.vault / "long.md"
        long_note.write_text(body)
        (self.vault / "short.md").write_text("# Short\n\nA small meadow.")
        (self.vault / "multi.md").write_text("# Multi\n\n" + "春日" * 23000)
        (self.vault / "Private").mkdir()
        (self.vault / "Private" / "never.md").write_text(body + " Secret")
        self.assertEqual(self.sync(old)["capture_receipt"]["truncated"], 1)
        state = json.loads(self.state.read_text())
        state.pop("full_body_checked", None)
        self.state.write_text(json.dumps(state))
        before = self.state.read_bytes()
        previous = next(r for r in self.server.events if r["content"]["text"].endswith("...[truncated]"))
        self.assertEqual(len(self.server.events), 3)
        self.sync(fail=True)
        self.assertEqual(self.state.read_bytes(), before)
        result = self.sync()
        self.assertEqual(result["ingest"]["updated"], 1)
        self.assertEqual(result["ingest"]["submitted"], 1)
        self.assertNotIn("truncated", result["capture_receipt"])
        self.assertEqual(len(self.server.events), 4)
        current = self.server.events[-1]
        self.assertEqual(previous["provenance"]["source_id"], current["provenance"]["source_id"])
        self.assertNotEqual(previous["provenance"]["content_hash"], current["provenance"]["content_hash"])
        self.assertEqual(current["content"]["text"], body)
        self.assertEqual(previous["t_start"], current["t_start"])
        self.assertNotIn("BirchAtTheEnd", self.state.read_text())
        self.assertEqual(self.sync()["ingest"]["submitted"], 0)
        # A tail-only edit with the same file size and timestamp must still be detected.
        mtime = long_note.stat().st_mtime_ns
        long_note.write_text(body[:-3] + "Top")
        os.utime(long_note, ns=(mtime, mtime))
        self.assertEqual(self.sync()["ingest"]["updated"], 1)
        self.assertTrue(self.server.events[-1]["content"]["text"].endswith("Top"))

    def test_maximum_note_and_multipart_upload_keep_last_character(self):
        body = ("# River\n\n" + "oak forest " * 200000)[:2 * 1024 * 1024 - 9] + "EndOfLake"
        self.assertEqual(len(body.encode()), 2 * 1024 * 1024)
        (self.vault / "a.md").write_text(body)
        (self.vault / "b.md").write_text(body)
        (self.vault / "outside.md").write_text(body + "!")
        run = self.sync()
        self.assertEqual(run["ingest"]["batches"], 2)
        self.assertEqual(run["ingest"]["created"], 2)
        self.assertNotIn("truncated", run["capture_receipt"])
        self.assertTrue(all(e["content"]["text"] == body for e in self.server.events))

    def test_batch_accounting_uses_encoded_bytes_and_never_fragments_an_event(self):
        events = [{"text": "春天"}, {"text": "\0" * 3}, {"text": "tail"}]
        with mock.patch.object(sdk, "_BATCH_TARGET_BYTES", 48):
            deliveries = list(sdk._delivery_batches(events, 40))
        self.assertEqual([len(batch) for batch, _ in deliveries], [1, 1, 1])
        self.assertEqual([json.loads(data)["events"][0] for _, data in deliveries], events)
        with mock.patch.object(sdk, "_MAX_POST_BYTES", 30):
            with self.assertRaisesRegex(RuntimeError, "loopback request limit"):
                list(sdk._delivery_batches(events, 40))
