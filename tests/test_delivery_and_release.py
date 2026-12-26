"""Production sync paths with only synthetic files and ephemeral loopback servers."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "RAW_MEMORY_DATA_DIR": str(self.root / "hub"),
            "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
            "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.sdk = load("sdk_fixture", "sdk/rm_plugin_sdk.py")
        self.verifier = load("verify_fixture", "scripts/verify_and_pack.py")

    def run_plugin(self, name, config, url):
        directory = ROOT / "plugins" / ("rawmemory-connector-" + name)
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(directory / "scripts/sync.py")], cwd=directory, check=False,
            env={**self.env, "RAW_MEMORY_PLUGIN_DIR": str(directory), "RAW_MEMORY_WORKBENCH_URL": url},
            capture_output=True, text=True, timeout=15,
        )

    def test_no_checkpoint_before_complete_receipt_or_during_pause(self):
        replies = [(503, {"detail": "never-echo-marker"}), (307, {}), (201, {"created": True}),
                   (201, {"existing": 0}), (201, {"created": -1, "updated": 2}), (201, {"created": 1})]
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                paths.append(self.path)
                status, counts = replies.pop(0)
                data = json.dumps(counts).encode("utf-8")
                self.send_response(status)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/forbidden")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                vault = self.root / "vault"
                vault.mkdir()
                (vault / "note.md").write_text("# Durable\n\nAn ordinary synthetic meeting decision.")
                cfg = {"vault_paths": [str(vault)]}
                url = f"http://127.0.0.1:{server.server_port}"
                checkpoint = self.root / "state/checkpoint.json"
                switch = self.root / "hub/privacy_pause.json"
                switch.parent.mkdir()
                for raw in ["{", '{"paused":true}', '{"paused_until_ms":"bad"}']:
                    switch.write_text(raw)
                    self.assertNotEqual(self.run_plugin("obsidian", cfg, url).returncode, 0)
                switch.unlink()
                self.assertFalse(paths)
                for _ in range(5):
                    failed = self.run_plugin("obsidian", cfg, url)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertNotIn("never-echo-marker", failed.stderr + failed.stdout)
                    self.assertFalse(checkpoint.exists())
                result = self.run_plugin("obsidian", cfg, url)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(checkpoint.exists())
                self.assertEqual(paths, ["/api/v2/events/batch"] * 6)
            finally:
                server.shutdown()
                thread.join()

    def test_explicit_roots_skip_unselected_and_paginate_past_newest_notes(self):
        other = self.root / "not-selected"
        other.mkdir()
        (other / "private.md").write_text("Unselected vault content should never reach the Hub.")
        registered = self.root / "Library/Application Support/obsidian/obsidian.json"
        registered.parent.mkdir(parents=True)
        registered.write_text(json.dumps({"vaults": {"other": {"path": str(other)}}}))
        roots = [self.root / "first/work", self.root / "second/work"]
        for i, vault in enumerate(roots):
            vault.mkdir(parents=True)
            for j in range(3):
                (vault / f"{j}.md").write_text(f"# Choice {i} {j}\nA distinct, durable decision from {i} {j}.")
            (vault / "linked.md").symlink_to(other / "private.md")
        cfg = {"vault_paths": [str(v) for v in roots], "max_files": 1}
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        for _ in range(8):
            result = self.run_plugin("obsidian", cfg, server.base_url)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(server.events), 6)
        self.assertEqual(len(server.seen_hashes), 6)
        self.assertNotIn("Unselected vault", json.dumps(server.events))
        self.assertNotIn(str(self.root), json.dumps(server.events))
        (roots[0] / "0.md").write_text("This note has a revised and meaningful decision.")
        for _ in range(3):
            self.assertEqual(self.run_plugin("obsidian", cfg, server.base_url).returncode, 0)
        self.assertEqual(len(server.events), 7)
        self.assertEqual(server.batch_results[-1]["updated"], 1)

    def test_calendar_timezones_reschedule_recurrence_and_cancel(self):
        cal = load("cal_fixture", "plugins/rawmemory-connector-apple-calendar/scripts/sync.py")
        instant = int(datetime(2026, 6, 16, 2, 0, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertEqual(cal.parse_ics_timestamp("2026-06-16T02:00:00.123Z", 0), instant + 123)
        self.assertEqual(cal.parse_ics_timestamp("2026-06-16T10:00:00+08:00", 0), instant)
        self.assertEqual(cal.parse_ics_timestamp("20260616T100000", 0, "Asia/Shanghai"), instant)
        self.assertEqual(cal.parse_ics_timestamp("20260616", 0, "UTC"), instant - 7200000)
        self.assertEqual(cal.parse_ics_timestamp("20260616", 0, "Missing/Zone"), 0)
        events = self.root / "calendar"
        events.mkdir()
        path = events / "sample.ics"
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        cfg = {"ics_dirs": [str(events)], "use_apple_calendar_jxa": False, "include_reminders": False}
        for start, status in [("100000", "CONFIRMED"), ("110000", "CONFIRMED"), ("110000", "CANCELLED")]:
            path.write_text("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:test-1\nSUMMARY:June planning\n"
                            f"DTSTART;TZID=Asia/Shanghai:20260616T{start}\nSTATUS:{status}\n"
                            "END:VEVENT\nEND:VCALENDAR\n")
            result = self.run_plugin("apple-calendar", cfg, server.base_url)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([e["t_start"] for e in server.events], [instant, instant + 3600000, instant + 3600000])
        self.assertEqual(len(server.seen_hashes), 1)
        self.assertEqual([r["updated"] for r in server.batch_results], [0, 1, 1])
        self.assertLessEqual(server.events[-1]["valid_until"], instant + 3600000)
        with mock.patch.dict(os.environ, self.env, clear=True):
            rt = self.sdk.PluginRuntime("test", "calendar.local", "shareable")
            series = {"SUMMARY": "Series", "UID": "series", "DTSTART": "20260616T120000Z"}
            ids = [cal.build_cal_event(rt, dict(series, **{"RECURRENCE-ID": d}))["provenance"]["source_id"]
                   for d in ("20260616T090000Z", "20260623T090000Z")]
            self.assertNotEqual(ids[0], ids[1])

    def test_release_files_and_endpoint_boundary(self):
        for url in ["https://example.invalid", "http://127.0.0.1:3333?remote", "file:///tmp",
                    "http://localhost:1234@invalid", "http://localhost:0"]:
            with self.assertRaises(RuntimeError):
                self.sdk._loopback_endpoint(url)
        selected = json.loads((ROOT / "release-set.json").read_text())
        self.assertEqual(selected["version"], "0.3.1")
        self.assertEqual(len(selected["plugins"]), 13)
        self.assertIn("rawmemory-connector-lark-im", selected["plugins"])
        self.assertNotIn("rawmemory-connector-lark", selected["plugins"])
        version, members = self.verifier.validate_release_set(selected)
        self.assertEqual(version, "0.3.1")
        self.assertEqual(len(members), 13)
        namespaces = [
            json.loads((directory / "manifest.json").read_text(encoding="utf-8"))["source_namespace"]
            for directory in members
        ]
        self.assertEqual(len(namespaces), len(set(namespaces)))
        for plugin, fixtures in selected["plugins"].items():
            directory = ROOT / "plugins" / plugin
            paths = self.verifier.release_files(directory, selected["version"], fixtures)
            self.assertEqual(len(paths), len(fixtures) + 4)
            with self.assertRaises(ValueError):
                self.verifier.release_files(directory, "0.0.1", fixtures)
            with self.assertRaises(ValueError):
                self.verifier.release_files(directory, selected["version"], ["fixtures/../config.json"])
        # Reject shipping legacy v1 rawmemory-connector-lark or duplicate source_namespace in release-set.json
        with self.assertRaises(ValueError):
            self.verifier.validate_release_set(
                {
                    "version": selected["version"],
                    "plugins": {
                        "rawmemory-connector-lark-im": ["fixtures/lark_im_sample.json"],
                        "rawmemory-connector-lark": ["fixtures/lark_sample.json"],
                    },
                }
            )
        # Reject duplicate source_namespace even if two v2 plugins claim the same namespace
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td).resolve()
            for name in ("plugin-a", "plugin-b"):
                pdir = fake_root / name
                (pdir / "scripts").mkdir(parents=True)
                (pdir / "fixtures").mkdir(parents=True)
                (pdir / "README.md").write_text("# Fake\n", encoding="utf-8")
                (pdir / "scripts/sync.py").write_text("pass\n", encoding="utf-8")
                (pdir / "scripts/rm_plugin_sdk.py").write_text("pass\n", encoding="utf-8")
                (pdir / "fixtures/sample.json").write_text("{}\n", encoding="utf-8")
                (pdir / "manifest.json").write_text(
                    json.dumps({"id": name, "version": "0.3.1", "schema_version": 2, "source_namespace": "im.lark"}),
                    encoding="utf-8",
                )
            with self.assertRaisesRegex(ValueError, "Duplicate source_namespace 'im.lark'"):
                self.verifier.validate_release_set(
                    {
                        "version": "0.3.1",
                        "plugins": {
                            "plugin-a": ["fixtures/sample.json"],
                            "plugin-b": ["fixtures/sample.json"],
                        },
                    },
                    index={"plugin-a": fake_root / "plugin-a", "plugin-b": fake_root / "plugin-b"},
                )
