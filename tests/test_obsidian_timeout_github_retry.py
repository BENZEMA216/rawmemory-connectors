"""Unit tests for Obsidian scan timeout defaults/overrides and GitHub transient 1-retry recovery."""

from __future__ import annotations

import inspect
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_delivery_and_release import load


class TestObsidianScanTimeout(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "hub"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.obs = load("obs_timeout_test", "plugins/rawmemory-connector-obsidian/scripts/sync.py")

    def test_default_scan_timeout_is_8s_for_isolated_and_inventory_helpers(self) -> None:
        self.assertEqual(self.obs.DEFAULT_SCAN_TIMEOUT_S, 8.0)
        sig_legacy = inspect.signature(self.obs.scan_vault_isolated)
        sig_inv = inspect.signature(self.obs.scan_vault_inventory_isolated)
        self.assertEqual(sig_legacy.parameters["timeout_s"].default, 8.0)
        self.assertEqual(sig_inv.parameters["timeout_s"].default, 8.0)

        vault = self.root / "vault"
        vault.mkdir()
        with mock.patch.object(self.obs, "run_cmd_safe", return_value=(0, "[]", "")) as cmd:
            rows, warn = self.obs.scan_vault_isolated(vault, {".git"}, 100)
        self.assertEqual(rows, [])
        self.assertIsNone(warn)
        self.assertEqual(cmd.call_count, 1)
        self.assertEqual(cmd.call_args.kwargs["timeout_s"], 8.0)
        self.assertIn("--scan-vault", cmd.call_args.args[0])

        inv_payload = json.dumps({"files": [], "dataless": 0, "total_md": 0})
        with mock.patch.object(self.obs, "run_cmd_safe", return_value=(0, inv_payload, "")) as cmd:
            inv_rows, dataless, inv_warn = self.obs.scan_vault_inventory_isolated(vault, {".git"})
        self.assertEqual((inv_rows, dataless, inv_warn), ([], 0, None))
        self.assertEqual(cmd.call_args.kwargs["timeout_s"], 8.0)
        self.assertIn("--scan-inventory", cmd.call_args.args[0])

    def test_scan_timeout_override_and_timeout_error_handling(self) -> None:
        vault = self.root / "vault"
        vault.mkdir()
        with mock.patch.object(self.obs, "run_cmd_safe", return_value=(124, "", "command timed out")) as cmd:
            rows, warn = self.obs.scan_vault_isolated(vault, {".git"}, 100, timeout_s=12.5)
        self.assertEqual(rows, [])
        self.assertIsNotNone(warn)
        assert warn is not None
        self.assertIn("vault_scan_timeout", warn)
        self.assertEqual(cmd.call_args.kwargs["timeout_s"], 12.5)

        with mock.patch.object(self.obs, "run_cmd_safe", return_value=(124, "", "command timed out")) as cmd:
            inv_rows, dataless, inv_warn = self.obs.scan_vault_inventory_isolated(
                vault, {".git"}, timeout_s=15.0
            )
        self.assertEqual((inv_rows, dataless), ([], 0))
        self.assertIsNotNone(inv_warn)
        assert inv_warn is not None
        self.assertIn("vault_scan_timeout", inv_warn)
        self.assertEqual(cmd.call_args.kwargs["timeout_s"], 15.0)

        # Config parser bounds & fallback behavior
        self.assertEqual(self.obs._parse_scan_timeout_s(None), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s(""), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s("bad"), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s(True), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s("-5"), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s("nan"), 8.0)
        self.assertEqual(self.obs._parse_scan_timeout_s("0.2"), 1.0)
        self.assertEqual(self.obs._parse_scan_timeout_s("12.5"), 12.5)
        self.assertEqual(self.obs._parse_scan_timeout_s("999"), 30.0)

    def test_main_uses_default_8s_and_honors_config_scan_timeout_override(self) -> None:
        vault = self.root / "vault"
        vault.mkdir()
        (vault / "note.md").write_text("# Decision\n\nDurable engineering decision record.", encoding="utf-8")

        for cfg, expected_timeout in [
            ({"vault_paths": [str(vault)]}, 8.0),
            ({"vault_paths": [str(vault)], "scan_timeout_s": "12.5"}, 12.5),
            ({"vault_paths": [str(vault)], "scan_timeout_s": "invalid"}, 8.0),
        ]:
            with self.subTest(cfg=cfg):
                (self.root / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
                seen_timeouts = []

                def fake_scan(vdir, exclude, timeout_s=self.obs.DEFAULT_SCAN_TIMEOUT_S):
                    seen_timeouts.append(timeout_s)
                    return [], 0, None

                out = io.StringIO()
                with mock.patch.object(self.obs, "scan_vault_inventory_isolated", side_effect=fake_scan), \
                        mock.patch.object(
                            self.obs.PluginRuntime,
                            "post_events",
                            return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                        ), \
                        mock.patch.object(sys, "argv", ["sync.py"]), \
                        redirect_stdout(out):
                    self.assertEqual(self.obs.main(), 0)
                report = json.loads(out.getvalue())
                self.assertEqual(report["status"], "ok")
                self.assertEqual(seen_timeouts, [expected_timeout])

    def test_sf_dataless_guard_preserved(self) -> None:
        evicted = SimpleNamespace(st_flags=self.obs.SF_DATALESS, st_size=256, st_blocks=8)
        zero_blk = SimpleNamespace(st_flags=0, st_size=1024, st_blocks=0)
        resident = SimpleNamespace(st_flags=0, st_size=1024, st_blocks=8)
        self.assertTrue(self.obs.is_cloud_dataless(evicted))
        self.assertTrue(self.obs.is_cloud_dataless(zero_blk))
        self.assertFalse(self.obs.is_cloud_dataless(resident))


class TestGitHubBoundedTransientRetry(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "hub"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.gh = load("gh_retry_test", "plugins/rawmemory-connector-github/scripts/sync.py")

    def _run_sync(self, **config):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0}

        out = io.StringIO()
        with mock.patch.object(self.gh.PluginRuntime, "post_events", ack), \
                mock.patch.object(sys, "argv", ["sync.py"]), \
                redirect_stdout(out):
            self.assertEqual(self.gh.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_transient_blip_recovers_on_single_retry_with_patchable_backoff(self) -> None:
        self.assertEqual(self.gh.GH_TRANSIENT_RETRIES, 1)
        self.assertEqual(self.gh.GH_RETRY_BACKOFF_S, 0.4)
        sample_rows = [{"number": 42, "title": "Fix transient recovery"}]
        transient_errors = [
            "HTTP 502: Bad Gateway",
            "HTTP 503: Service Unavailable",
            "HTTP 504: Gateway Timeout",
            "HTTP 500: Internal Server Error",
            'Get "https://api.github.com/search/issues": net/http: TLS handshake timeout',
            'Post "https://api.github.com/graphql": EOF',
            "read tcp: connection reset by peer",
        ]
        for err_msg in transient_errors:
            with self.subTest(err_msg=err_msg):
                with mock.patch.object(
                    self.gh,
                    "run_cmd_safe",
                    side_effect=[(1, "", err_msg), (0, json.dumps(sample_rows), "")],
                ) as cmd, mock.patch.object(self.gh.time, "sleep") as sleep_m:
                    rows = self.gh._gh_json(["search", "prs", "--author", "@me"])
                self.assertEqual(rows, sample_rows)
                self.assertEqual(cmd.call_count, 2)
                sleep_m.assert_called_once_with(0.4)

        # Patchable backoff constant is honored directly
        with mock.patch.object(self.gh, "GH_RETRY_BACKOFF_S", 0.15), \
                mock.patch.object(
                    self.gh,
                    "run_cmd_safe",
                    side_effect=[(1, "", "HTTP 503: Service Unavailable"), (0, json.dumps(sample_rows), "")],
                ), mock.patch.object(self.gh.time, "sleep") as sleep_m:
            rows = self.gh._gh_json(["api", "user/starred"])
        self.assertEqual(rows, sample_rows)
        sleep_m.assert_called_once_with(0.15)

    def test_main_recovers_from_transient_prs_issues_stars_blips_without_degrading(self) -> None:
        pr_item = {
            "number": 10,
            "title": "Harden connector retry",
            "state": "OPEN",
            "updatedAt": "2026-06-15T10:00:00Z",
            "repository": {"nameWithOwner": "example-org/core"},
        }
        issue_item = {
            "number": 11,
            "title": "Investigate transient blip",
            "state": "OPEN",
            "updatedAt": "2026-06-15T10:05:00Z",
            "repository": {"nameWithOwner": "example-org/core"},
        }
        star_item = {
            "starred_at": "2026-06-15T10:10:00Z",
            "repo": {
                "full_name": "example-org/tooling",
                "description": "Synthetic helper repo",
                "language": "Python",
            },
        }
        attempts = {"prs": 0, "reviewed": 0, "issues": 0, "stars": 0}

        def flaky_cli(cmd, **kwargs):
            if "prs" in cmd and "--author" in cmd:
                attempts["prs"] += 1
                if attempts["prs"] == 1:
                    return 1, "", "HTTP 502: Bad Gateway"
                return 0, json.dumps([pr_item]), ""
            if "prs" in cmd and "--reviewed-by" in cmd:
                attempts["reviewed"] += 1
                return 0, "[]", ""
            if "issues" in cmd:
                attempts["issues"] += 1
                if attempts["issues"] == 1:
                    return 1, "", "Post https://api.github.com/graphql: EOF"
                return 0, json.dumps([issue_item]), ""
            if "user/starred" in " ".join(cmd):
                attempts["stars"] += 1
                if attempts["stars"] == 1:
                    return 1, "", "read tcp: connection reset by peer"
                return 0, json.dumps([star_item]), ""
            return 0, "[]", ""

        with mock.patch.object(self.gh.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(self.gh, "run_cmd_safe", side_effect=flaky_cli), \
                mock.patch.object(self.gh.time, "sleep") as sleep_m:
            report, events = self._run_sync(
                sync_prs=True,
                sync_issues=True,
                sync_stars=True,
                sync_commits=False,
                sync_workflows=False,
                sync_releases=False,
            )

        self.assertEqual(report["status"], "ok")
        self.assertNotIn("notes", report)
        self.assertEqual(attempts, {"prs": 2, "reviewed": 1, "issues": 2, "stars": 2})
        self.assertEqual(sleep_m.call_count, 3)
        self.assertEqual(len(events), 3)
        self.assertEqual(report["counts"]["prs"], 1)
        self.assertEqual(report["counts"]["issues"], 1)
        self.assertEqual(report["counts"]["stars"], 1)

    def test_persistent_transient_error_stops_after_one_retry_and_marks_degraded(self) -> None:
        with mock.patch.object(self.gh.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(
                    self.gh,
                    "run_cmd_safe",
                    return_value=(1, "", "HTTP 503: Service Unavailable"),
                ) as cmd, mock.patch.object(self.gh.time, "sleep") as sleep_m:
            report, events = self._run_sync(
                sync_prs=False,
                sync_issues=True,
                sync_stars=False,
                sync_commits=False,
                sync_workflows=False,
                sync_releases=False,
            )
        self.assertEqual(cmd.call_count, 2)
        sleep_m.assert_called_once_with(0.4)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(report["notes"], ["issues_unavailable"])
        self.assertEqual(events, [])

    def test_never_retries_permanent_auth_cli_rate_limit_or_4xx_errors(self) -> None:
        permanent_cases = [
            (1, "HTTP 401: Bad credentials", "auth_required"),
            (4, "To get started with GitHub CLI, please run: gh auth login", "auth_required"),
            (1, "HTTP 403: Resource not accessible by integration", "permission_denied"),
            (1, "HTTP 403 API rate limit exceeded", "rate_limited"),
            (1, "HTTP 429 Too Many Requests", "rate_limited"),
            (127, "command not found: gh", "cli_missing"),
            (126, "Permission denied", "unavailable"),
            (124, "command timed out after 15.0s", "timeout"),
            (2, "unknown flag: --bogus", "unavailable"),
            (1, "HTTP 404: Not Found", "unavailable"),
            (1, "HTTP 422: Validation Failed", "unavailable"),
        ]
        for rc, err_msg, expected_code in permanent_cases:
            with self.subTest(rc=rc, err_msg=err_msg):
                with mock.patch.object(self.gh, "run_cmd_safe", return_value=(rc, "", err_msg)) as cmd, \
                        mock.patch.object(self.gh.time, "sleep") as sleep_m:
                    res = self.gh._gh_json(["search", "issues", "--author", "@me"])
                self.assertEqual(res, expected_code)
                self.assertEqual(cmd.call_count, 1)
                self.assertEqual(sleep_m.call_count, 0)

        # Missing gh binary via shutil.which exits cleanly with 0 subprocess calls and 0 sleeps
        with mock.patch.object(self.gh.shutil, "which", return_value=None), \
                mock.patch.object(self.gh, "run_cmd_safe") as cmd, \
                mock.patch.object(self.gh.time, "sleep") as sleep_m:
            report, events = self._run_sync(sync_prs=True, sync_issues=True, sync_stars=True)
        self.assertEqual(report["status"], "cli_missing")
        self.assertEqual(cmd.call_count, 0)
        self.assertEqual(sleep_m.call_count, 0)
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
