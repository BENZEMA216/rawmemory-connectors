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
    def test_new_download_scope_requires_an_explicit_selected_vault(self):
        path = self.root / "config.json"
        for cfg in ({"download_vault_paths": [str(self.root)]},
                    {"download_vault_paths": True},
                    {"vault_paths": [str(self.root)], "download_vault_paths": [str(self.root / "other")]}):
            path.write_text(json.dumps(cfg))
            report = io.StringIO()
            with redirect_stdout(report), mock.patch.object(self.obs, "run_cmd_safe") as cli:
                self.assertEqual(self.obs.main(), 0)
            self.assertEqual(json.loads(report.getvalue())["status"], "degraded")
            cli.assert_not_called()

    def test_cloud_requests_are_bounded_and_revocation_wins(self):
        vault = self.root / "notes"
        vault.mkdir()
        cfg = self.root / "config.json"
        cfg.write_text(json.dumps({"vault_paths": [str(vault)], "download_vault_paths": [str(vault)]}))
        runtime = self.obs.SelectedRuntime(self.obs.PLUGIN_ID, self.obs.SOURCE_NS, self.obs.DEFAULT_PRIVACY)
        runtime.load_config({})
        files = []
        for i in range(5):
            note = vault / ("item%d.md" % i)
            note.write_text("Synthetic")
            info = note.stat()
            files.append((info.st_mtime_ns, info.st_size, vault, note.name))
        (vault / "link.md").symlink_to(note)
        files.insert(0, (info.st_mtime_ns, info.st_size, vault, "link.md"))
        lstat = Path.lstat

        def placeholder(p):
            st = lstat(p)
            if p.parent == vault and p.name != "link.md":
                return SimpleNamespace(st_mode=st.st_mode, st_nlink=1, st_flags=self.obs.SF_DATALESS,
                                       st_size=st.st_size, st_mtime_ns=st.st_mtime_ns)
            return st

        with mock.patch.object(self.obs.sys, "platform", "darwin"), mock.patch.object(Path, "lstat", placeholder), \
                mock.patch.object(self.obs, "run_cmd_safe", return_value=(0, "", "")) as cli:
            state, count, failed = self.obs._request_downloads(runtime, files, {}, set())
            self.assertEqual((count, failed), (3, 0))
            _, count, failed = self.obs._request_downloads(runtime, files, state, set())
            self.assertEqual((count, failed), (2, 0))
            self.assertEqual(cli.call_count, 5)
            self.assertNotIn("link.md", str(cli.call_args_list))
            self.assertNotIn(str(vault), str(state))
            cfg.write_text(json.dumps({"vault_paths": [str(vault)]}))
            with self.assertRaisesRegex(RuntimeError, "selection changed"):
                self.obs._request_downloads(runtime, files, {}, set())
            self.assertEqual(cli.call_count, 5)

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

    def test_incomplete_inventory_and_sparse_files_do_not_certify_cloud_or_total(self):
        vault = self.root / "synthetic"
        vault.mkdir()
        config = {"vault_paths": [str(vault)]}
        (self.root / "config.json").write_text(json.dumps(config))
        output = io.StringIO()
        inventory = {"dataless": 2, "sparse": 2, "incomplete": True, "placeholders": []}
        with mock.patch.object(self.obs, "scan_vault_inventory_isolated", return_value=([], inventory, None)), \
                redirect_stdout(output):
            self.assertEqual(self.obs.main(), 0)
        receipt = json.loads(output.getvalue())["capture_receipt"]
        self.assertEqual(receipt["unavailable"], 2)
        self.assertNotIn("discovered", receipt)
        self.assertEqual(receipt["limits"], ["unreadable", "partial"])

    def test_sf_dataless_guard_preserved(self) -> None:
        evicted = SimpleNamespace(st_flags=self.obs.SF_DATALESS, st_size=256, st_blocks=8)
        zero_blk = SimpleNamespace(st_flags=0, st_size=1024, st_blocks=0)
        resident = SimpleNamespace(st_flags=0, st_size=1024, st_blocks=8)
        self.assertTrue(self.obs.is_cloud_dataless(evicted))
        self.assertTrue(self.obs.is_cloud_dataless(zero_blk))
        self.assertFalse(self.obs.is_cloud_dataless(resident))


class TestGitHubBoundedTransientRetry(unittest.TestCase):
    def test_opt_in_history_keeps_legacy_state_and_resumes_after_throttle(self):
        config = dict(sync_prs=False, sync_issues=False, sync_commits=False, sync_stars=False,
                      sync_workflows=False, sync_releases=False, commit_repos=["demo/code"])
        state = self.root / "state" / "checkpoint.json"
        state.parent.mkdir(exist_ok=True)
        original = {"star_times": {"item": 123}, "feed_sync_ms": {"issues": 123}}
        state.write_text(json.dumps(original))
        now = self.gh.now_ms() - 60_000
        pages = []
        head = "a" * 40

        def fake(args, **kwargs):
            self.assertEqual(args[:2], ["gh", "api"])
            if args[2] == "user":
                return 0, "42", ""
            if args[2].endswith("?per_page=1"):
                return 0, head, ""
            self.assertTrue(args[2].startswith("repos/demo/code/commits?sha=" + head))
            page = int(args[2].split("&page=")[1])
            pages.append(page)
            if len(pages) == 2:
                return 1, "", "HTTP 429: private text"
            items = []
            for n in range(100 if page == 1 else 1):
                sha = ("%012x" % (100 * page + n)) + "c" * 28
                items.append({"sha": sha, "url": "https://api.github.com/repos/demo/code/commits/" + sha,
                              "commit": {"message": "Test change", "committer": {"date": now}}})
            return 0, json.dumps(items), ""

        with mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "run_cmd_safe", side_effect=fake):
            first, events = self._run_sync(**config)
            self.assertEqual(len(events), 100)
            self.assertIn("repo_commits_pending", first["notes"])
            self.assertEqual(first["capture_receipt"]["scope"], "incremental")
            self.assertIn("pagination", first["capture_receipt"]["limits"])
            self.assertNotIn("pending", first["capture_receipt"])
            progress = json.loads(state.read_text())["commit_pages"]
            second, events = self._run_sync(**config)
            self.assertFalse(events)
            self.assertNotIn("private text", str(second))
            self.assertIn("unreadable", second["capture_receipt"]["limits"])
            self.assertEqual(json.loads(state.read_text())["commit_pages"], progress)
            last, events = self._run_sync(**config)
            self.assertEqual((last["status"], len(events)), ("ok", 1))
            self.assertNotIn("limits", last["capture_receipt"])
            self.assertEqual(pages, [1, 2, 2])
            final = json.loads(state.read_text())
            self.assertEqual(final["star_times"], original["star_times"])
            self.assertEqual(final["feed_sync_ms"]["issues"], 123)
            self.assertNotIn("demo/code", str(final))
            self.assertNotIn("Test change", str(final))

    def test_personal_search_is_a_sample_even_if_the_page_is_short(self):
        config = dict(sync_prs=False, sync_issues=False, sync_commits=True, sync_stars=False,
                      sync_workflows=False, sync_releases=False)
        rows = [{"sha": "f" * 40, "repository": {"nameWithOwner": "demo/code"},
                 "commit": {"message": "Synthetic commit", "committer": {"date": self.gh.now_ms() - 1000}}}]
        with mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "run_cmd_safe", return_value=(0, json.dumps(rows), "")):
            for limit in (1, 2):
                report, events = self._run_sync(limit_per_kind=limit, **config)
                self.assertEqual(len(events), 1)
                receipt = report["capture_receipt"]
                self.assertEqual(receipt["scope"], "sample")
                self.assertEqual(receipt["parsed"], 1)
                self.assertNotIn("discovered", receipt)
                self.assertNotIn("demo/code", str(receipt))
                self.assertEqual("source_cap" in receipt.get("limits", []), limit == 1)

    @staticmethod
    def _personal_rows(*seconds):
        return [dict(sha=f"{n:012x}"+"e"*28, repository={"nameWithOwner": "demo/code"},
                     author={"id": 4567}, commit={"message": "Synthetic commit",
                     "committer": {"date": n}})
                for n in seconds]

    def test_private_commit_window_uses_only_acknowledged_new_searches(self):
        cfg = dict(sync_prs=False, sync_issues=False, sync_commits=True, sync_stars=False,
                   sync_workflows=False, sync_releases=False, limit_per_kind=3)
        state = self.root / "state/checkpoint.json"
        state.parent.mkdir(exist_ok=True)
        state.write_text(json.dumps({"feed_sync_ms": {"commits": 1}, "last_sync_ms": 1}))
        epoch = 1700000000
        active = "4567"
        seen = []
        expected = [[0, -1, -2], [8, 7, 6], [0, 1, 2], [8, 7, 6],
                    [2, 3, 4], [8, 7, 6], [4, 5, 6], [8, 7, 6], [6, 7, 8], [8, 7, 6], [7, 8]]

        def fake(args, **_):
            if args[1:3] == ["api", "user"]:
                return 0, active, ""
            self.assertEqual(args[:3], ["gh", "search", "commits"])
            self.assertEqual(args[args.index("--author")+1], "@me")
            self.assertEqual(args[args.index("--limit")+1], "3")
            seen.append(args)
            page = expected.pop(0)
            if len(seen) > 2 and len(seen) % 2:
                self.assertEqual(args[args.index("--order")+1], "asc")
                self.assertIn("committer-date:2023-11-14T22:13:%02dZ..2023-11-14T22:13:28Z"
                              % (20 + page[0]), args)
            else:
                self.assertFalse(any(arg.startswith("committer-date:") for arg in args))
            return 0, json.dumps(self._personal_rows(*(epoch+n for n in page))), ""

        with mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "run_cmd_safe", side_effect=fake), \
                mock.patch.object(self.gh, "now_ms", return_value=epoch*1000) as clock:
            times = set()
            while expected:
                report, events = self._run_sync(**cfg)
                self.assertLessEqual(len(events), 3)
                times.update((e["t_start"]//1000)-epoch for e in events)
                self.assertEqual(report["capture_receipt"]["scope"], "sample")
                clock.return_value = (epoch+10)*1000
                if len(seen) > 1:
                    self.assertEqual("personal_commits_pending" in report.get("notes", []), bool(expected))
                if len(seen) == 2:
                    before = state.read_bytes()
                    active = "4568"
                    blocked, events = self._run_sync(**cfg)
                    self.assertEqual(blocked["status"], "auth_required")
                    self.assertFalse(events)
                    self.assertEqual(before, state.read_bytes())
                    active = "4567"
            self.assertEqual(times, set(range(-2, 9)))
            final = json.loads(state.read_text())["personal_search"]
            self.assertEqual(final["floor"], epoch)
            self.assertEqual(final["since"], epoch+8)
            self.assertNotIn("demo/code", state.read_text())

    def test_repo_page_cannot_replace_personal_search_checkpoint(self):
        cfg = dict(sync_prs=False, sync_issues=False, sync_commits=True, sync_stars=False,
                   sync_workflows=False, sync_releases=False, commit_repos=["demo/code"])
        state = self.root / "state" / "checkpoint.json"
        repo = [([], {"complete": "abc"}, ""), ([], None, "throttled")]

        def fake(args, **_):
            if args[1:3] == ["api", "user"]:
                return 0, "4567", ""
            self.assertEqual(args[:3], ["gh", "search", "commits"])
            return 0, json.dumps(self._personal_rows(1700000000)), ""

        with mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "run_cmd_safe", side_effect=fake), \
                mock.patch.object(self.gh, "_commit_page", side_effect=repo):
            self._run_sync(**cfg)
            first = json.loads(state.read_text())
            self.assertIn("floor", first["personal_search"])
            self.assertEqual(next(iter(first["commit_pages"].values())), {"complete": "abc"})
            self._run_sync(**cfg)
            after = json.loads(state.read_text())
            self.assertEqual(after["personal_search"], first["personal_search"])
            self.assertEqual(after["commit_pages"], first["commit_pages"])

    def test_personal_full_second_keeps_overlap_without_claiming_success(self):
        window = dict(account="owner", floor=123, since=123, until=125, head=125, fresh=False)
        for dates in ([123, 123], [125, 125]):
            with self.subTest(dates=dates):
                after = self.gh._personal_advance(window, "owner", 130, dates, 2, True)
                self.assertTrue(after["fresh"])
                self.assertLess(after["since"], after["until"])
                self.assertGreaterEqual(after["since"], window["since"])

    def test_invalid_history_config_never_reaches_provider(self):
        with mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "run_cmd_safe") as cli:
            for repos in ("owner/repo", ["a/../../other"], ["owner/repo?x=y"], [False]):
                report, events = self._run_sync(commit_repos=repos)
                self.assertEqual(report["notes"], ["github_invalid_commit_repos"])
                self.assertFalse(events)
            cli.assert_not_called()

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
            return {"submitted": len(events), "created": len(events), "updated": 0, "existing": 0, "deleted_skipped": 0}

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
