"""Regression tests for Git default-branch containment, GitHub bot/schedule actors & star signal, and unknown deployment environments."""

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

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


class TestConnectorLifecycleAndSignalRegressions(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.git_local = _load_module("git_local_reg", "plugins/rawmemory-connector-git-local/scripts/sync.py")
        self.gh = _load_module("gh_reg", "plugins/rawmemory-connector-github/scripts/sync.py")
        self.releases = _load_module("releases_reg", "plugins/rawmemory-connector-releases/scripts/sync.py")

    def test_feature_branch_push_does_not_imply_merge_until_default_branch_contains_commit(self) -> None:
        bare = self.root / "origin.git"
        work = self.root / "demo-repo"
        bare.mkdir()
        work.mkdir()
        _git(bare, "init", "--bare", "-b", "main")
        _git(work, "init", "-b", "main")
        _git(work, "config", "user.name", "Synth Dev")
        _git(work, "config", "user.email", "synth@example.test")
        _git(work, "remote", "add", "origin", str(bare))

        (work / "README.md").write_text("init\n", encoding="utf-8")
        _git(work, "add", "README.md")
        _git(work, "commit", "-m", "chore: initial commit")
        main_sha = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "-u", "origin", "main")

        _git(work, "checkout", "-b", "feat/SYN-42")
        (work / "feature.txt").write_text("wip\n", encoding="utf-8")
        _git(work, "add", "feature.txt")
        _git(work, "commit", "-m", "feat(SYN-42): push feature branch")
        feat_pushed_sha = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "-u", "origin", "feat/SYN-42")

        (work / "local.txt").write_text("local\n", encoding="utf-8")
        _git(work, "add", "local.txt")
        _git(work, "commit", "-m", "wip(SYN-42): local unpushed commit")
        feat_local_sha = _git(work, "rev-parse", "HEAD")

        rt = self.git_local.PluginRuntime(
            self.git_local.PLUGIN_ID, self.git_local.SOURCE_NS, self.git_local.DEFAULT_PRIVACY
        )
        snap = self.git_local.inspect_local_repo(work, sync_worktrees=False, sync_tags=False)
        self.assertIsNotNone(snap)
        events, _ = self.git_local.build_repo_events(rt, snap, now_override=1781520000000)
        by_sha = {ev["context"]["commit_sha"]: ev for ev in events if ev["kind"] == "commit"}

        self.assertEqual(by_sha[main_sha]["context"]["work_lifecycle"], "merged")
        self.assertTrue(by_sha[main_sha]["context"]["on_default_branch"])

        feat_ev_before = by_sha[feat_pushed_sha]
        self.assertTrue(feat_ev_before["context"]["pushed_to_origin"])
        self.assertFalse(feat_ev_before["context"]["on_default_branch"])
        self.assertEqual(feat_ev_before["context"]["work_lifecycle"], "in_progress")
        self.assertNotIn("pushed/merged", feat_ev_before["content"]["text"])
        self.assertIn("pushed-branch", feat_ev_before["content"]["text"])

        self.assertFalse(by_sha[feat_local_sha]["context"]["pushed_to_origin"])
        self.assertFalse(by_sha[feat_local_sha]["context"]["on_default_branch"])
        self.assertEqual(by_sha[feat_local_sha]["context"]["work_lifecycle"], "in_progress")

        # Merge into main and push origin/main -> same stable source_id now transitions to merged
        _git(work, "checkout", "main")
        _git(work, "merge", "--no-ff", "feat/SYN-42", "-m", "Merge branch feat/SYN-42")
        _git(work, "push", "origin", "main")

        snap_after = self.git_local.inspect_local_repo(work, sync_worktrees=False, sync_tags=False)
        self.assertIsNotNone(snap_after)
        events_after, _ = self.git_local.build_repo_events(rt, snap_after, now_override=1781520060000)
        by_sha_after = {ev["context"]["commit_sha"]: ev for ev in events_after if ev["kind"] == "commit"}
        feat_ev_after = by_sha_after[feat_pushed_sha]
        self.assertEqual(feat_ev_after["provenance"]["source_id"], feat_ev_before["provenance"]["source_id"])
        self.assertNotEqual(feat_ev_after["provenance"]["content_hash"], feat_ev_before["provenance"]["content_hash"])
        self.assertTrue(feat_ev_after["context"]["on_default_branch"])
        self.assertEqual(feat_ev_after["context"]["work_lifecycle"], "merged")

    def test_github_bot_and_scheduled_workflows_not_attributed_to_owner(self) -> None:
        rt = self.gh.PluginRuntime(self.gh.PLUGIN_ID, self.gh.SOURCE_NS, self.gh.DEFAULT_PRIVACY)
        fixed_now = 1781520000000
        runs = [
            {
                "id": 101,
                "name": "Nightly",
                "display_title": "Scheduled nightly check",
                "status": "completed",
                "conclusion": "success",
                "event": "schedule",
                "actor": {"login": "alice", "type": "User"},
                "head_branch": "main",
                "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "updated_at": "2026-06-15T10:00:00Z",
            },
            {
                "id": 102,
                "name": "CI",
                "display_title": "Bump deps",
                "status": "completed",
                "conclusion": "failure",
                "event": "pull_request",
                "actor": {"login": "dependabot[bot]", "type": "Bot"},
                "head_branch": "dependabot/npm",
                "head_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "updated_at": "2026-06-15T10:10:00Z",
            },
            {
                "id": 103,
                "name": "CI",
                "display_title": "Manual push",
                "status": "completed",
                "conclusion": "success",
                "event": "push",
                "actor": {"login": "alice", "type": "User"},
                "head_branch": "main",
                "head_sha": "cccccccccccccccccccccccccccccccccccccccc",
                "updated_at": "2026-06-15T10:20:00Z",
            },
            {
                "id": 104,
                "name": "Nightly",
                "display_title": "Scheduled nightly failure",
                "status": "completed",
                "conclusion": "failure",
                "event": "schedule",
                "actor": {"login": "alice", "type": "User"},
                "head_branch": "main",
                "head_sha": "dddddddddddddddddddddddddddddddddddddddd",
                "updated_at": "2026-06-15T10:25:00Z",
            },
            {
                "id": 105,
                "name": "CI",
                "display_title": "Owner PR failure",
                "status": "completed",
                "conclusion": "failure",
                "event": "pull_request",
                "actor": {"login": "alice", "type": "User"},
                "head_branch": "feat/SYN-42",
                "head_sha": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "updated_at": "2026-06-15T10:30:00Z",
            },
            {
                "id": 106,
                "name": "CI",
                "display_title": "Bot run in progress",
                "status": "in_progress",
                "conclusion": "",
                "event": "pull_request",
                "actor": {"login": "dependabot[bot]", "type": "Bot"},
                "head_branch": "dependabot/pip",
                "head_sha": "ffffffffffffffffffffffffffffffffffffffff",
                "updated_at": "2026-06-15T10:35:00Z",
            },
        ]
        events = self.gh.build_workflow_run_events(
            rt, runs, repo_override="example-org/core", now_override=fixed_now
        )
        by_id = {ev["context"]["run_id"]: ev for ev in events}

        self.assertNotEqual(by_id[101]["actor"], "owner")
        self.assertNotEqual(by_id[101]["actor"], "alice")
        self.assertTrue(by_id[101]["context"]["is_automated"])
        self.assertEqual(by_id[101]["signal_hint"], "low")
        self.assertEqual(by_id[101]["provenance"]["source_id"], "gh:workflow_run:example-org/core#101")

        self.assertEqual(by_id[102]["actor"], "dependabot[bot]")
        self.assertNotEqual(by_id[102]["actor"], "owner")
        self.assertTrue(by_id[102]["context"]["is_automated"])
        self.assertEqual(by_id[102]["context"]["work_lifecycle"], "blocked")
        self.assertEqual(by_id[102]["signal_hint"], "low")

        self.assertEqual(by_id[103]["actor"], "alice")
        self.assertFalse(by_id[103]["context"]["is_automated"])
        self.assertEqual(by_id[103]["signal_hint"], "normal")

        self.assertEqual(by_id[104]["actor"], "github-actions[bot]")
        self.assertTrue(by_id[104]["context"]["is_automated"])
        self.assertEqual(by_id[104]["context"]["work_lifecycle"], "blocked")
        self.assertEqual(by_id[104]["signal_hint"], "low")

        self.assertEqual(by_id[105]["actor"], "alice")
        self.assertFalse(by_id[105]["context"]["is_automated"])
        self.assertEqual(by_id[105]["context"]["work_lifecycle"], "blocked")
        self.assertEqual(by_id[105]["signal_hint"], "high")

        self.assertEqual(by_id[106]["actor"], "dependabot[bot]")
        self.assertTrue(by_id[106]["context"]["is_automated"])
        self.assertEqual(by_id[106]["signal_hint"], "low")

    def test_github_passive_star_is_low_signal(self) -> None:
        rt = self.gh.PluginRuntime(self.gh.PLUGIN_ID, self.gh.SOURCE_NS, self.gh.DEFAULT_PRIVACY)
        items = [
            {
                "starred_at": "2026-06-15T09:00:00Z",
                "repo": {
                    "full_name": "example-org/useful-tool",
                    "description": "Synthetic benchmark repository",
                    "language": "Python",
                    "html_url": "https://github.com/example-org/useful-tool",
                    "topics": ["cli", "tools"],
                },
            }
        ]
        events = self.gh.build_star_events(rt, items, now_override=1781520000000)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["signal_hint"], "low")
        self.assertEqual(events[0]["context"]["signal_hint"], "low")
        self.assertEqual(events[0]["provenance"]["source_id"], "gh:star:example-org/useful-tool")

    def test_unknown_deployment_environment_is_not_classified_as_production(self) -> None:
        rt = self.releases.PluginRuntime(
            self.releases.PLUGIN_ID, self.releases.SOURCE_NS, self.releases.DEFAULT_PRIVACY
        )
        fixed_now = 1781520000000

        gh_events = self.releases.build_github_deployment_events(
            rt,
            [
                {
                    "id": 501,
                    "repo": "example-org/app",
                    "environment": "",
                    "ref": "main",
                    "sha": "dddddddddddddddddddddddddddddddddddddddd",
                    "state": "success",
                    "updated_at": "2026-06-15T10:00:00Z",
                },
                {
                    "id": 502,
                    "repo": "example-org/app",
                    "environment": "production",
                    "ref": "main",
                    "sha": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "state": "success",
                    "updated_at": "2026-06-15T10:05:00Z",
                },
            ],
            now_override=fixed_now,
        )
        by_dep = {ev["context"]["deployment_id"]: ev for ev in gh_events}
        self.assertEqual(by_dep[501]["context"]["environment"], "unknown")
        self.assertFalse(by_dep[501]["context"]["is_production"])
        self.assertEqual(by_dep[501]["context"]["work_lifecycle"], "deployed")
        self.assertTrue(by_dep[502]["context"]["is_production"])
        self.assertEqual(by_dep[502]["context"]["work_lifecycle"], "released")

        man_events = self.releases.build_manifest_release_events(
            rt,
            [
                {
                    "project": "example-app",
                    "version": "v1.2.3",
                    "status": "released",
                    "published_at": "2026-06-15T10:00:00Z",
                }
            ],
            now_override=fixed_now,
        )
        self.assertEqual(len(man_events), 1)
        self.assertEqual(man_events[0]["context"]["environment"], "unknown")
        self.assertFalse(man_events[0]["context"]["is_production"])
        self.assertEqual(man_events[0]["context"]["work_lifecycle"], "deployed")
        pending = self.releases.build_manifest_release_events(
            rt, [{"project": "example", "version": "1.0", "environment": "production"}], now_override=fixed_now
        )
        self.assertNotIn(pending[0]["context"]["work_lifecycle"], ("released", "deployed"))
        deployments = self.releases.build_vercel_deployment_events(
            rt, [{"uid": "a", "readyState": "READY"}, {"uid": "b", "target": "production"},
                 {"uid": "c", "target": "custom", "readyState": "READY"},
                 {"uid": "d", "customEnvironment": {"slug": "qa"}, "readyState": "READY"}],
            now_override=fixed_now,
        )
        self.assertEqual(
            [row["context"]["work_lifecycle"] for row in deployments],
            ["deployed", "in_progress", "deployed", "deployed_preview"],
        )

        def fake_run(cmd, timeout_s=10.0):
            if "deployments?per_page=5" in cmd[-1]:
                return 0, json.dumps([{"id": 601, "ref": "main", "sha": "1234567890ab", "environment": None}]), ""
            if "statuses?per_page=1" in cmd[-1]:
                return 0, json.dumps([{"state": "success"}]), ""
            return 1, "", "unexpected"

        with mock.patch.object(self.releases.shutil, "which", return_value="/usr/bin/gh"), mock.patch.object(
            self.releases, "run_cmd_safe", side_effect=fake_run
        ):
            items, notes = self.releases._query_github_deployments(["example-org/app"], max_repos=1)
        self.assertEqual(notes, [])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["environment"], "unknown")


if __name__ == "__main__":
    unittest.main()
