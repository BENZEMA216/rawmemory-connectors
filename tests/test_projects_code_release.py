"""Synthetic tests for 03 Projects, Tickets, Code & Release connectors.

Covers:
  - Upgraded `rawmemory-connector-github`: PR draft/merged lifecycle, default-branch commits, CI runs, releases, rate_cap truncation
  - New `rawmemory-connector-linear`: Issues (`SYN-xxx`), Blocked/On Hold states, projects, milestones, auto fallback, rate_cap truncation
  - New `rawmemory-connector-git-local`: real temp `git init` repo + linked worktree dedup, local tag non-released guard, worktree cap & stale branch/worktree closure
  - New `rawmemory-connector-releases`: preview vs production shipping boundary, optional CLI non-blocking sync, `vercel --non-interactive`, real `asc status` JSON sections
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_delivery_and_release import load


class TestProjectsCodeReleaseConnectors(unittest.TestCase):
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
        self.verifier = load("verify_03", "scripts/verify_and_pack.py")
        self.gh = load("gh_03", "plugins/rawmemory-connector-github/scripts/sync.py")
        self.linear = load("linear_03", "plugins/rawmemory-connector-linear/scripts/sync.py")
        self.git_local = load("git_local_03", "plugins/rawmemory-connector-git-local/scripts/sync.py")
        self.releases = load("releases_03", "plugins/rawmemory-connector-releases/scripts/sync.py")

    def test_private_work_defaults_to_local_until_owner_opts_in(self) -> None:
        for mod in (self.linear, self.git_local, self.releases):
            with self.subTest(plugin=mod.PLUGIN_ID):
                path = Path(mod.__file__).parents[1] / "manifest.json"
                self.assertEqual(json.loads(path.read_text())["default_privacy"], "local_only")
                self.assertEqual(mod.DEFAULT_PRIVACY, "local_only")
                rt = mod.PluginRuntime(mod.PLUGIN_ID, mod.SOURCE_NS, mod.DEFAULT_PRIVACY)
                self.assertEqual(rt.effective_privacy, "local_only")
                with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"}):
                    explicit = mod.PluginRuntime(mod.PLUGIN_ID, mod.SOURCE_NS, mod.DEFAULT_PRIVACY)
                    self.assertEqual(explicit.effective_privacy, "shareable")

    def _run_sync(self, mod, config):
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        captured = []

        def ack(_rt, events, **kwargs):
            captured.extend(events)
            return {
                "submitted": len(events),
                "created": len(events),
                "updated": 0,
                "existing": 0,
                "deleted_skipped": 0,
            }

        out = io.StringIO()
        with mock.patch.object(mod.PluginRuntime, "post_events", ack), mock.patch.object(
            sys, "argv", ["sync.py"]
        ), redirect_stdout(out):
            self.assertEqual(mod.main(), 0)
        return json.loads(out.getvalue()), captured

    def test_github_lifecycle_commits_ci_releases_project_map_and_truncation(self) -> None:
        sandbox = self.verifier._StandaloneSandboxServer()
        sandbox.start()
        self.addCleanup(sandbox.stop)
        os.environ["RAW_MEMORY_WORKBENCH_URL"] = sandbox.base_url

        rt = self.gh.PluginRuntime(self.gh.PLUGIN_ID, self.gh.SOURCE_NS, self.gh.DEFAULT_PRIVACY)
        fixed_now = 1781520000000  # 2026-06-15T10:40:00Z
        pmap = self.gh.parse_project_map(["example-org/core=unified-core"])

        # PR transitions draft -> merged with same source_id and project_map applied
        pr_draft = {
            "number": 55,
            "title": "feat: rollout SYN-202",
            "body": "Work in progress",
            "state": "OPEN",
            "isDraft": True,
            "updatedAt": "2026-06-15T09:00:00Z",
            "repository": {"nameWithOwner": "example-org/core"},
        }
        pr_merged = dict(
            pr_draft,
            state="MERGED",
            isDraft=False,
            closedAt="2026-06-15T10:00:00Z",
            updatedAt="2026-06-15T10:00:00Z",
        )
        ev_pr1 = self.gh.build_pr_events(rt, [pr_draft], project_map=pmap, now_override=fixed_now)[0]
        ev_pr2 = self.gh.build_pr_events(rt, [pr_merged], project_map=pmap, now_override=fixed_now)[0]
        self.assertEqual(ev_pr1["project_hint"], "unified-core")
        self.assertEqual(ev_pr1["context"]["work_lifecycle"], "in_progress")
        self.assertEqual(ev_pr1["context"]["pr_phase"], "draft")
        self.assertIn("issue:SYN-202", ev_pr1["anchors"])
        self.assertGreater(ev_pr1["valid_until"], fixed_now)
        self.assertEqual(ev_pr2["context"]["work_lifecycle"], "merged")
        self.assertLess(ev_pr2["valid_until"], fixed_now)
        self.assertEqual(ev_pr1["provenance"]["source_id"], ev_pr2["provenance"]["source_id"])
        self.assertNotEqual(ev_pr1["provenance"]["content_hash"], ev_pr2["provenance"]["content_hash"])

        # Default-branch GitHub commits emit work_lifecycle="merged" (never inflating in_progress), no valid_until, fallback actor
        commit_ev = self.gh.build_commit_events(
            rt,
            [
                {
                    "sha": "1234567890abcdef1234567890abcdef12345678",
                    "repository": {"fullName": "example-org/core"},
                    "author": {},
                    "commit": {
                        "message": "fix: resolve SYN-202 edge case",
                        "committer": {"name": "Fallback Dev", "date": "2026-05-01T09:10:00Z"},
                    },
                }
            ],
            project_map=pmap,
            now_override=fixed_now,
        )[0]
        self.assertEqual(commit_ev["actor"], "Fallback Dev")
        self.assertEqual(commit_ev["context"]["work_lifecycle"], "merged")
        self.assertTrue(commit_ev["context"]["default_branch_commit"])
        self.assertEqual(commit_ev["project_hint"], "unified-core")
        self.assertNotIn("valid_until", commit_ev)

        # CI failure anchored to t_start + 72h so ancient failures expire naturally
        old_run_fail = {
            "id": 443,
            "name": "Tests",
            "display_title": "Old run",
            "status": "completed",
            "conclusion": "failure",
            "head_branch": "chore/node-22",
            "head_sha": "1234567890abcdef",
            "updated_at": "2025-01-01T00:00:00Z",
            "repository": {"full_name": "example-org/core"},
        }
        ev_old_fail = self.gh.build_workflow_run_events(rt, [old_run_fail], now_override=fixed_now)[0]
        self.assertLess(ev_old_fail["valid_until"], fixed_now)
        self.assertNotIn("issue:NODE-22", ev_old_fail["anchors"])

        # Recent CI failure stays live; passing run expires
        run_fail = {
            "id": 444,
            "name": "Tests",
            "display_title": "SYN-202",
            "status": "completed",
            "conclusion": "failure",
            "head_branch": "feat/syn-202",
            "head_sha": "1234567890abcdef",
            "updated_at": "2026-06-15T09:15:00Z",
            "repository": {"full_name": "example-org/core"},
        }
        run_pass = dict(run_fail, conclusion="success", updated_at="2026-06-15T09:25:00Z")
        ev_run_fail = self.gh.build_workflow_run_events(rt, [run_fail], project_map=pmap, now_override=fixed_now)[0]
        ev_run_pass = self.gh.build_workflow_run_events(rt, [run_pass], project_map=pmap, now_override=fixed_now)[0]
        self.assertEqual(ev_run_fail["context"]["work_lifecycle"], "blocked")
        self.assertEqual(ev_run_fail["signal_hint"], "high")
        self.assertGreater(ev_run_fail["valid_until"], fixed_now)
        self.assertEqual(ev_run_pass["context"]["work_lifecycle"], "tested")
        self.assertEqual(ev_run_pass["signal_hint"], "normal")
        self.assertLess(ev_run_pass["valid_until"], fixed_now)

        # Untagged draft release -> tagged published release keeps same numeric source_id
        rel_draft = {
            "id": 91,
            "tag_name": "",
            "name": "Upcoming v1.0.0",
            "draft": True,
            "prerelease": False,
            "updated_at": "2026-06-15T09:30:00Z",
            "repository": {"full_name": "example-org/core"},
        }
        rel_pub = dict(rel_draft, tag_name="v1.0.0", draft=False, published_at="2026-06-15T10:30:00Z")
        ev_rel_draft = self.gh.build_release_events(rt, [rel_draft], project_map=pmap, now_override=fixed_now)[0]
        ev_rel_pub = self.gh.build_release_events(rt, [rel_pub], project_map=pmap, now_override=fixed_now)[0]
        self.assertEqual(ev_rel_draft["provenance"]["source_id"], "gh:release:example-org/core#91")
        self.assertEqual(ev_rel_draft["provenance"]["source_id"], ev_rel_pub["provenance"]["source_id"])

        # 3-pass sandbox verification
        p1 = rt.post_events([ev_pr1, ev_run_fail, ev_rel_draft, commit_ev])
        self.assertEqual((p1["created"], p1["updated"]), (4, 0))
        p2 = rt.post_events([ev_pr1, ev_run_fail, ev_rel_draft, commit_ev])
        self.assertEqual((p2["created"], p2["updated"], p2["existing"]), (0, 0, 4))
        p3 = rt.post_events([ev_pr2, ev_run_pass, ev_rel_pub])
        self.assertEqual((p3["created"], p3["updated"]), (0, 3))

        # Rate-cap truncation emits explicit note and accurate submitted counts
        many_issues = [
            {
                "number": i,
                "title": f"Issue {i} for verification",
                "state": "OPEN",
                "updatedAt": "2026-06-15T09:00:00Z",
                "repository": {"nameWithOwner": "example-org/core"},
            }
            for i in range(1, 6)
        ]
        orig_init = self.gh.PluginRuntime.__init__

        def capped_init(self_rt, *a, **kw):
            orig_init(self_rt, *a, **kw)
            self_rt.rate_cap = 2

        with mock.patch.object(self.gh.PluginRuntime, "__init__", capped_init), \
                mock.patch.object(self.gh.shutil, "which", return_value="gh"), \
                mock.patch.object(self.gh, "_gh_json", return_value=many_issues):
            delivered = set()
            for _ in range(3):
                rep_cap, evs_cap = self._run_sync(
                    self.gh,
                    {
                        "sync_prs": False,
                        "sync_issues": True,
                        "sync_commits": False,
                        "sync_workflows": False,
                        "sync_releases": False,
                        "sync_stars": False,
                    },
                )
                delivered.update(ev["provenance"]["source_id"] for ev in evs_cap)
                many_issues.reverse()
            self.assertEqual(len(delivered), 5)
        self.assertEqual(rep_cap["status"], "degraded")
        self.assertEqual(rep_cap["capture_health"], {"fetched": 5})
        self.assertEqual(len(evs_cap), 2)
        self.assertEqual(rep_cap["counts"]["issues"], 2)
        self.assertEqual(rep_cap["truncated_count"], 3)
        self.assertIn("rate_cap_truncated:3", rep_cap["notes"])

    def test_linear_connector_lifecycle_blocked_fallback_and_milestones(self) -> None:
        sandbox = self.verifier._StandaloneSandboxServer()
        sandbox.start()
        self.addCleanup(sandbox.stop)
        os.environ["RAW_MEMORY_WORKBENCH_URL"] = sandbox.base_url

        rt = self.linear.PluginRuntime(self.linear.PLUGIN_ID, self.linear.SOURCE_NS, self.linear.DEFAULT_PRIVACY)
        fixed_now = 1781520000000
        pmap = self.linear.parse_project_map(["SYN=unified-core"])

        iss_in_prog = {
            "id": "lin-1",
            "identifier": "SYN-308",
            "title": "Slim L1 index",
            "description": "Repo: https://github.com/example-org/core",
            "priority": 2,
            "branchName": "feat/syn-308-slim",
            "updatedAt": "2026-06-15T09:00:00Z",
            "state": {"name": "In Progress", "type": "started"},
            "team": {"key": "SYN", "name": "Synthetic"},
            "project": {"id": "p1", "name": "Engine", "slugId": "engine"},
            "labels": {"nodes": [{"name": "core"}]},
        }
        iss_blocked = dict(iss_in_prog, id="lin-b1", identifier="SYN-309", state={"name": "Blocked", "type": "started"})
        iss_on_hold = dict(iss_in_prog, id="lin-b2", identifier="SYN-310", state="On Hold")
        iss_plain_review = dict(iss_in_prog, state="In Review", updatedAt="2026-06-15T09:30:00Z")
        iss_done = dict(
            iss_in_prog,
            state={"name": "Done", "type": "completed"},
            completedAt="2026-06-15T10:00:00Z",
            updatedAt="2026-06-15T10:00:00Z",
        )
        iss_no_team = {"id": "lin-x", "title": "Orphan issue", "state": "Todo"}

        evs_filtered = self.linear.build_issue_events(
            rt,
            [iss_in_prog, iss_blocked, iss_on_hold, iss_no_team],
            team_filter=["SYN"],
            project_map=pmap,
            now_override=fixed_now,
        )
        self.assertEqual(len(evs_filtered), 3)
        by_id = {e["context"]["identifier"]: e for e in evs_filtered}
        self.assertEqual(by_id["SYN-308"]["context"]["work_lifecycle"], "in_progress")
        self.assertEqual(by_id["SYN-309"]["context"]["work_lifecycle"], "blocked")
        self.assertEqual(by_id["SYN-309"]["context"]["state"], "blocked")
        self.assertEqual(by_id["SYN-310"]["context"]["work_lifecycle"], "blocked")

        e2_ev = self.linear.build_issue_events(rt, [iss_plain_review], project_map=pmap, now_override=fixed_now)[0]
        e3_ev = self.linear.build_issue_events(rt, [iss_done], project_map=pmap, now_override=fixed_now)[0]
        self.assertEqual(e2_ev["context"]["work_lifecycle"], "submitted_review")
        self.assertEqual(e3_ev["context"]["work_lifecycle"], "completed")
        self.assertLess(e3_ev["valid_until"], fixed_now)

        # Milestone t_start uses project updatedAt so pulling targetDate earlier doesn't regress t_start
        proj_v1 = {
            "id": "p1",
            "name": "Engine",
            "slugId": "engine",
            "state": {"name": "Started", "type": "started"},
            "updatedAt": "2026-06-15T09:00:00Z",
            "teams": {"nodes": [{"key": "SYN"}]},
            "projectMilestones": {"nodes": [{"id": "m1", "name": "Beta", "targetDate": "2026-07-15"}]},
        }
        proj_v2 = dict(
            proj_v1,
            updatedAt="2026-06-15T10:00:00Z",
            projectMilestones={"nodes": [{"id": "m1", "name": "Beta", "targetDate": "2026-07-01"}]},
        )
        _, ms1 = self.linear.build_project_and_milestone_events(rt, [proj_v1, proj_v1], team_filter=["SYN"], now_override=fixed_now)
        _, ms2 = self.linear.build_project_and_milestone_events(rt, [proj_v2], team_filter=["SYN"], now_override=fixed_now)
        self.assertEqual(len(ms1), 1)
        self.assertGreater(ms2[0]["t_start"], ms1[0]["t_start"])

        # 3-pass update proof
        self.assertEqual(rt.post_events([by_id["SYN-308"], ms1[0]])["created"], 2)
        self.assertEqual(rt.post_events([by_id["SYN-308"], ms1[0]])["existing"], 2)
        self.assertEqual(rt.post_events([e2_ev, ms2[0]])["updated"], 2)
        self.assertEqual(rt.post_events([e3_ev])["updated"], 1)

        # auth_mode="auto" falls back to orca_cli when linear CLI is installed but unauthenticated
        with mock.patch.object(self.linear.shutil, "which", return_value="/usr/bin/stub"), \
                mock.patch.object(self.linear, "_query_linear_cli", return_value=(None, "auth_required")), \
                mock.patch.object(self.linear, "_query_orca_linear", return_value=([iss_in_prog], [], [])):
            report, evs = self._run_sync(self.linear, {"auth_mode": "auto"})
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["backend"], "orca_cli")
        self.assertEqual(len(evs), 1)

    def test_git_local_real_repo_dedup_unpushed_tags_cap_and_worktree_removal_cleanup(self) -> None:
        ws_root = self.root / "ws"
        repo = ws_root / "sample-service"
        wt2 = ws_root / "sample-service-wt2"
        repo.mkdir(parents=True)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Example Dev",
            "GIT_AUTHOR_EMAIL": "dev@example.invalid",
            "GIT_COMMITTER_NAME": "Example Dev",
            "GIT_COMMITTER_EMAIL": "dev@example.invalid",
        }

        def _g(cwd: Path, *args):
            subprocess.run(["git", "-C", str(cwd), *args], check=True, env=git_env, capture_output=True)

        _g(repo, "init", "-b", "main")
        _g(repo, "remote", "add", "origin", "https://user:secretpass@github.com/Example-Org/Sample-Service.git")
        (repo / "README.md").write_text("# Sample Service\n", encoding="utf-8")
        _g(repo, "add", "README.md")
        _g(repo, "commit", "-m", "feat: initial service setup (SYN-401)")
        _g(repo, "tag", "-a", "v0.1.0-beta.1", "-m", "Beta preview")
        _g(repo, "tag", "-a", "v1.0.0-source", "-m", "Local stable tag (not pushed)")
        _g(repo, "worktree", "add", "-b", "feat/syn-402-worktree", str(wt2))
        (wt2 / "feature.py").write_text("x = 1\n", encoding="utf-8")
        _g(wt2, "add", "feature.py")
        _g(wt2, "commit", "-m", "feat: sibling branch commit for SYN-402")
        (wt2 / "dirty.py").write_text("print('dirty')\n", encoding="utf-8")

        fake_orca = {
            str(wt2.resolve()): {
                "path": str(wt2.resolve()),
                "workspaceStatus": "in_progress",
                "isArchived": False,
                "linkedLinearIssue": {"identifier": "SYN-402"},
                "linkedPR": {"number": 88, "url": "https://github.com/example-org/sample-service/pull/88"},
            }
        }
        with mock.patch.object(self.git_local, "query_orca_worktrees", return_value=(fake_orca, None)):
            report, events = self._run_sync(
                self.git_local,
                {"scan_roots": [str(ws_root)], "sync_orca_worktrees": True, "project_map": ["sample-service=core-svc"]},
            )

        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["counts"]["repos"], 1)
        sids = [e["provenance"]["source_id"] for e in events]
        self.assertEqual(len(sids), len(set(sids)))
        serialized = json.dumps(events, ensure_ascii=False)
        self.assertNotIn("secretpass", serialized)
        self.assertNotIn(str(self.root), serialized)

        # Unpushed local tags NEVER claim `released`!
        tags_by_name = {e["context"]["tag_name"]: e["context"] for e in events if e["kind"] == "release_tag"}
        self.assertEqual(tags_by_name["v1.0.0-source"]["work_lifecycle"], "merged")
        self.assertEqual(tags_by_name["v1.0.0-source"]["state"], "local_tag")
        self.assertFalse(tags_by_name["v1.0.0-source"]["pushed_to_origin"])
        self.assertTrue(tags_by_name["v1.0.0-source"]["local_tag_only"])
        self.assertEqual(tags_by_name["v0.1.0-beta.1"]["work_lifecycle"], "in_progress")

        # Worktree cap explicitly notes truncation when max_worktrees_per_repo=1
        with mock.patch.object(self.git_local, "query_orca_worktrees", return_value=({}, None)):
            rep_trunc, _ = self._run_sync(
                self.git_local,
                {"repo_paths": [str(repo)], "max_worktrees_per_repo": "1"},
            )
        self.assertIn("worktrees_truncated:1", rep_trunc["notes"])
        self.assertEqual(rep_trunc["status"], "ok")

        # Removing wt2 triggers immediate closure event for the old worktree source_id!
        wt2_sid = next(
            e["provenance"]["source_id"]
            for e in events
            if e["kind"] == "worktree" and e["context"]["branch"] == "feat/syn-402-worktree"
        )
        _g(repo, "worktree", "remove", "--force", str(wt2))
        with mock.patch.object(self.git_local, "query_orca_worktrees", return_value=({}, None)):
            rep_after, evs_after = self._run_sync(
                self.git_local,
                {"repo_paths": [str(repo)], "sync_orca_worktrees": False},
            )
        self.assertEqual(rep_after["status"], "ok")
        self.assertEqual(rep_after["counts"]["closed_worktrees"], 1)
        closed_ev = next(e for e in evs_after if e["provenance"]["source_id"] == wt2_sid)
        self.assertEqual(closed_ev["context"]["state"], "closed")
        self.assertEqual(closed_ev["context"]["work_lifecycle"], "closed")
        self.assertLess(closed_ev["valid_until"], self.git_local.now_ms())

    def test_releases_preview_prod_optional_cli_health_vercel_flags_and_asc_sections(self) -> None:
        rt = self.releases.PluginRuntime(self.releases.PLUGIN_ID, self.releases.SOURCE_NS, self.releases.DEFAULT_PRIVACY)
        fixed_now = 1781520000000
        pmap = self.releases.parse_project_map(["com.example.mobile=mobile-app", "example-web=mobile-app"])

        # 1. Preview / staging vs production lifecycle boundaries across GitHub, Vercel, Manifests
        gh_stage = self.releases.build_github_deployment_events(
            rt,
            [{"id": 1, "repo": "example-org/core", "environment": "staging", "state": "success", "updated_at": "2026-06-15T09:00:00Z"}],
            now_override=fixed_now,
        )[0]
        gh_prod = self.releases.build_github_deployment_events(
            rt,
            [{"id": 2, "repo": "example-org/core", "environment": "production", "state": "success", "updated_at": "2026-06-15T09:00:00Z"}],
            now_override=fixed_now,
        )[0]
        self.assertEqual(gh_stage["context"]["work_lifecycle"], "deployed_preview")
        self.assertFalse(gh_stage["context"]["is_production"])
        self.assertEqual(gh_prod["context"]["work_lifecycle"], "released")
        self.assertTrue(gh_prod["context"]["is_production"])

        vc_items = [
            {"uid": "d1", "name": "example-web", "url": "prev.example.invalid", "target": "preview", "readyState": "READY", "createdAt": "2026-06-15T08:00:00Z"},
            {"uid": "d2", "name": "example-web", "url": "prod.example.invalid", "target": "production", "readyState": "READY", "createdAt": "2026-06-15T09:00:00Z"},
            {"uid": "d_old", "name": "example-web", "url": "old.example.invalid", "target": "production", "readyState": "ERROR", "createdAt": "2025-01-01T00:00:00Z"},
            {"uid": "d_new", "name": "example-web", "url": "new.example.invalid", "target": "production", "readyState": "ERROR", "createdAt": "2026-06-15T09:30:00Z"},
        ]
        vc_evs = self.releases.build_vercel_deployment_events(rt, vc_items, project_map=pmap, now_override=fixed_now)
        self.assertEqual([e["context"]["work_lifecycle"] for e in vc_evs], ["deployed_preview", "released", "blocked", "blocked"])
        self.assertFalse(vc_evs[0]["context"]["is_production"])
        self.assertTrue(vc_evs[1]["context"]["is_production"])
        self.assertLess(vc_evs[2]["valid_until"], fixed_now)
        self.assertGreater(vc_evs[3]["valid_until"], fixed_now)

        # 2. Compatibility with the older sectioned dashboard.
        asc_sectioned = {
            "app": {"id": "670001", "name": "Mobile", "bundleId": "com.example.mobile"},
            "appstore": {
                "liveVersion": {"versionString": "1.9.0", "appStoreState": "READY_FOR_SALE", "platform": "IOS", "updatedAt": "2026-06-01T00:00:00Z"},
                "editVersion": {"versionString": "2.0.0", "appStoreState": "WAITING_FOR_REVIEW", "platform": "IOS", "updatedAt": "2026-06-15T09:00:00Z"},
            },
            "submission": {"latest": {"state": "IN_REVIEW", "versionString": "2.0.0", "submittedDate": "2026-06-15T09:10:00Z"}},
            "builds": {"latest": {"version": "2.0.0", "buildNumber": "42", "processingState": "PROCESSING_EXCEPTION", "uploadedDate": "2026-06-15T08:00:00Z"}},
            "testflight": {"latest": {"version": "2.0.0", "buildNumber": "43", "internalState": "READY_FOR_BETA_TESTING", "uploadedDate": "2026-06-15T08:30:00Z"}},
        }
        parsed_asc = self.releases.parse_asc_status_payload(asc_sectioned)
        asc_evs = self.releases.build_appstore_events(rt, parsed_asc, project_map=pmap, now_override=fixed_now)
        states_found = {(e["context"]["channel"], e["context"]["raw_state"], e["context"]["work_lifecycle"]) for e in asc_evs}
        # The version is eligible to distribute. Regional availability is a separate check.
        self.assertIn(("app_store", "READY_FOR_SALE", "in_progress"), states_found)
        self.assertFalse(any(e["context"]["availability_verified"] for e in asc_evs))
        self.assertIn(("app_store", "WAITING_FOR_REVIEW", "submitted_review"), states_found)
        self.assertIn(("testflight", "PROCESSING_EXCEPTION", "blocked"), states_found)
        self.assertIn(("testflight", "READY_FOR_BETA_TESTING", "in_progress"), states_found)

        # 3. `vercel ls` passes `--non-interactive` and explicit project
        with mock.patch.object(self.releases.shutil, "which", return_value="vercel"), \
                mock.patch.object(self.releases, "run_cmd_safe", return_value=(0, json.dumps({"deployments": []}), "")) as run_m:
            _, v_notes = self.releases._query_vercel_deployments(["example-web"])
        self.assertEqual(v_notes, [])
        called_cmd = run_m.call_args[0][0]
        self.assertIn("--non-interactive", called_cmd)
        self.assertIn("example-web", called_cmd)

        # 4. Optional vercel/asc missing while local manifest succeeds -> status="ok" & last_sync_ms > 0!
        man_dir = self.root / "manifests"
        man_dir.mkdir()
        (man_dir / "RELEASE_MANIFEST.json").write_text(
            json.dumps({"project": "mobile-app", "version": "v2.0.0", "environment": "production", "status": "released"}),
            encoding="utf-8",
        )
        with mock.patch.object(self.releases.shutil, "which", return_value=None):
            rep_ok, evs_ok = self._run_sync(
                self.releases,
                {
                    "sync_github_deployments": False,
                    "sync_vercel": True,
                    "sync_appstore_connect": True,
                    "sync_release_manifests": True,
                    "manifest_dirs": [str(man_dir)],
                },
            )
        self.assertEqual(rep_ok["status"], "ok")
        self.assertIn("vercel_cli_not_installed", rep_ok["notes"])
        self.assertIn("asc_cli_not_installed", rep_ok["notes"])
        self.assertEqual(len(evs_ok), 1)
        ckpt = json.loads((self.root / "state/checkpoint.json").read_text(encoding="utf-8"))
        self.assertGreater(ckpt["last_sync_ms"], 0)

        # Explicitly configured vercel_projects with missing CLI MUST report degraded
        with mock.patch.object(self.releases.shutil, "which", return_value=None):
            rep_deg, _ = self._run_sync(
                self.releases,
                {
                    "sync_github_deployments": False,
                    "sync_vercel": True,
                    "vercel_projects": ["example-web"],
                    "sync_appstore_connect": False,
                    "sync_release_manifests": True,
                    "manifest_dirs": [str(man_dir)],
                },
            )
        self.assertEqual(rep_deg["status"], "degraded")


if __name__ == "__main__":
    unittest.main()
