"""Exercise the owner audit with synthetic pages. Never access a personal account."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from test_delivery_and_release import load

ref = load("github_reference", "scripts/github_reference.py")
sync = load("github_sync_for_reference", "plugins/rawmemory-connector-github/scripts/sync.py")
USER = {"id": 7, "login": "actor"}
DATE = "2025-01-01T00:00:00Z"
FIRST = ref._stamp(DATE)
LAST = FIRST + 1999
FEEDS = {f"sync_{f}": False for f in ("prs", "issues", "commits", *ref.OTHERS)}
REPO = "test/alpha"


def page(rows, count=None, incomplete=False):
    return {"total_count": len(rows) if count is None else count,
            "incomplete_results": incomplete, "items": rows}


def issue(n=1, **changes):
    return {"number": n, "title": "Acer test", "body": "CanaryText", "user": USER, "state": "open",
                   "repository_url": f"https://api.github.com/repos/{REPO}", "updated_at": DATE, **changes}


def commit(n=1):
    return {"repository": {"full_name": REPO}, "sha": f"{n:012x}" + "c" * 28,
                "author": USER, "commit": {"message": "Pulsar\n\nExample fixes", "committer": {"date": DATE}}}


def run(stub, flags=None, **kwargs):
    def get(args, body=None):
        if args[0] == "user":
            return USER.copy()
        return stub(args, body)
    return ref.inventory({**FEEDS, **(flags or {"sync_issues": True})}, FIRST, LAST, get, **kwargs)


class SearchTests(unittest.TestCase):
    def test_exact_utc_partitions_recheck_identity_and_total(self):
        calls = []
        def provider(args, q):
            calls.append(q)
            self.assertEqual(args[0], "search/issues")
            self.assertFalse(any(arg.startswith("page=") for arg in args))
            newer = [issue(i, updated_at="2025-01-01T00:00:01Z") for i in range(1, 97)]
            older = [issue(i) for i in range(97, 102)]
            rows = ([] if q.endswith("00Z") else newer) + ([] if "01Z.." in q else older)
            return page(rows[:100], len(rows))
        doc, summary = run(provider)
        self.assertEqual(len(calls), 4)
        self.assertTrue(doc["complete"])
        self.assertEqual(doc["total"], 101)
        self.assertEqual(summary["feeds"]["issues"]["beyond_sync_limit"], 71)
        self.assertEqual(len({item["key"] for item in doc["items"]}), 101)
        for sensitive in ("actor", "Acer", "CanaryText", REPO, "gh:issue"):
            self.assertNotIn(sensitive, json.dumps([doc, summary]))

    def test_over_cap_second_remains_partial(self):
        doc, summary = run(lambda a, q: page([issue(i + 1) for i in range(100)], 101))
        self.assertFalse(doc["complete"])
        self.assertIn("single_second_cap", summary["feeds"]["issues"]["limits"])

    def test_native_search_gt_1000_with_incomplete_root_time_slices(self):
        calls = []
        def provider(args, query=None):
            if args[0] == "user":
                return USER
            start, end = query.split("committer-date:")[1].split("..")
            lo, hi = (ref._stamp(v) - FIRST for v in (start, end))
            lo, hi = lo // 1000, hi // 1000
            calls.append((lo, hi))
            rows = []
            for i in range(hi, max(lo - 1, hi - 100), -1):
                obj = commit(i + 1)
                obj["commit"]["committer"]["date"] = ref._iso(FIRST // 1000 + i)
                rows.append(obj)
            return page(rows, hi - lo + 1, hi - lo > 1000)
        doc, stats = ref.inventory({**FEEDS, "sync_commits": True}, FIRST, FIRST + 1225_000, provider)
        self.assertTrue(doc["complete"])
        self.assertEqual(doc["total"], 1226)
        self.assertEqual(stats["feeds"]["commits"]["stable"], 1226)
        self.assertLessEqual(len(calls), 30)

    def test_duplicate_deceptive_totals_and_invalid_shapes_never_pass(self):
        cases = [
            (page([issue(), issue()]), "duplicate"), (page([issue()], 5), "page_length"),
            (page([issue(user={"id": 8})]), "invalid_item"), (page([issue(body=[])]), "invalid_item"),
            (page([issue(updated_at="2025-01-01T00:00:02Z")]), "invalid_item"),
            (page([issue(repository_url="https://example.invalid/alpha/x")]), "invalid_item"),
            (page([], True), "invalid_page"), (page([issue(pull_request={})]), "invalid_item"),
            (page([issue()], 1, None), "invalid_page"),
        ]
        for reply, reason in cases:
            with self.subTest(reason=reason):
                doc, summary = run(lambda args, q, reply=reply: reply)
                self.assertFalse(doc["complete"])
                self.assertIn(reason, summary["feeds"]["issues"]["limits"])

    def test_unresolved_incomplete_and_inconsistent_split_keep_only_observed_evidence(self):
        def stub(args, q):
            if "00Z..2025-01-01T00:00:01Z" in q:
                return page([], 1001)
            return page([], 0, True)
        doc, summary = run(stub)
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["total"], 0)
        self.assertIn("changed_total", summary["feeds"]["issues"]["limits"])
        self.assertIn("incomplete_results", summary["feeds"]["issues"]["limits"])

    def test_changed_data_cannot_be_certified_even_with_equal_totals(self):
        values = iter([page([issue(1), issue(2)]), page([issue(1), issue(2, title="Different")])])
        doc, summary = run(lambda args, q: next(values))
        self.assertEqual(doc["total"], 1)
        self.assertFalse(doc["complete"])
        self.assertIn("unstable", summary["feeds"]["issues"]["limits"])

    def test_credential_switch_or_invalid_setting_blocks_instead_of_discovering(self):
        for cfg in ({"expected_user_id": "99"}, {"sync_issues": 1}, {"limit_per_kind": "not-an-int"}):
            with self.assertRaises(ref.Blocked):
                run(lambda *_: self.fail("unexpected discovery"), cfg)
        users = iter([USER, {"id": 8, "login": "other"}])
        with self.assertRaisesRegex(ref.Blocked, "account_changed"):
            ref.inventory({}, FIRST, LAST, lambda args, *a: next(users) if args[0] == "user" else page([]))

    def test_duplicate_pr_roles_merged_and_expired_items_do_not_include_text(self):
        row = issue(pull_request={}, draft=True)
        doc, summary = run(lambda args, q: page([row, {**row, "number": 2, "state": "closed"}]),
                           {"sync_prs": True})
        self.assertTrue(doc["complete"])
        self.assertEqual((doc["total"], summary["expired"]), (2, 1))
        expired, = [r for r in doc["items"] if r["state"] == "expired"]
        self.assertEqual(set(expired), {"key", "state"})

    def test_no_repository_history_even_if_it_is_enabled(self):
        def provider(args, q):
            self.assertEqual(args[0], "search/commits")
            self.assertTrue(q.startswith("author:actor committer-date:"))
            return page([commit()])
        doc, summary = run(provider, {"sync_commits": True, "commit_repos": [REPO]})
        self.assertFalse(doc["complete"])
        self.assertEqual(summary["unverified"], ["repository_history"])

    def test_rate_limit_uses_server_clock_despite_wall_clock_skew(self):
        response = (b"HTTP/2.0 200 OK\r\nDate: Thu, 01 Jan 1970 00:01:40 GMT\r\n"
                    b"X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 102\r\n\r\n{}")
        checks = []
        with patch.object(ref.time, "sleep"), patch.object(ref.subprocess, "run") as proc:
            proc.return_value.returncode = 0
            proc.return_value.stdout = response
            paced = ref._PacedSearch(lambda: checks.append(True))
            self.assertEqual(paced(["search/commits"], "synthetic"), {})
            self.assertIn("--include", proc.call_args.args[0])
            self.assertEqual(paced.waited, 0)
            self.assertEqual(paced(["search/commits"], "synthetic"), {})
            self.assertEqual((paced.waited, paced.requests), (3, 2))
            self.assertEqual(len(checks), 7)

    def test_native_secondary_rate_limit_honors_retry_after(self):
        from types import SimpleNamespace
        replies = [SimpleNamespace(returncode=1, stdout=b"HTTP/2.0 429\nRetry-After: 3\n\n{}", stderr=b"429"),
                   SimpleNamespace(returncode=0, stdout=b"HTTP/2.0 200 OK\n\n{}", stderr=b"")]
        with patch.object(ref.time, "sleep"), patch.object(ref.subprocess, "run", side_effect=replies):
            paced = ref._PacedSearch(lambda: None)
            self.assertEqual(paced(["search/commits"], "synthetic"), {})
            self.assertEqual((paced.waited, paced.requests), (3, 2))

    def test_command_only_uses_native_get_and_does_not_forward_host_secrets(self):
        with patch.dict(os.environ, {"GH_TOKEN": "synthetic", "GH_HOST": "redirect.invalid"}, clear=True), \
                patch.object(ref.subprocess, "run") as call:
            call.return_value.returncode = 0
            call.return_value.stdout = b'{"id":1}'
            ref._request(["search/issues", "-F", "q=@-"], "hidden-synthetic")
            command = call.call_args.args[0]
            self.assertEqual(command[:6], ["gh", "api", "--hostname", "github.com", "--method", "GET"])
            self.assertNotIn("hidden-synthetic", str(command))
            self.assertEqual(call.call_args.kwargs["input"], b"hidden-synthetic")
            self.assertNotIn("GH_TOKEN", call.call_args.kwargs["env"])
            self.assertNotIn("GH_HOST", call.call_args.kwargs["env"])


class AuxiliaryTests(unittest.TestCase):
    def test_selection_and_access_error_never_fall_back_to_account_discovery(self):
        for names in (["x/.."], ["x/a?foo=1"], ["a/b", ""], False, [None]):
            with self.assertRaises(ref.Blocked):
                run(lambda *_: self.fail("unexpected discovery"), {"repos": names, "sync_releases": True},
                    mode="auxiliary")
        def unavailable(args, q):
            self.assertTrue(args[0].startswith(f"repos/{REPO}/releases?"))
            raise ref.Blocked("access_unverified")
        doc, stats = run(unavailable, {"repos": [REPO], "sync_releases": True}, mode="auxiliary")
        self.assertFalse(doc["complete"])
        self.assertIn("access_unverified", stats["feeds"]["releases"]["limits"])

    def test_dynamic_selection_respects_current_scope_and_cap(self):
        def provider(args, q):
            if args[0] == "search/issues":
                self.assertEqual(q, "type:issue author:actor")
                return page([issue()])
            self.assertEqual(args[0], f"repos/{REPO}/actions/runs?per_page=1")
            return {"total_count": 21, "workflow_runs": [{"id": 5, "status": "completed", "conclusion": "success",
                                                           "updated_at": DATE}]}
        doc, stats = run(provider, {"sync_issues": True, "sync_workflows": True, "limit_per_kind": 1, "max_repos": 1},
                         mode="auxiliary")
        self.assertFalse(doc["complete"])
        self.assertEqual(stats["feeds"]["workflows"]["limits"], ["dynamic_selection", "source_cap"])
        self.assertEqual(stats["expired"], 1)

    def test_projections_match_real_connector_for_each_type(self):
        with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {"HOME": home}, clear=True):
            runtime = sync.PluginRuntime(ref.CONNECTOR, ref.SOURCE, "shareable")
            star = {"repo": {"full_name": REPO, "description": "Synthetic", "language": "Python"}, "starred_at": DATE}
            release = {"id": 8, "name": "Release", "tag_name": "v1", "draft": False, "prerelease": True,
                           "published_at": DATE, "target_commitish": "branch", "body": "Text", "assets": [{}]}
            run_row = {"id": 7, "name": "Validation", "display_title": "Synthetic Test", "run_number": 53,
                           "event": "push", "head_sha": "d" * 40, "status": "queued", "updated_at": DATE}
            pr = issue(pull_request={}, draft=True)
            records = [
                (ref._project("prs", pr, 7), sync.build_pr_events(runtime, [{**pr, "full_name": REPO}])),
                (ref._project("issues", issue(), 7), sync.build_issue_events(runtime, [{**issue(), "full_name": REPO}])),
                (ref._project("commits", commit(), 7), sync.build_commit_events(runtime, [commit()])),
                (ref._aux_item("stars", star, ""), sync.build_star_events(runtime, [star])),
                (ref._aux_item("workflows", run_row, REPO),
                 sync.build_workflow_run_events(runtime, [run_row], repo_override=REPO)),
                (ref._aux_item("releases", release, REPO),
                 sync.build_release_events(runtime, [release], repo_override=REPO)),
            ]
            for expected, (actual,) in records:
                self.assertEqual(expected["source_id"], actual["provenance"]["source_id"])
                self.assertEqual(expected["title"], actual["content"]["title"])
                self.assertEqual(expected["body"], actual["content"]["text"])
                self.assertEqual(expected["t_start"], actual["t_start"])
                self.assertEqual(expected["kind"], actual["kind"])
