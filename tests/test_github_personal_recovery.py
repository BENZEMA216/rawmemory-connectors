"""Opt-in host integration. Run with Raw Memory's Python on an isolated synthetic Hub."""
import json
import tempfile
import unittest
from pathlib import Path

from test_delivery_and_release import ROOT, load

try:
    from context_eval.plugin_manager import PluginManager
    from context_hub.store import HubStore
except ImportError:
    HubStore = None


@unittest.skipUnless(HubStore, "Requires Raw Memory host libraries")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.r = load("gh_recovery", "scripts/github_personal_recovery.py")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.hub = HubStore(self.root)
        self.addCleanup(self.hub.close)
        self.manager = PluginManager(self.root)
        self.manager.install_from_local_dir(ROOT / "plugins" / self.r.CONNECTOR)
        self.manager.set_enabled(self.r.CONNECTOR, True)
        self.date = "2026-01-01T00:00:00Z"
        self.at = self.r.ref._stamp(self.date)
        self.message = "Synthetic work"
        self.n = 0
        self.account = 7

    def get(self, args, body=None):
        if args[0] == "user":
            return dict(id=self.account, login="tester")
        self.assertEqual(args[0], "search/commits")
        self.assertIn("author:tester ", body)
        self.n += 1
        sample = dict(repository=dict(full_name="sample/notes"), sha="b" * 40, author=dict(id=7),
                      commit=dict(committer=dict(date=self.date), message=self.message), url="never-forward")
        return dict(items=[sample], total_count=1, incomplete_results=False)

    def prepare(self):
        return self.r.prepare(self.root, self.at, self.at + 999, get=self.get)

    def test_incomplete_or_malformed_commit_page_fails_closed(self):
        for changes in ({"incomplete_results": True}, {"items": None}, {"items": [{}]},
                        {"items": [{"author": {"id": 7}, "commit": {"committer": {"date": self.date}}}]}):
            def partial(args, body=None):
                answer = self.get(args, body)
                return answer if args[0] == "user" else dict(answer, **changes)

            with self.subTest(changes=changes):
                with self.assertRaisesRegex(self.r.ref.Blocked, "incomplete_inventory"):
                    self.r.prepare(self.root, self.at, self.at + 999, partial)
        self.assertFalse(self.hub.list_raw())

    def test_reference_accepts_only_verified_sibling_not_incomplete_leaf_or_parent(self):
        next_date = "2026-01-01T00:00:01Z"

        def split(args, body=None):
            answer = self.get(args, body)
            if args[0] == "user":
                return answer
            first = answer["items"][0]
            second = dict(first, sha="c" * 40,
                          commit=dict(first["commit"], committer=dict(date=next_date)))
            if body.endswith(self.date + ".." + self.date):
                return dict(answer, incomplete_results=True)
            if body.endswith(next_date + ".." + next_date):
                return dict(answer, items=[second])
            # A rejected ancestor already contained the incomplete leaf's identity.
            return dict(answer, items=[first, second], total_count=101)

        end = self.at + 1999
        doc, _ = self.r.ref.inventory(
            {"sync_issues": False, "sync_prs": False}, self.at, end, split)
        self.assertEqual(len(doc["items"]), 2)
        plan = self.r.prepare(self.root, self.at, end, split, reference=doc)
        self.assertEqual(plan.summary()["status"], "partial")
        self.assertIn("incomplete_results", plan.summary()["limits"])
        self.assertEqual(plan.summary()["missing"], 1)
        event, = plan.events.values()
        self.assertTrue(event["provenance"]["source_id"].endswith("c" * 12))

    def test_interrupted_batches_resume_without_duplicates(self):
        from unittest.mock import patch

        def many(args, body=None):
            answer = self.get(args, body)
            if args[0] == "user":
                return answer
            rows = [dict(answer["items"][0], sha=f"{i:012x}" + "b" * 28) for i in range(19)]
            return dict(items=rows, total_count=len(rows), incomplete_results=False)

        def preview():
            return self.r.prepare(self.root, self.at, self.at + 999, get=many)

        plan = preview()
        self.assertEqual(plan.summary()["missing"], 19)
        with patch.object(self.r.time, "sleep", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        plan = preview()
        self.assertEqual(plan.summary()["missing"], 3)
        self.assertEqual(self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])["created"], 3)
        self.assertEqual(preview().summary()["missing"], 0)

    def test_local_insert_and_retry_after_withdrawal(self):
        plan = self.prepare()
        self.assertEqual(self.n, 2)
        self.assertEqual(plan.summary()["missing"], 1)
        self.assertNotIn(self.message, json.dumps(plan.summary()))
        self.assertNotIn("never-forward", str(plan.events))
        with self.assertRaises(self.r.ref.Blocked):
            self.r.apply(plan, self.hub, confirm=None)
        result = self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        self.assertEqual(result, {"created": 1, "updated": 0})
        self.assertEqual(self.prepare().summary()["missing"], 0)
        row, = self.hub.list_raw()
        self.hub.delete_raw(row["id"])
        self.assertEqual(self.prepare().summary()["missing"], 0)
        self.assertFalse(self.hub.list_raw())

    def test_account_and_selection_change_block_writes(self):
        plan = self.prepare()
        self.account = 8
        with self.assertRaises(self.r.ref.Blocked):
            self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        self.account = 7
        self.manager.set_enabled(self.r.CONNECTOR, False)
        with self.assertRaises(self.r.ref.Blocked):
            self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        self.assertFalse(self.hub.list_raw())

    def test_reference_must_match_both_observations(self):
        doc, _ = self.r.ref.inventory(
            {"sync_issues": False, "sync_prs": False}, self.at, self.at + 999, self.get)
        good = self.r.prepare(self.root, self.at, self.at + 999, self.get, reference=doc)
        self.assertEqual(good.summary()["missing"], 1)
        event, = good.events.values()
        self.assertTrue(event["privacy"]["device_bound"])
        self.assertFalse(event["privacy"].get("locked"))
        self.assertEqual(event["privacy"]["tier"], "shareable")
        self.message = "Ref changed"
        bad = self.r.prepare(self.root, self.at, self.at + 999, self.get, reference=doc)
        self.assertEqual(bad.summary()["missing"], 0)
        self.assertEqual(bad.summary()["status"], "partial")
        with self.assertRaises(self.r.ref.Blocked):
            self.r.prepare(self.root, self.at, self.at + 998, self.get, reference=doc)

    def test_legacy_short_id_and_race_never_overwrite(self):
        plan = self.prepare()
        event, = plan.events.values()
        import copy
        old = copy.deepcopy(event)
        old["provenance"]["source_id"] = "gh:commit:" + "b" * 12
        self.hub.ingest_event(old)
        self.assertEqual(self.prepare().summary()["missing"], 0)
        with self.assertRaises(self.r.ref.Blocked):
            self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        self.assertEqual(len(self.hub.list_raw()), 1)

    def test_modified_plan_and_out_of_scope_rejected(self):
        plan = self.prepare()
        event, = plan.events.values()
        event["content"]["text"] = "Wrong"
        with self.assertRaises(self.r.ref.Blocked):
            self.r.apply(plan, self.hub, confirm=plan.summary()["confirmation"])
        self.assertFalse(self.hub.list_raw())
        with self.assertRaises(self.r.ref.Blocked):
            self.r.prepare(self.root, self.at, self.at + 31 * 86400000, self.get)
