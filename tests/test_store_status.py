"""Synthetic dashboard records. No account, command or personal sample required."""

from __future__ import annotations

import copy
import os
import tempfile
import unittest
from unittest import mock

from test_delivery_and_release import load


def dashboard():
    return {
        "app": {"id": "app-a", "name": "Kiosk", "bundleId": "org.example.kiosk"},
        "summary": {"platform": "MAC_OS"},
        "appstore": {"versionId": "store-a", "version": "1.4", "state": "READY_FOR_DISTRIBUTION"},
        "builds": {"latest": {"id": "upload-a", "version": "1.5", "buildNumber": "15",
                              "processingState": "VALID", "expired": False}},
        "testflight": {
            "internalBuildState": "IN_BETA_TESTING",
            "latestDistributedBuildId": "older-a",
            "externalBuildState": "READY_FOR_BETA_TESTING",
            "betaReviewSubmission": {
                "id": "beta-req", "state": "IN_BETA_REVIEW", "relationToLatestBuild": "older",
                "build": {"version": "1.3", "buildNumber": "13", "id": "old-beta"},
            },
        },
        "review": {"latestSubmissionId": "review-a", "state": "IN_REVIEW"},
    }


class DashboardCapture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = mock.patch.dict(os.environ, {
            "HOME": temp.name, "RAW_MEMORY_DATA_DIR": temp.name, "RAW_MEMORY_PLUGIN_STATE_DIR": temp.name,
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.m = load("releases_dashboard", "plugins/rawmemory-connector-releases/scripts/sync.py")
        self.rt = self.m.PluginRuntime(self.m.PLUGIN_ID, self.m.SOURCE_NS, self.m.DEFAULT_PRIVACY)

    def events(self, payload, now=1_793_000_000_000):
        return self.m.build_appstore_events(
            self.rt, self.m.parse_asc_status_payload(payload), now_override=now,
        )

    def test_independent_statuses_and_versions(self):
        items = self.events(dashboard())
        self.assertEqual(len(items), 6)
        self.assertEqual(len({x["provenance"]["source_id"] for x in items}), 6)
        self.assertTrue(all(x["privacy"]["tier"] == "local_only" and x["actor"] != "owner" for x in items))
        by = {x["context"]["facet"]: x["context"] for x in items}
        self.assertEqual(set(by), {"version", "upload", "internal", "external", "beta_review", "review"})
        self.assertEqual({x["platform"] for x in by.values()}, {"MAC_OS"})
        self.assertEqual(by["version"]["version"], "1.4")
        self.assertEqual(by["internal"]["build_number"], "15")
        self.assertEqual(by["internal"]["build_id"], "upload-a")
        self.assertEqual(by["external"]["build_id"], "older-a")
        self.assertFalse(by["external"]["build_number"])
        self.assertFalse(by["external"]["version"])
        self.assertEqual(by["beta_review"]["build_number"], "13")
        self.assertEqual(by["beta_review"]["version"], "1.3")
        self.assertEqual(by["beta_review"]["upstream_id"], "beta-req")
        self.assertEqual(by["review"]["upstream_id"], "review-a")
        self.assertFalse(by["review"]["version"])
        for item in items:
            if item["context"]["facet"] in {"review", "external"}:
                self.assertFalse(any(a.startswith("release:") for a in item["anchors"]))

    def test_expiry_and_unchanged_repeat(self):
        sample = dashboard()
        sample["builds"]["latest"]["expired"] = True
        sample["testflight"]["latestDistributedBuildId"] = "upload-a"
        items = self.events(sample)
        by = {x["context"]["facet"]: x["context"] for x in items}
        for facet in ("upload", "internal", "external"):
            self.assertEqual(by[facet]["work_lifecycle"], "closed")
            self.assertTrue(by[facet]["expired"])
        self.assertEqual(by["upload"]["raw_state"], "VALID")
        self.assertEqual(by["beta_review"]["work_lifecycle"], "submitted_review")
        self.rt.save_checkpoint({})
        self.rt = self.m.PluginRuntime(self.m.PLUGIN_ID, self.m.SOURCE_NS, self.m.DEFAULT_PRIVACY)
        self.rt.load_checkpoint()
        second = self.events(sample, 1_793_000_005_000)
        def versions(events):
            return {x["provenance"]["source_id"]: x["provenance"]["content_hash"] for x in events}
        self.assertEqual(versions(items), versions(second))
        sample["review"]["state"] = "REJECTED"
        after = versions(self.events(sample, 1_793_000_008_000))
        before = versions(items)
        self.assertEqual(set(before), set(after))
        self.assertEqual(sum(after[k] != before[k] for k in after), 1)

    def test_all_apps_matches_identity_and_does_not_drop_records(self):
        row = {"id": "app-b", "name": "Studio", "bundleId": "org.example.studio", "platform": "IOS",
               "nextVersion": {"version": "0.3", "state": "WAITING_FOR_REVIEW"},
               "liveVersion": {"version": "0.2", "state": "READY_FOR_SALE"},
               "latestBuild": {"id": "b3", "version": "0.3", "buildNumber": "3", "processingState": "FAILED"},
               "reviewSubmission": {"id": "r3", "state": "IN_REVIEW"}}
        second = dict(copy.deepcopy(row), id="app-c", name="Shelf", bundleId="org.example.shelf")
        items = self.events({"apps": [row, second]})
        self.assertEqual(len(items), 8)
        self.assertEqual(len({x["provenance"]["source_id"] for x in items}), 8)
        self.assertEqual({x["context"]["app_id"] for x in items}, {"app-b", "app-c"})
        for item in items:
            self.assertFalse(item["context"]["availability_verified"])
            self.assertNotEqual(item["context"]["work_lifecycle"], "released")

    def test_review_never_guesses_the_first_version(self):
        sample = {
            "app": dashboard()["app"],
            "appstore": {"liveVersion": {"versionString": "1.0", "state": "READY_FOR_SALE"},
                         "editVersion": {"versionString": "2.0", "state": "WAITING_FOR_REVIEW"}},
            "review": {"state": "REJECTED"},
            "testflight": {"externalBuildState": "IN_BETA_TESTING"},
        }
        items = self.events(sample)
        self.assertEqual(len(items), 2)
        self.assertEqual({i["context"]["raw_state"] for i in items}, {"READY_FOR_SALE", "WAITING_FOR_REVIEW"})
        self.assertTrue(all(i["context"]["work_lifecycle"] != "released" for i in items))

    def test_reporter_and_project_reassignment_are_persisted_once(self):
        cases = [
            (self.m.build_github_deployment_events, {"repo": "test/kiosk", "id": 1, "state": "success"}),
            (self.m.build_vercel_deployment_events, {"name": "kiosk", "uid": "d1", "readyState": "READY"}),
            (self.m.build_manifest_release_events, {"project": "kiosk", "version": "1.0", "status": "published"}),
            (self.m.build_appstore_events, {"app_name": "kiosk", "version": "1.0", "state": "IN_REVIEW"}),
        ]
        for builder, payload in cases:
            with self.subTest(builder=builder.__name__):
                def event(project):
                    return builder(self.rt, [payload], project_map={"kiosk": project}, now_override=1_793_000_000_000)[0]

                first, second, repeat = event("museum"), event("gallery"), event("gallery")
                self.assertEqual(first["actor"], "automation")
                self.assertEqual(second["project"], "gallery")
                self.assertEqual(first["provenance"]["source_id"], second["provenance"]["source_id"])
                self.assertNotEqual(first["provenance"]["content_hash"], second["provenance"]["content_hash"])
                self.assertEqual(second["provenance"]["content_hash"], repeat["provenance"]["content_hash"])
