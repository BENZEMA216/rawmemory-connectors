"""Only synthetic input and local transports for the shared SDK capture contracts."""
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from test_delivery_and_release import load

sdk = load("receipt_sdk", "sdk/rm_plugin_sdk.py")
_ACK = dict(submitted=4, created=1, updated=1, existing=1, deleted_skipped=1, batches=2)


class CaptureReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": directory.name, "RAW_MEMORY_DATA_DIR": directory.name}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.runtime = sdk.PluginRuntime("test-connector", "docs.sample", "local_only")

    def report(self, **kwargs):
        output = io.StringIO()
        with redirect_stdout(output):
            self.runtime.emit_summary(**kwargs)
        return json.loads(output.getvalue())

    def test_aggregates_only_and_no_invented_denominator(self):
        report = self.report(
            status="degraded", ingest=_ACK, capture_scope="sample",
            capture_counts={"read": 7, "parsed": 4, "path": "marker"},
            capture_limits=["source_cap", "source_cap"], extra={"capture_receipt": {"secret": "marker"}},
        )
        self.assertEqual(report["ingest"], _ACK)
        self.assertEqual(report["capture_receipt"], {
            "schema": "capture-receipt-v1", "scope": "sample", "limits": ["source_cap", "partial"],
            "submitted": 4, "created": 1, "updated": 1, "existing": 1, "deleted_skipped": 1,
            "read": 7, "parsed": 4,
        })
        self.assertNotIn("marker", str(report))

    def test_refuse_unbalanced_unknown_or_failed_deliveries(self):
        for invalid in ({"ingest": None}, {"ingest": {}}, {"ingest": {"submitted": 0}},
                        {"status": "auth_required"}, {"status": "error"},
                        {"ingest": dict(_ACK, existing=True)}, {"ingest": dict(_ACK, accepted=3)},
                        {"ingest": dict(_ACK, deleted_skipped=0)}, {"ingest": dict(_ACK, ok=False)},
                        {"capture_counts": {"read": 1, "parsed": 2}}, {"capture_counts": {"failed": -1}},
                        {"capture_counts": {"pending": True}}, {"capture_limits": ["sensitive"]},
                        {"capture_scope": "unknown"}, {"extra": {"ingest": {}}}):
            with self.subTest(invalid=invalid):
                report = self.report(**{"ingest": _ACK, "extra": {"capture_receipt": {}}, **invalid})
                self.assertNotIn("capture_receipt", report)
        self.assertEqual(self.report(ingest=self.runtime.post_events([]))["capture_receipt"]["submitted"], 0)

    def test_runtime_reports_real_page_and_body_limits(self):
        self.runtime.rate_cap = 1
        self.runtime.max_body_chars = 128
        events = [self.runtime.make_event(kind="note", t_start=1700000000000, source_id=sid,
                                          title="Synthetic", text="a" * size)
                  for sid, size in (("one", 129), ("two", 128))]
        chosen, _ = self.runtime.bounded_page(events, {})
        self.assertEqual(len(chosen), 1)
        receipt = self.report(ingest=dict(_ACK, created=0, existing=0, updated=0, submitted=1))["capture_receipt"]
        self.assertEqual(receipt["limits"], ["pagination", "content_truncated"])
        self.assertEqual(receipt["truncated"], 1)

    def test_run_header_is_loopback_only_and_never_in_events_or_summary(self):
        marker = "ab" * 16
        event = self.runtime.make_event(kind="note", t_start=1700000000000, source_id="one",
                                        title="Synthetic", text="Test")
        seen = []

        def receive(request, timeout):
            seen.append(dict((k.lower(), v) for k, v in request.header_items()).get("x-raw-memory-run"))
            self.assertNotIn(marker.encode(), request.data)
            response = io.BytesIO(b'{"created":1}')
            response.status = 201
            return response

        with mock.patch("urllib.request.OpenerDirector.open", side_effect=receive):
            for token in ("", marker.upper(), "a" * 31, marker + "\n", marker):
                os.environ["RAW_MEMORY_CAPTURE_RUN"] = token
                self.runtime = sdk.PluginRuntime("test-connector", "docs.sample", "local_only")
                self.assertNotIn("RAW_MEMORY_CAPTURE_RUN", os.environ)
                out = self.report(ingest=self.runtime.post_events([event, event], chunk_size=1))
                self.assertNotIn(marker, str(out))
            self.runtime.workbench_url = "https://nonlocal.invalid"
            with self.assertRaisesRegex(RuntimeError, "loopback"):
                self.runtime.post_events([event])
        self.assertEqual(seen, [None] * 8 + [marker, marker])

    def test_independent_reference_hashes_exact_fields_and_preserves_only_declared_metadata(self):
        scope = dict(source="docs.sample", connector="test-connector", since_ms=1, through_ms=4, snapshot_ms=9)
        row = dict(source_id="native-样本", t_start=2, kind="note", body="  synthetic body\n", title="Synthetic title")
        items = [row, {"source_id": "excluded-id", "state": "excluded"}]
        ref = sdk.build_capture_reference(items=items, total=2, **scope)
        self.assertFalse(ref["complete"])
        self.assertEqual(set(ref["items"][1]), {"key", "state"})
        self.assertNotIn("native", str(ref))
        self.assertNotIn("synthetic body", str(ref))
        identity = '["docs.sample","test-connector","native-样本"]'
        self.assertEqual(ref["items"][0]["key"], hashlib.sha256(identity.encode()).hexdigest())
        self.assertEqual(ref["items"][0]["body_sha256"], hashlib.sha256(row["body"].encode()).hexdigest())
        for invalid in ({"items": items * 2, "total": 4}, {"items": [dict(row, state="withdrawn")]},
                        {"items": [dict(row, path="private")]}, {"source": "vault.private"},
                        {"items": [dict(row, t_start=True)]}, {"total": 3, "complete": True},
                        {"snapshot_ms": 3}, {"complete": 1}, {"items": [dict(row, kind="message", body="")]}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                sdk.build_capture_reference(**{**scope, "total": 2, "items": items, **invalid})


if __name__ == "__main__":
    unittest.main()
