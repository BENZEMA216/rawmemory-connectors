"""Synthetic regression & 3-pass conformance tests for Module 07 (Files & Knowledge) connectors:
  - rawmemory-connector-obsidian (zero-blindness incremental sync, dataless visibility, wikilink graph, annotations)
  - rawmemory-connector-filesystem (fail-closed watch_paths, O_NOFOLLOW/symlink/secret guards, SHA-256, rename, PDF/OOXML/PNG)
  - rawmemory-connector-lark-docs (multi-channel merge, signal grading, incremental docs +fetch, cross-source anchors)
"""

from __future__ import annotations

import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_delivery_and_release import ROOT, load


def _make_synthetic_docx(path: Path, title: str, paragraphs: list[str]) -> None:
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>{title}</dc:title><dc:creator>Synthetic Author</dc:creator>"
        "</cp:coreProperties>"
    )
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("word/document.xml", doc_xml)


def _make_synthetic_xlsx(path: Path, sheet_names: list[str], strings: list[str]) -> None:
    sheets_xml = "".join(
        f'<sheet name="{name}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, name in enumerate(sheet_names, start=1)
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{sheets_xml}</sheets></workbook>"
    )
    ss_items = "".join(f"<si><t>{s}</t></si>" for s in strings)
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)


def _make_synthetic_png(path: Path, width: int = 1280, height: int = 720) -> None:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + b"\x00\x00\x00\x00"
    iend = struct.pack(">I", 0) + b"IEND" + b"\x00\x00\x00\x00"
    path.write_bytes(sig + ihdr + iend)


class TestObsidianStallFixAndEnrichment(unittest.TestCase):
    def setUp(self) -> None:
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
        self.obs = load("obs_07", "plugins/rawmemory-connector-obsidian/scripts/sync.py")
        self.verifier = load("verify_07", "scripts/verify_and_pack.py")

    def _run_obsidian_subproc(self, config: dict, url: str) -> dict:
        pdir = ROOT / "plugins" / "rawmemory-connector-obsidian"
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(pdir / "scripts/sync.py")],
            cwd=str(pdir),
            env={**self.env, "RAW_MEMORY_PLUGIN_DIR": str(pdir), "RAW_MEMORY_WORKBENCH_URL": url},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_large_vault_new_and_edited_notes_sync_immediately_despite_nonzero_offset(self) -> None:
        """Regression for Dec 14-24 stall: a large vault with nonzero pagination offset must
        NEVER miss newly created or edited notes on the very next sync tick."""
        vault = self.root / "big-vault"
        vault.mkdir()
        base_ts = 1796000000.0
        for idx in range(12):
            p = vault / f"note-{idx:02d}.md"
            p.write_text(f"# Note {idx}\n\nDurable engineering decision record number {idx}.", encoding="utf-8")
            os.utime(p, (base_ts + idx * 10, base_ts + idx * 10))

        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        cfg = {"vault_paths": [str(vault)], "max_files": 4}

        # Backfill all 12 notes in 3 ticks (4 per tick)
        for page in range(3):
            rep = self._run_obsidian_subproc(cfg, server.base_url)
            self.assertEqual(rep["status"], "degraded" if page < 2 else "ok")
            self.assertEqual("vault_delivery_pending" in rep["notes"], page < 2)
        self.assertEqual(len(server.seen_hashes), 12)

        # Pass 2 steady-state idle tick advances rolling offset without emitting duplicates
        idle = self._run_obsidian_subproc(cfg, server.base_url)
        self.assertEqual(idle["ingest"]["submitted"], 0)

        # Force checkpoint offset into the middle of the vault (simulating historical cursor position)
        ckpt_path = self.root / "state/checkpoint.json"
        ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
        for k in list(ckpt.get("offsets", {})):
            ckpt["offsets"][k] = 8
        ckpt_path.write_text(json.dumps(ckpt), encoding="utf-8")

        # Create a brand-new note AND edit an older note — BOTH must sync on the VERY NEXT single tick!
        brand_new = vault / "brand-new-rfc.md"
        brand_new.write_text("# New RFC\n\n==Adopt zero-blindness stat inventory.==\n\nSee [[Note 01]].", encoding="utf-8")
        os.utime(brand_new, (base_ts + 9000, base_ts + 9000))

        edited = vault / "note-02.md"
        edited.write_text("# Note 2\n\nUpdated architecture decision with revised benchmarks.", encoding="utf-8")
        os.utime(edited, (base_ts + 9100, base_ts + 9100))

        rep_next = self._run_obsidian_subproc(cfg, server.base_url)
        self.assertEqual(rep_next["status"], "ok")
        self.assertEqual(rep_next["ingest"]["created"], 1)
        self.assertEqual(rep_next["ingest"]["updated"], 1)
        self.assertEqual(len(server.seen_hashes), 13)

        # Immediate next tick is completely quiet (0 duplicates, 0 spurious updates)
        rep_quiet = self._run_obsidian_subproc(cfg, server.base_url)
        self.assertEqual(rep_quiet["ingest"]["submitted"], 0)

    def test_wikilink_graph_annotations_and_signal_grading(self) -> None:
        vault = self.root / "knowledge"
        (vault / "Clippings").mkdir(parents=True)
        (vault / "Published").mkdir(parents=True)

        # 1. Plain clipping -> passive/reference low signal
        clip_plain = vault / "Clippings/article-plain.md"
        clip_plain.write_text("# Saved Article\n\nCopied overview about distributed caching tradeoffs.", encoding="utf-8")
        # 2. Actively annotated clipping with ==highlight== -> upgraded to annotated/high!
        clip_ann = vault / "Clippings/article-annotated.md"
        clip_ann.write_text(
            "# Annotated Article\n\n"
            "==Critical takeaway: always separate passive reads from active annotations.==\n\n"
            "Embed diagram: ![[Architecture Diagram]] and reference [[Design Spec#Storage|Storage Section]].\n"
            "> [!decision] Adopt incremental stat inventory.\n"
            "```\n[[ignored-in-fence]] ==ignored-highlight==\n```\n",
            encoding="utf-8",
        )
        # 3. Published note -> published/high
        pub = vault / "Published/launch-post.md"
        pub.write_text("---\npublished: true\ntags: [engineering]\n---\n\n# Launch Post\n\nFinal published engineering writeup.", encoding="utf-8")

        with mock.patch.dict(os.environ, self.env, clear=True):
            rt = self.obs.PluginRuntime(self.obs.PLUGIN_ID, self.obs.SOURCE_NS, self.obs.DEFAULT_PRIVACY)
            ev_plain = self.obs.build_note_event(rt, 1796000000.0, "knowledge", vault, "Clippings/article-plain.md")
            ev_ann = self.obs.build_note_event(rt, 1796000010.0, "knowledge", vault, "Clippings/article-annotated.md")
            ev_pub = self.obs.build_note_event(rt, 1796000020.0, "knowledge", vault, "Published/launch-post.md")

        assert ev_plain is not None and ev_ann is not None and ev_pub is not None
        self.assertEqual(ev_plain["signal_hint"], "low")
        self.assertEqual(ev_plain["context"]["artifact_stage"], "downloaded")
        self.assertEqual(ev_plain["context"]["signal_strength"], "reference")

        self.assertEqual(ev_ann["signal_hint"], "high")
        self.assertEqual(ev_ann["context"]["artifact_stage"], "annotated")
        self.assertEqual(ev_ann["context"]["signal_strength"], "annotated")
        self.assertEqual(ev_ann["context"]["annotation_count"], 1)
        self.assertIn("decision", ev_ann["context"]["callout_types"])
        graph = ev_ann["content"]["wikilink_graph"]
        self.assertEqual(graph["targets"], ["Architecture Diagram", "Design Spec"])
        self.assertEqual(graph["embeds"], ["Architecture Diagram"])
        self.assertEqual(graph["heading_refs"], ["Design Spec#Storage"])
        self.assertNotIn("ignored-in-fence", graph["targets"])
        self.assertNotIn("ignored-highlight", ev_ann["content"]["annotations"])

        self.assertEqual(ev_pub["signal_hint"], "high")
        self.assertEqual(ev_pub["context"]["artifact_stage"], "published")
        self.assertEqual(ev_pub["context"]["signal_strength"], "published")
        self.assertEqual(ev_pub["context"]["file_path"], "Published/launch-post.md")
        self.assertEqual(ev_pub["context"]["doc_path"], "Published/launch-post.md")
        self.assertGreaterEqual(self.obs.MAX_CHECKPOINT_ENTRIES, self.obs.MAX_INVENTORY_FILES)

        # 4. Equality operators with OR without spaces (`x==1 && y==2`, `x == 1 and y == 2`, inline code)
        #    MUST NOT false-positive as highlights, while real English/CJK `==highlights==` DO match.
        ops_note = vault / "Clippings/code-comparison.md"
        ops_note.write_text(
            "# Operator Check\n\n"
            "Check x==1 && y==2, a==b || c==d, foo()==(a+b) && bar()==(c+d), "
            "x == 1 and y == 2, or `==inline-code==`.\n",
            encoding="utf-8",
        )
        cjk_hl = vault / "Clippings/cjk-highlight.md"
        cjk_hl.write_text(
            "# Chinese Highlight\n\n这里有一条==核心架构决策==需要落地。\n",
            encoding="utf-8",
        )
        # 5. Frontmatter `project:` and `projects/<name>/` MUST take precedence over vault_name in `project`
        (vault / "projects/orion").mkdir(parents=True)
        fm_proj_note = vault / "Published/fm-project.md"
        fm_proj_note.write_text(
            "---\ntitle: Apollo Note\nproject: apollo-core\n---\n\nExplicit project frontmatter note.\n",
            encoding="utf-8",
        )
        folder_proj_note = vault / "projects/orion/design.md"
        folder_proj_note.write_text("# Orion Design\n\nFolder-scoped project note.\n", encoding="utf-8")

        with mock.patch.dict(os.environ, self.env, clear=True):
            rt2 = self.obs.PluginRuntime(self.obs.PLUGIN_ID, self.obs.SOURCE_NS, self.obs.DEFAULT_PRIVACY)
            ev_ops = self.obs.build_note_event(rt2, 1796000030.0, "knowledge", vault, "Clippings/code-comparison.md")
            ev_cjk = self.obs.build_note_event(rt2, 1796000035.0, "knowledge", vault, "Clippings/cjk-highlight.md")
            ev_fm_proj = self.obs.build_note_event(rt2, 1796000040.0, "knowledge", vault, "Published/fm-project.md")
            ev_dir_proj = self.obs.build_note_event(rt2, 1796000045.0, "knowledge", vault, "projects/orion/design.md")
        assert ev_ops is not None and ev_cjk is not None and ev_fm_proj is not None and ev_dir_proj is not None
        self.assertEqual(ev_ops["context"]["annotation_count"], 0)
        self.assertEqual(ev_ops["context"]["artifact_stage"], "downloaded")
        self.assertEqual(ev_cjk["content"]["annotations"], ["核心架构决策"])
        self.assertEqual(ev_cjk["context"]["artifact_stage"], "annotated")
        self.assertEqual(ev_fm_proj["project"], "apollo-core")
        self.assertEqual(ev_fm_proj["project_hint"], "apollo-core")
        self.assertEqual(ev_fm_proj["context"]["vault"], "knowledge")
        self.assertEqual(ev_dir_proj["project"], "orion")
        self.assertEqual(ev_dir_proj["project_hint"], "orion")
        self.assertEqual(ev_dir_proj["context"]["vault"], "knowledge")
        self.assertEqual(ev_dir_proj["context"]["file_path"], "projects/orion/design.md")
        self.assertEqual(ev_dir_proj["context"]["doc_path"], "projects/orion/design.md")

    def test_dataless_only_vault_surfaces_explicit_skip_count(self) -> None:
        vault = self.root / "icloud-vault"
        vault.mkdir()
        (vault / "evicted.md").write_text("# Cloud Evicted\n\nContent.", encoding="utf-8")

        with mock.patch.dict(os.environ, self.env, clear=True):
            (self.root / "config.json").write_text(json.dumps({"vault_paths": [str(vault)]}), encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(
                self.obs,
                "scan_vault_inventory_isolated",
                return_value=([], 42, None),
            ), mock.patch.object(
                self.obs.PluginRuntime,
                "post_events",
                return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0, "deleted_skipped": 0},
            ), mock.patch.object(sys, "argv", ["sync.py"]), redirect_stdout(out):
                self.assertEqual(self.obs.main(), 0)
            rep = json.loads(out.getvalue())
            self.assertEqual(rep["status"], "degraded")
            self.assertEqual(rep["dataless_skipped"], 42)
            receipt = rep["capture_receipt"]
            self.assertEqual(receipt["unavailable"], 42)
            self.assertEqual(receipt["read"], 0)
            self.assertIn("cloud_placeholder", receipt["limits"])
            self.assertTrue(any("dataless_skipped=42" in n for n in rep["notes"]))
            self.assertTrue(any("icloud_dataless_only_vaults=1" in n for n in rep["notes"]))


class TestFilesystemConnector(unittest.TestCase):
    def setUp(self) -> None:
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
        self.fs = load("fs_07", "plugins/rawmemory-connector-filesystem/scripts/sync.py")
        self.verifier = load("verify_07_fs", "scripts/verify_and_pack.py")

    def _run_fs_subproc(self, config: dict, url: str, extra_env: dict | None = None) -> dict:
        pdir = ROOT / "plugins" / "rawmemory-connector-filesystem"
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        run_env = {**self.env, "RAW_MEMORY_PLUGIN_DIR": str(pdir), "RAW_MEMORY_WORKBENCH_URL": url}
        if extra_env:
            run_env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(pdir / "scripts/sync.py")],
            cwd=str(pdir),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_fail_closed_unconfigured_and_forbidden_roots(self) -> None:
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        rep = self._run_fs_subproc({"watch_paths": []}, server.base_url)
        self.assertEqual(rep["status"], "not_configured")
        self.assertEqual(server.events, [])

        # Forbidden roots: $HOME, its parent, /Users, /etc, /private/etc, ~/library (case-insensitive), symlinked root, .ssh
        with mock.patch.dict(os.environ, self.env, clear=True):
            self.assertTrue(self.fs.is_forbidden_root(self.root)[0])
            self.assertTrue(self.fs.is_forbidden_root(self.root.parent)[0])
            self.assertTrue(self.fs.is_forbidden_root(Path("/etc"))[0])
            self.assertTrue(self.fs.is_forbidden_root(Path("/private/etc"))[0])
            self.assertTrue(self.fs.is_forbidden_root(Path("/Users"))[0])
            lib_dir = self.root / "library"
            lib_dir.mkdir()
            self.assertTrue(self.fs.is_forbidden_root(lib_dir)[0])
            ssh_dir = self.root / ".ssh"
            ssh_dir.mkdir()
            self.assertTrue(self.fs.is_forbidden_root(ssh_dir)[0])
            real_dir = self.root / "real_docs"
            real_dir.mkdir()
            sym_dir = self.root / "sym_docs"
            sym_dir.symlink_to(real_dir)
            self.assertTrue(self.fs.is_forbidden_root(sym_dir)[0])

    def test_bounded_inventory_pages_include_later_roots_and_tied_timestamps(self) -> None:
        docs = self.root / "docs"
        files = []
        for n in range(7):
            path = docs / str(n) / "fixture.md"
            path.parent.mkdir(parents=True)
            path.write_text("Synthetic material for testing folder ordering.")
            os.utime(path, (100 if n != 6 else 200, 100 if n != 6 else 200))
            files.append(path.relative_to(docs).as_posix())
        seen = []
        after = None
        with mock.patch.dict(os.environ, self.env, clear=True):
            for _ in range(4):
                result = self.fs.scan_root_inventory_direct(docs, set(), {".md"}, 10000, 3, 2, after)
                self.assertFalse(result["incomplete"])
                rows = result["files"]
                seen.extend(item[2] for item in rows)
                after = self.fs._position(rows[-1][0], rows[-1][2])
                if not result["has_more"]:
                    break
        self.assertEqual(seen[0], "6/fixture.md")
        self.assertCountEqual(files, seen)
        self.assertFalse(result["has_more"])

    def test_delivery_cap_resumes_without_inventing_moves_or_exposing_paths(self) -> None:
        docs = self.root / "docs"
        docs.mkdir()
        for n in range(4):
            path = docs / f"fixture-{n}.md"
            path.write_text("# Repeated content for paging\n\nAll four files have identical bodies and timestamps.")
            os.utime(path, (100, 100))
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        cfg = {"watch_paths": [str(docs)], "max_files": "1"}
        for n in range(4):
            report = self._run_fs_subproc(cfg, server.base_url)
            self.assertEqual(report["status"], "degraded" if n < 3 else "ok")
            self.assertEqual(report["ingest"]["created"], 1)
            self.assertEqual(report["renamed"], 0)
            self.assertNotIn("fixture-", json.dumps(report))
        self.assertEqual(len(set(e["provenance"]["source_id"] for e in server.events)), 4)
        self.assertEqual(self._run_fs_subproc(cfg, server.base_url)["ingest"]["submitted"], 0)

    def test_inventory_placeholder_and_unreadable_file_preserve_previous_state(self) -> None:
        docs = self.root / "docs"
        docs.mkdir()
        first = docs / "original.md"
        first.write_text("# Mock folder\n\nThis is synthetic text for an inventory recovery test.")
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        cfg = {"watch_paths": [str(docs)]}
        self.assertEqual(self._run_fs_subproc(cfg, server.base_url)["ingest"]["created"], 1)
        second = docs / "copy.md"
        second.write_bytes(first.read_bytes())
        row = (second.stat().st_mtime_ns, second.stat().st_size, second.name)
        with mock.patch.dict(os.environ, {**self.env, "RAW_MEMORY_WORKBENCH_URL": server.base_url}, clear=True):
            for inaccessible in (True, False):
                out = io.StringIO()
                reader = self.fs._read_file_safe_and_hash
                with mock.patch.object(self.fs, "scan_root_isolated", return_value=([row], 1, None, False)), (
                    mock.patch.object(self.fs, "_read_file_safe_and_hash", return_value=None) if inaccessible
                    else mock.patch.object(self.fs, "_read_file_safe_and_hash", wraps=reader)
                ), mock.patch.object(sys, "argv", ["sync.py"]), redirect_stdout(out):
                    self.assertEqual(self.fs.main(), 0)
                report = json.loads(out.getvalue())
                self.assertEqual(report["status"], "degraded")
                self.assertEqual(report["ingest"]["created"], int(not inaccessible))
                self.assertEqual(report["renamed"], 0)
        report = self._run_fs_subproc(cfg, server.base_url)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["ingest"]["submitted"], 0)

    def test_three_pass_lifecycle_rename_symlink_secret_redaction_and_formats(self) -> None:
        outside = self.root / "outside_secret"
        outside.mkdir()
        (outside / "leak.md").write_text("Top secret outside file that must never be read.", encoding="utf-8")

        work = self.root / "work-docs"
        (work / "projects/apollo/specs").mkdir(parents=True)
        (work / "projects/apollo/.git").mkdir(parents=True)
        (work / "downloads").mkdir(parents=True)
        (work / "exports").mkdir(parents=True)
        (work / "node_modules/pkg").mkdir(parents=True)
        (work / "keychains").mkdir(parents=True)

        # Legitimate artifacts across formats & stages
        spec_md = work / "projects/apollo/specs/system-design-final.md"
        spec_md.write_text(
            "# System Design\n\n==Lock append-only storage for all artifacts.==\n\n"
            "Check x == 1 and y == 2 in prose.\n```\n[[fenced-ignored]] ==fenced-hl==\n```\n",
            encoding="utf-8",
        )
        dl_txt = work / "downloads/reference-manual.txt"
        dl_txt.write_text("Downloaded reference manual for external protocol specs.", encoding="utf-8")
        exp_docx = work / "exports/quarterly-deck-summary.docx"
        _make_synthetic_docx(exp_docx, "Quarterly Engineering Summary", ["Delivered local artifact tracking."])
        exp_png = work / "exports/architecture-diagram.png"
        _make_synthetic_png(exp_png, 1440, 900)
        # 80 KB 2-page PDF (between 64KB and 512KB) must NOT double-count pages!
        exp_pdf = work / "exports/medium-report.pdf"
        padding = b"%" + b"x" * 75000 + b"\n"
        exp_pdf.write_bytes(
            b"%PDF-1.4\n"
            + padding
            + b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            + b"2 0 obj << /Type /Pages /Count 2 >> endobj\n"
            + b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
            + b"4 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
            + b"5 0 obj << /Title (Medium Report) >> endobj\n%%EOF\n"
        )
        secret_note = work / "projects/apollo/specs/oops-key-draft.md"
        secret_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
        secret_note.write_text(
            f"# Key {secret_tok}\n\n==Highlight secret {secret_tok}==\n",
            encoding="utf-8",
        )

        # Forbidden files, case-variant sensitive dir, & symlink escape that MUST be skipped
        (work / ".env").write_text("API_KEY=secret", encoding="utf-8")
        (work / "id_rsa").write_text("private", encoding="utf-8")
        (work / "keychains/saved.txt").write_text("Keychain secret must never be scanned.", encoding="utf-8")
        (work / "node_modules/pkg/README.md").write_text("# Ignored dependency", encoding="utf-8")
        (work / "projects/apollo/specs/escape.md").symlink_to(outside / "leak.md")

        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        cfg = {"watch_paths": [str(work)]}

        # Pass 1: even with explicit RAW_MEMORY_PLUGIN_PRIVACY=shareable override, redacted secret note stays local_only!
        p1 = self._run_fs_subproc(cfg, server.base_url, extra_env={"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"})
        self.assertEqual(p1["status"], "ok")
        self.assertEqual(p1["ingest"]["created"], 6)
        dumped = json.dumps(server.events, ensure_ascii=False)
        self.assertNotIn("Top secret outside", dumped)
        self.assertNotIn("Keychain secret", dumped)
        self.assertNotIn("Ignored dependency", dumped)
        self.assertNotIn("A1B2C3D4E5F6G7H8I9J0K1L2", dumped)
        self.assertNotIn(str(self.root), dumped)

        by_rel = {ev["context"]["path"]: ev for ev in server.events}
        spec_ev = by_rel["projects/apollo/specs/system-design-final.md"]
        self.assertNotIn("fenced-ignored", spec_ev["content"].get("wikilinks") or [])
        self.assertNotIn("fenced-hl", spec_ev["content"].get("annotations") or [])
        self.assertEqual(spec_ev["context"]["artifact_stage"], "edited")
        self.assertEqual(spec_ev["context"]["signal_strength"], "authored")
        self.assertEqual(spec_ev["context"]["annotation_count"], 1)
        self.assertEqual(spec_ev["context"]["file_path"], "projects/apollo/specs/system-design-final.md")
        self.assertEqual(spec_ev["context"]["doc_path"], "projects/apollo/specs/system-design-final.md")
        self.assertEqual(spec_ev["project_hint"], "apollo")
        self.assertEqual(by_rel["downloads/reference-manual.txt"]["context"]["artifact_stage"], "downloaded")
        self.assertEqual(by_rel["downloads/reference-manual.txt"]["context"]["signal_strength"], "passive")
        self.assertEqual(by_rel["downloads/reference-manual.txt"]["signal_hint"], "low")
        self.assertEqual(by_rel["exports/quarterly-deck-summary.docx"]["context"]["artifact_stage"], "exported")
        self.assertIn("Delivered local artifact tracking.", by_rel["exports/quarterly-deck-summary.docx"]["content"]["text"])
        self.assertEqual(by_rel["exports/architecture-diagram.png"]["context"]["file_meta"], {"width": 1440, "height": 900})
        self.assertEqual(by_rel["exports/medium-report.pdf"]["context"]["file_meta"]["page_count"], 2)
        self.assertIn("[REDACTED_SECRET]", by_rel["projects/apollo/specs/oops-key-draft.md"]["content"]["text"])
        self.assertIn("[REDACTED_SECRET]", by_rel["projects/apollo/specs/oops-key-draft.md"]["content"]["title"])
        self.assertEqual(by_rel["projects/apollo/specs/oops-key-draft.md"]["privacy"]["tier"], "local_only")

        # Pass 2: unchanged re-sync -> 0 submitted
        p2 = self._run_fs_subproc(cfg, server.base_url)
        self.assertEqual(p2["ingest"]["submitted"], 0)

        # Pass 3a: edit existing file -> same source_id, new content_hash, updated=1
        old_ev = by_rel["projects/apollo/specs/system-design-final.md"]
        spec_md.write_text("# System Design v2\n\nRevised storage layout with WAL snapshots.\n", encoding="utf-8")
        p3a = self._run_fs_subproc(cfg, server.base_url)
        self.assertEqual(p3a["ingest"]["updated"], 1)
        new_ev = server.events[-1]
        self.assertEqual(new_ev["provenance"]["source_id"], old_ev["provenance"]["source_id"])
        self.assertNotEqual(new_ev["provenance"]["content_hash"], old_ev["provenance"]["content_hash"])
        self.assertEqual(new_ev["context"]["change_type"], "modified")

        # Pass 3b: rename/move file with identical bytes -> detects moved_or_renamed + moved_from
        moved_path = work / "projects/apollo/specs/reference-manual-archived.txt"
        dl_txt.rename(moved_path)
        p3b = self._run_fs_subproc(cfg, server.base_url)
        self.assertEqual(p3b["ingest"]["created"], 1)
        self.assertEqual(p3b["renamed"], 1)
        moved_ev = server.events[-1]
        self.assertEqual(moved_ev["context"]["change_type"], "moved_or_renamed")
        self.assertEqual(moved_ev["context"]["moved_from"], "downloads/reference-manual.txt")

        # Pass 3c: permanently deleting a file prunes it from checkpoint so later identical file is `created`, not stale rename
        moved_path.unlink()
        self._run_fs_subproc(cfg, server.base_url)
        fresh_copy = work / "downloads/brand-new-copy.txt"
        fresh_copy.write_text("Downloaded reference manual for external protocol specs.", encoding="utf-8")
        p3c = self._run_fs_subproc(cfg, server.base_url)
        self.assertEqual(p3c["renamed"], 0)
        self.assertEqual(server.events[-1]["context"]["change_type"], "created")

    def test_pem_body_redaction_credential_filenames_xlsx_meta_and_project_library_dir(self) -> None:
        """Security & boundary regressions:
        - Full multi-line PEM AND truncated PEM (missing END) leave zero key body bytes behind
        - Credential filename variants (.json/.yaml/.txt) are blocked by is_forbidden_filename()
        - doc_meta list[str] (XLSX sheet names) is recursively redacted & forced local_only
        - Project subdirectory named `library/` is allowed while ~/Library remains blocked
        - No-space operators `x==1 && y==2` are NOT misclassified as highlights
        """
        for bad_name in (
            "google_client_secret_12345.json",
            "gcp-service-account-prod.json",
            "prod_service_account.yaml",
            "aws-credentials.yml",
            "prod.secrets.yaml",
            "secret.json",
            "my_private_key.txt",
            "app-keystore.json",
            "backup_id_rsa_old",
            "deploy_id_ed25519",
            "oauth_access_token.json",
            "api-key-prod.yaml",
        ):
            self.assertTrue(self.fs.is_forbidden_filename(bad_name), f"Expected blocked: {bad_name}")
        self.assertFalse(self.fs.is_forbidden_filename("architecture-overview.md"))

        work = self.root / "workspace"
        (work / "projects/apollo/library").mkdir(parents=True)
        (work / "exports").mkdir(parents=True)

        # Ordinary project `library/` dir MUST be allowed (only OS ~/Library & /Library are blocked)
        lib_doc = work / "projects/apollo/library/handbook.md"
        lib_doc.write_text(
            "# Library Handbook\n\nCheck x==1 && y==2 and a==b || c==d without false highlight.\n",
            encoding="utf-8",
        )

        # Credential JSON/YAML files inside watch root MUST be skipped
        (work / "projects/apollo/client_secret_prod.json").write_text('{"client_secret":"s"}', encoding="utf-8")
        (work / "projects/apollo/gcp-service-account.json").write_text('{"type":"service_account"}', encoding="utf-8")
        (work / "projects/apollo/prod.secrets.yaml").write_text("db_pass: topsecret", encoding="utf-8")

        # Full multi-line PEM + truncated PEM (plain, YAML-indented, and Markdown `>` quoted)
        pem_head_rsa = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pem_end_rsa = "-----END RSA " + "PRIVATE KEY-----"
        pem_head_ssh = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
        pem_body_1 = "MIIEpAIBAAKCAQEASyntheticPrivateKeyBodyLine001+/="
        pem_body_2 = "MIIEpAIBAAKCAQEASyntheticPrivateKeyBodyLine002+/="
        pem_trunc_body = "b3BlbnNzaC1rZXktdjEAAAAASyntheticTruncatedPemBody999=="
        pem_yaml_body = "MIIEpAIBAAKCAQEASyntheticYamlIndentedPemBody777+/="
        pem_quote_body = "b3BlbnNzaC1rZXktdjEAAAAASyntheticQuotedPemBody888=="
        pem_note = work / "projects/apollo/deploy-notes.md"
        pem_note.write_text(
            f"# Deploy Notes\n\n{pem_head_rsa}\n{pem_body_1}\n{pem_body_2}\n{pem_end_rsa}\n\n"
            f"Keep this safe paragraph.\n\n"
            f"{pem_head_ssh}\nProc-Type: 4,ENCRYPTED\n\n{pem_trunc_body}\n\n"
            f"ssh_key: |\n  {pem_head_rsa}\n  Proc-Type: 4,ENCRYPTED\n\n  {pem_yaml_body}\n  -----END RSA PRI\n\n"
            f"> {pem_head_ssh}\n>\n> {pem_quote_body}\n> -----END OPENSSH\n>\n> Safe quoted note.\n",
            encoding="utf-8",
        )

        # XLSX with secret token inside sheet name list (`doc_meta["sheets"]`)
        sheet_secret = "sk-" + "LiveSheetSecretToken9876543210abcd"
        xlsx_path = work / "exports/metrics-sheet.xlsx"
        _make_synthetic_xlsx(xlsx_path, ["Overview", f"Creds-{sheet_secret}"], ["Q4 KPI summary"])

        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)
        rep = self._run_fs_subproc(
            {"watch_paths": [str(work)]},
            server.base_url,
            extra_env={"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"},
        )
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["ingest"]["created"], 3)

        dumped = json.dumps(server.events, ensure_ascii=False)
        self.assertNotIn("client_secret_prod.json", dumped)
        self.assertNotIn("gcp-service-account.json", dumped)
        self.assertNotIn("prod.secrets.yaml", dumped)
        self.assertNotIn(pem_body_1, dumped)
        self.assertNotIn(pem_body_2, dumped)
        self.assertNotIn(pem_trunc_body, dumped)
        self.assertNotIn(pem_yaml_body, dumped)
        self.assertNotIn(pem_quote_body, dumped)
        self.assertNotIn("-----END RSA PRI", dumped)
        self.assertNotIn("-----END OPENSSH", dumped)
        self.assertNotIn(sheet_secret, dumped)

        by_rel = {ev["context"]["path"]: ev for ev in server.events}
        # Project library/ dir synced cleanly without false highlight
        lib_ev = by_rel["projects/apollo/library/handbook.md"]
        self.assertEqual(lib_ev["context"].get("annotation_count", 0), 0)
        self.assertEqual(lib_ev["context"]["file_path"], "projects/apollo/library/handbook.md")
        self.assertEqual(lib_ev["context"]["doc_path"], "projects/apollo/library/handbook.md")

        # Full + truncated PEM redacted, surrounding safe paragraphs preserved, forced local_only
        pem_ev = by_rel["projects/apollo/deploy-notes.md"]
        self.assertIn("Keep this safe paragraph.", pem_ev["content"]["text"])
        self.assertIn("Safe quoted note.", pem_ev["content"]["text"])
        self.assertIn("[REDACTED_SECRET]", pem_ev["content"]["text"])
        self.assertEqual(pem_ev["privacy"]["tier"], "local_only")
        self.assertIn("secret_redacted", pem_ev["privacy"]["pii_tags"])

        # XLSX list[str] doc_meta["sheets"] redacted and forced local_only
        xlsx_ev = by_rel["exports/metrics-sheet.xlsx"]
        self.assertEqual(xlsx_ev["privacy"]["tier"], "local_only")
        self.assertIn("Creds-[REDACTED_SECRET]", xlsx_ev["context"]["file_meta"]["sheets"])


class TestLarkDocsConnector(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "hub"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.lark_docs = load("lark_docs_07", "plugins/rawmemory-connector-lark-docs/scripts/sync.py")
        self.verifier = load("verify_07_lark", "scripts/verify_and_pack.py")

    def _run_main(self, config: dict, server_url: str) -> dict:
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"RAW_MEMORY_WORKBENCH_URL": server_url}, clear=False), \
                mock.patch.object(sys, "argv", ["sync.py"]), redirect_stdout(out):
            self.assertEqual(self.lark_docs.main(), 0)
        return json.loads(out.getvalue().strip().splitlines()[-1])

    def test_auth_required_and_cli_missing_fail_cleanly(self) -> None:
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)

        with mock.patch.object(self.lark_docs.shutil, "which", return_value=None):
            rep = self._run_main({}, server.base_url)
        self.assertEqual(rep["status"], "cli_missing")

        missing_auth = json.dumps({"identities": {"user": {"status": "missing", "available": False}}})
        with mock.patch.object(self.lark_docs.shutil, "which", return_value="/usr/local/bin/lark-cli"), \
                mock.patch.object(self.lark_docs, "run_cmd_safe", return_value=(0, missing_auth, "")) as cli:
            rep = self._run_main({}, server.base_url)
        self.assertEqual(rep["status"], "auth_required")
        self.assertEqual(cli.call_count, 1)

    def test_multichannel_merge_signal_grading_and_three_pass_body_fetch(self) -> None:
        server = self.verifier._StandaloneSandboxServer()
        server.start()
        self.addCleanup(server.stop)

        state = {"rev": 1, "edit_time": "2026-12-20T10:00:00Z", "body": "# RFC\n\nInitial version citing https://example.feishu.cn/docx/doxcnPeer9999"}
        fetch_calls = []

        def fake_cli(cmd, **kwargs):
            prefix = "[lark-cli] [WARN] proxy detected\n"
            if cmd[1:3] == ["auth", "status"]:
                self.assertIn("--json", cmd)
                self.assertNotIn("--format", cmd)
                return 0, json.dumps({"identities": {"user": {"status": "ready", "available": True}}}), ""
            if cmd[1:3] == ["drive", "+search"]:
                # Exact real lark-cli Search v2 schema: `results` + `result_meta` + highlighted tags
                if "--edited-since" in cmd:
                    return 0, prefix + json.dumps({"total": 1, "has_more": False, "results": [{
                        "entity_token": "doxcnAlpha001",
                        "title_highlighted": "<h>Core</h> Architecture RFC",
                        "summary_highlighted": "Design <hb>spec</hb>.",
                        "url": "https://example.feishu.cn/docx/doxcnAlpha001?utm=1",
                        "result_meta": {"doc_types": ["DOCX"], "update_time_iso": state["edit_time"]},
                    }]}), ""
                if "--commented-since" in cmd:
                    return 0, prefix + json.dumps({"total": 1, "has_more": False, "results": [{
                        "docs_token": "doxcnBeta002", "docs_type": "docx",
                        "title": "API Review Checklist", "url": "https://example.feishu.cn/docx/doxcnBeta002",
                        "edit_time": "2026-12-19T08:00:00Z", "comment_time": "2026-12-21T09:00:00Z",
                    }]}), ""
                if "--opened-since" in cmd:
                    return 0, prefix + json.dumps({"total": 1, "has_more": False, "results": [{
                        "docs_token": "doxcnGamma003", "docs_type": "docx",
                        "title": "Team Directory Reference", "url": "https://example.feishu.cn/docx/doxcnGamma003",
                        "open_time_iso": "2026-12-22T09:00:00Z",
                    }]}), ""
            if cmd[1:3] == ["wiki", "+space-list"]:
                return 0, prefix + json.dumps({"data": {"items": [{"space_id": "sp_01", "name": "Core-Wiki"}]}}), ""
            if cmd[1:3] == ["wiki", "+node-list"]:
                if "sp_01" in cmd:
                    return 0, prefix + json.dumps({"data": {"items": [{
                        "space_id": "sp_01", "node_token": "wikcnNode01",
                        "obj_token": "doxcnAlpha001", "obj_type": "docx",
                        "title": "Core Architecture RFC", "obj_edit_time": state["edit_time"],
                    }]}}), ""
                return 0, json.dumps({"data": {"items": []}}), ""
            if cmd[1:3] == ["docs", "+fetch"]:
                # Exact real lark-cli docs +fetch schema: `{"ok": true, "data": {"document": {...}}}`
                tok = cmd[cmd.index("--doc") + 1]
                fetch_calls.append(tok)
                if tok == "doxcnAlpha001":
                    return 0, prefix + json.dumps({
                        "ok": True,
                        "data": {"document": {"document_id": tok, "revision_id": state["rev"], "content": state["body"]}},
                    }), ""
                return 0, prefix + json.dumps({
                    "ok": True,
                    "data": {"document": {"document_id": tok, "revision_id": 1, "content": f"# Doc {tok}\n\nSynthetic body for {tok}."}},
                }), ""
            return 1, "", "unexpected"

        with mock.patch.object(self.lark_docs.shutil, "which", return_value="/usr/local/bin/lark-cli"), \
                mock.patch.object(self.lark_docs, "run_cmd_safe", side_effect=fake_cli):
            # Pass 1: merges Alpha (edited + wiki_node -> edited/high), Beta (commented -> annotated/high), Gamma (opened -> passive/low)
            p1 = self._run_main({"include_my_library": False}, server.base_url)
            self.assertEqual(p1["status"], "ok")
            self.assertEqual(p1["ingest"]["created"], 3)
            self.assertEqual(len(fetch_calls), 3)

            by_sid = {ev["provenance"]["source_id"]: ev for ev in server.events}
            alpha = by_sid["lark_doc:doxcnAlpha001"]
            beta = by_sid["lark_doc:doxcnBeta002"]
            gamma = by_sid["lark_doc:doxcnGamma003"]
            self.assertEqual(alpha["content"]["title"], "Core Architecture RFC")
            self.assertIn("Initial version citing", alpha["content"]["text"])
            self.assertEqual(alpha["context"]["revision_id"], 1)
            self.assertEqual(alpha["privacy"]["tier"], "local_only")
            self.assertEqual(alpha["context"]["artifact_stage"], "edited")
            self.assertEqual(alpha["context"]["signal_strength"], "authored")
            self.assertEqual(alpha["context"]["doc_id"], "doxcnAlpha001")
            self.assertEqual(alpha["signal_hint"], "high")
            self.assertIn("doc:lark:doxcnAlpha001", alpha["anchors"])
            self.assertIn("wiki_node:wikcnNode01", alpha["anchors"])
            self.assertIn("ref_doc:lark:doxcnPeer9999", alpha["anchors"])
            self.assertIn("url:https://example.feishu.cn/docx/doxcnAlpha001", alpha["anchors"])

            self.assertEqual(beta["context"]["artifact_stage"], "annotated")
            self.assertEqual(beta["context"]["signal_strength"], "annotated")
            self.assertEqual(gamma["context"]["artifact_stage"], "viewed")
            self.assertEqual(gamma["context"]["signal_strength"], "passive")
            self.assertEqual(gamma["signal_hint"], "low")

            # Pass 2: unchanged -> skips docs +fetch for ALL 3 docs (including open-only via best_ts!) and submits 0 events
            fetch_before_p2 = len(fetch_calls)
            p2 = self._run_main({"include_my_library": False}, server.base_url)
            self.assertEqual(p2["ingest"]["created"], 0)
            self.assertEqual(p2["ingest"]["updated"], 0)
            self.assertEqual(fetch_calls[fetch_before_p2:], [])

            # Pass 3: Alpha edited upstream -> refetched and updated in place with same source_id & new content_hash!
            state["rev"] = 2
            state["edit_time"] = "2026-12-23T12:00:00Z"
            state["body"] = "# RFC v2\n\nUpdated architecture specification after final review."
            p3 = self._run_main({"include_my_library": False}, server.base_url)
            self.assertEqual(p3["ingest"]["updated"], 1)
            alpha_v2 = server.events[-1]
            self.assertEqual(alpha_v2["provenance"]["source_id"], alpha["provenance"]["source_id"])
            self.assertNotEqual(alpha_v2["provenance"]["content_hash"], alpha["provenance"]["content_hash"])
            self.assertEqual(alpha_v2["context"]["revision_id"], 2)

            # Mid-sync auth_required during body fetch stops further fetches & reports degraded (not ok)
            state["rev"] = 3
            state["edit_time"] = "2026-12-24T12:00:00Z"
            def fail_on_fetch(cmd, **kwargs):
                if cmd[1:3] == ["docs", "+fetch"]:
                    return 1, '{"error":{"type":"authentication","message":"need_user_authorization"}}', ""
                return fake_cli(cmd, **kwargs)
            with mock.patch.object(self.lark_docs, "run_cmd_safe", side_effect=fail_on_fetch):
                p4 = self._run_main({"include_my_library": False}, server.base_url)
            self.assertEqual(p4["status"], "degraded")

    def test_lark_docs_multiline_and_truncated_pem_redaction(self) -> None:
        pem_head = "-----BEGIN EC " + "PRIVATE KEY-----"
        pem_end = "-----END EC " + "PRIVATE KEY-----"
        pem_body = "MHcCAQEEISyntheticEcPrivateKeyBodyLine1234567890"
        trunc_body = "MHcCAQEEISyntheticTruncatedEcKeyBody9876543210"
        yaml_body = "MHcCAQEEISyntheticYamlIndentedEcBody5555555555"
        quote_body = "MHcCAQEEISyntheticQuotedEcKeyBody6666666666"
        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"}, clear=False):
            rt = self.lark_docs.PluginRuntime(self.lark_docs.PLUGIN_ID, self.lark_docs.SOURCE_NS, self.lark_docs.DEFAULT_PRIVACY)
            rec = self.lark_docs.normalize_doc_item(
                {
                    "docs_token": "doxcnPem001",
                    "docs_type": "docx",
                    "title": "Runbook",
                    "edit_time": "2026-12-23T10:00:00Z",
                    "markdown": (
                        f"# Runbook\n\n{pem_head}\n{pem_body}\n{pem_end}\n\n"
                        f"Safe operational note.\n\n{pem_head}\n{trunc_body}\n\n"
                        f"key: |\n  {pem_head}\n  {yaml_body}\n  -----END EC PRI\n\n"
                        f"> {pem_head}\n> {quote_body}\n> -----END EC"
                    ),
                },
                channel="edited",
            )
            assert rec is not None
            ev = self.lark_docs.build_lark_doc_event(rt, rec)
        assert ev is not None
        dumped = json.dumps(ev, ensure_ascii=False)
        self.assertNotIn(pem_body, dumped)
        self.assertNotIn(trunc_body, dumped)
        self.assertNotIn(yaml_body, dumped)
        self.assertNotIn(quote_body, dumped)
        self.assertNotIn("-----END EC PRI", dumped)
        self.assertIn("Safe operational note.", ev["content"]["text"])
        self.assertIn("[REDACTED_SECRET]", ev["content"]["text"])
        self.assertEqual(ev["privacy"]["tier"], "local_only")
        self.assertEqual(ev["context"]["doc_id"], "doxcnPem001")
        self.assertIn("doc:lark:doxcnPem001", ev["anchors"])


if __name__ == "__main__":
    unittest.main()
