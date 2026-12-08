"""Regression tests for community connectors (REC-211)."""

from __future__ import annotations

import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestObsidianDatalessGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.obsidian = _load_module(
            "obsidian_sync",
            "plugins/rawmemory-connector-obsidian/scripts/sync.py",
        )

    def test_detects_sf_dataless_flag(self) -> None:
        st = SimpleNamespace(st_flags=self.obsidian.SF_DATALESS, st_size=128, st_blocks=8)
        self.assertTrue(self.obsidian.is_cloud_dataless(st))

    def test_detects_zero_blocks_nonzero_size(self) -> None:
        st = SimpleNamespace(st_flags=0, st_size=4096, st_blocks=0)
        self.assertTrue(self.obsidian.is_cloud_dataless(st))

    def test_allows_normal_materialized_file(self) -> None:
        st = SimpleNamespace(st_flags=0, st_size=512, st_blocks=8)
        self.assertFalse(self.obsidian.is_cloud_dataless(st))


class TestThingsWalSidecarCopy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.things = _load_module(
            "things_sync",
            "plugins/rawmemory-connector-things/scripts/sync.py",
        )

    def test_reads_uncheckpointed_wal_rows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rm_things_wal_test_") as td:
            db_path = Path(td) / "main.sqlite"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_autocheckpoint=0")
                conn.execute("CREATE TABLE TMArea (uuid TEXT PRIMARY KEY, title TEXT)")
                conn.execute("CREATE TABLE TMTask (uuid TEXT PRIMARY KEY, title TEXT, notes TEXT, status INT, type INT, trashed INT, project TEXT, area TEXT, creationDate REAL, userModificationDate REAL, stopDate REAL)")
                conn.execute("INSERT INTO TMArea VALUES ('a1', 'Engineering')")
                conn.execute("INSERT INTO TMTask VALUES ('p1', 'Core', '', 0, 1, 0, NULL, 'a1', 1700000000, 1700000001, NULL)")
                conn.commit()
                # Write a task that remains in the WAL file while writer keeps WAL uncheckpointed
                conn.execute("INSERT INTO TMTask VALUES ('t1', 'Uncheckpointed WAL Task', 'notes', 0, 0, 0, 'p1', 'a1', 1700000002, 1700000003, NULL)")
                conn.commit()
                self.assertTrue(Path(f"{db_path}-wal").is_file())
                tasks, err = self.things.query_things_sqlite(db_path, include_completed=True, max_tasks=50)
            finally:
                conn.close()

            self.assertIsNone(err)
            names = [t["name"] for t in tasks]
            self.assertIn("Uncheckpointed WAL Task", names)


if __name__ == "__main__":
    unittest.main()
