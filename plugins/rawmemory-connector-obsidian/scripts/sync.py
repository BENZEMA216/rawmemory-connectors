#!/usr/bin/env python3
"""Obsidian Vault read-only connector for Raw Memory (`notes.obsidian`).

Hardened for macOS iCloud Drive / TCC-protected vaults:
  - Scans each discovered vault in an isolated short-timeout subprocess so a single
    cloud-evicted or TCC-blocked folder never stalls other healthy local vaults.
  - Uses an incremental mtime checkpoint to skip unchanged notes on subsequent runs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import PluginRuntime, now_ms, parse_csv_list, run_cmd_safe, sha256_text  # noqa: E402

PLUGIN_ID = "rawmemory-connector-obsidian"
SOURCE_NS = "notes.obsidian"
DEFAULT_PRIVACY = "shareable"

WIKILINK_RE = re.compile(r"\[\[([^\]|#]+)(?:[|#][^\]]*)?\]\]")
INLINE_TAG_RE = re.compile(r"(?:^|[\s(])#([A-Za-z0-9_\-/\u4e00-\u9fff]{1,48})")
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
DEFAULT_EXCLUDES = {
    ".obsidian",
    ".trash",
    ".git",
    "templates",
    "Templates",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
}


def discover_vaults(configured_paths: List[str]) -> List[Tuple[str, Path]]:
    """Locate configured or Obsidian-registered vaults cleanly without blocking on disk."""
    found: List[Tuple[str, Path]] = []
    seen: set = set()

    def _add(p: Path) -> None:
        raw_str = os.path.expanduser(str(p))
        key = os.path.normpath(raw_str)
        if not key or key in seen:
            return
        seen.add(key)
        path_obj = Path(key)
        found.append((path_obj.name or "vault", path_obj))

    for raw in configured_paths:
        if raw.strip():
            _add(Path(raw.strip()))

    home = Path.home()
    candidates = [
        home / "Library" / "Application Support" / "obsidian" / "obsidian.json",
        home / ".config" / "obsidian" / "obsidian.json",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "obsidian" / "obsidian.json")

    for cfg_file in candidates:
        if not cfg_file.is_file():
            continue
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            vaults = data.get("vaults") or {}
            if isinstance(vaults, dict):
                for entry in vaults.values():
                    if isinstance(entry, dict) and entry.get("path"):
                        _add(Path(str(entry["path"])))
        except (OSError, ValueError):
            continue
    return found


def parse_frontmatter(raw_text: str) -> Tuple[Dict[str, Any], str]:
    """Minimal pure-stdlib YAML frontmatter parser covering title, tags, aliases."""
    if not raw_text.startswith("---"):
        return {}, raw_text
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw_text
    end_idx = None
    for idx in range(1, min(len(lines), 120)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        return {}, raw_text

    meta: Dict[str, Any] = {}
    current_list_key: Optional[str] = None
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key:
            meta.setdefault(current_list_key, []).append(stripped[2:].strip().strip("'\""))
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if not val:
                current_list_key = key
                meta.setdefault(key, [])
            elif val.startswith("[") and val.endswith("]"):
                current_list_key = None
                meta[key] = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
            else:
                current_list_key = None
                meta[key] = val.strip("'\"")

    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    return meta, body


SF_DATALESS = 0x40000000  # macOS APFS / FileProvider cloud-evicted placeholder


def is_cloud_dataless(st: os.stat_result) -> bool:
    """Detect macOS iCloud / FileProvider evicted placeholder files whose read blocks."""
    if getattr(st, "st_flags", 0) & SF_DATALESS:
        return True
    if st.st_size > 0 and getattr(st, "st_blocks", 1) == 0:
        return True
    return False


def scan_vault_notes_direct(
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
) -> List[Tuple[float, str]]:
    """Return [(mtime, rel_posix_path)] sorted newest-first inside one vault."""
    if not vault_dir.is_dir():
        return []
    collected: List[Tuple[float, str]] = []
    for dirpath, dirnames, filenames in os.walk(str(vault_dir)):
        dirnames[:] = sorted(
            d for d in dirnames if d not in exclude_folders and not d.startswith(".")
        )
        for fname in filenames:
            if not fname.lower().endswith(".md") or fname.startswith("."):
                continue
            full = Path(dirpath) / fname
            try:
                st = full.stat()
            except OSError:
                continue
            if st.st_size == 0 or st.st_size > 2 * 1024 * 1024 or is_cloud_dataless(st):
                continue
            rel = full.relative_to(vault_dir).as_posix()
            collected.append((st.st_mtime, rel))
    collected.sort(key=lambda item: item[0], reverse=True)
    return collected[:max_files]


def scan_vault_isolated(
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
    timeout_s: float = 4.0,
) -> Tuple[List[Tuple[float, str]], Optional[str]]:
    """Scan a single vault in a short-timeout child process to prevent macOS TCC/iCloud hangs."""
    rc, stdout, _ = run_cmd_safe(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--scan-vault",
            str(vault_dir),
            "--exclude",
            ",".join(sorted(exclude_folders)),
            "--max-files",
            str(max_files),
        ],
        timeout_s=timeout_s,
    )
    if rc == 124:
        return [], "vault_scan_timeout (疑似受 macOS TCC 权限或 iCloud 云端占位阻塞，已自动跳过以保障其余 Vault 同步)"
    if rc != 0:
        return [], f"vault_scan_skipped(rc={rc})"
    try:
        rows = json.loads(stdout.strip() or "[]")
        return [(float(r[0]), str(r[1])) for r in rows if isinstance(r, list) and len(r) == 2], None
    except (ValueError, TypeError):
        return [], "vault_scan_parse_error"


def build_note_event(rt: PluginRuntime, mtime: float, vault_name: str, vault_dir: Path, rel: str) -> Optional[Dict[str, Any]]:
    md_path = vault_dir / rel
    try:
        if is_cloud_dataless(md_path.stat()):
            return None
        raw_text = md_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    if not raw_text.strip():
        return None

    meta, body = parse_frontmatter(raw_text)
    h1_match = H1_RE.search(body)
    title = str(meta.get("title") or (h1_match.group(1) if h1_match else md_path.stem)).strip()

    tags: List[str] = []
    fm_tags = meta.get("tags")
    if isinstance(fm_tags, list):
        tags.extend(str(t).lstrip("#") for t in fm_tags)
    elif isinstance(fm_tags, str):
        tags.extend(t.lstrip("#") for t in parse_csv_list(fm_tags))
    tags.extend(m.group(1) for m in INLINE_TAG_RE.finditer(body))

    wikilinks = sorted({m.group(1).strip() for m in WIKILINK_RE.finditer(body) if m.group(1).strip()})[:40]
    anchors = [f"vault:{vault_name}", *[f"tag:{t}" for t in sorted(set(tags))[:20]], *[f"link:{w}" for w in wikilinks[:20]]]

    folder = Path(rel).parent.as_posix()
    if folder == ".":
        folder = ""

    source_id = f"obsidian:{sha256_text(f'{vault_name}:{rel}')[:32]}"
    t_start = int(mtime * 1000) if mtime > 0 else now_ms()
    return rt.make_event(
        kind="note",
        t_start=t_start,
        source_id=source_id,
        title=title,
        text=body,
        actor="owner",
        project=vault_name,
        tags=tags,
        extra_content={"wikilinks": wikilinks, "path": rel},
        context={"vault": vault_name, "folder": folder, "path": rel, "char_len": len(body)},
        anchors=anchors,
        locator=f"obsidian://open?vault={vault_name}&file={rel}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--scan-vault", default=None)
    parser.add_argument("--exclude", default="")
    parser.add_argument("--max-files", type=int, default=300)
    args, _ = parser.parse_known_args()

    if args.scan_vault:
        excl = set(parse_csv_list(args.exclude)) | DEFAULT_EXCLUDES
        items = scan_vault_notes_direct(Path(args.scan_vault), excl, max(1, min(5000, args.max_files)))
        print(json.dumps([[m, r] for m, r in items], ensure_ascii=False))
        return 0

    t0 = time.monotonic()
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "vault_paths": [],
            "exclude_folders": sorted(DEFAULT_EXCLUDES),
            "max_files": "300",
        }
    )
    exclude = set(parse_csv_list(cfg.get("exclude_folders"))) | DEFAULT_EXCLUDES
    try:
        max_files = max(1, min(2000, int(str(cfg.get("max_files") or "300").strip())))
    except ValueError:
        max_files = 300

    candidates: List[Tuple[float, str, Path, str]] = []
    notes_msg: List[str] = []

    if rt.is_fixture_mode:
        for mtime, rel in scan_vault_notes_direct(rt.fixture_dir, exclude, max_files):
            candidates.append((mtime, "demo-vault", rt.fixture_dir, rel))
    else:
        vaults = discover_vaults(parse_csv_list(cfg.get("vault_paths")))
        if not vaults:
            rt.emit_summary(
                status="no_vaults_found",
                ingest={"submitted": 0, "created": 0, "existing": 0},
                notes=["未检测到 Obsidian Vault；请在插件设置中填写 vault_paths。"],
            )
            return 0
        ok_vaults = 0
        skipped_vaults = 0
        for vname, vdir in vaults:
            if time.monotonic() - t0 > 14.0:
                notes_msg.append("scan_time_budget_reached")
                break
            rows, warn = scan_vault_isolated(vdir, exclude, max_files, timeout_s=4.0)
            if warn:
                skipped_vaults += 1
                notes_msg.append(warn)
                continue
            ok_vaults += 1
            for mtime, rel in rows:
                candidates.append((mtime, vname, vdir, rel))
        candidates.sort(key=lambda item: item[0], reverse=True)
        notes_msg.append(f"vaults_ok={ok_vaults}, vaults_skipped={skipped_vaults}, total_discovered={len(candidates)}")

    # Incremental checkpoint filter (live mode only; fixture mode always submits to prove HubStore idempotency)
    ckpt = {} if rt.is_fixture_mode else rt.load_checkpoint()
    seen_mtimes: Dict[str, int] = dict(ckpt.get("seen_mtimes") or {}) if isinstance(ckpt.get("seen_mtimes"), dict) else {}

    events: List[Dict[str, Any]] = []
    skipped_unchanged = 0
    for mtime, vname, vdir, rel in candidates:
        if len(events) >= max_files:
            break
        if not rt.is_fixture_mode and time.monotonic() - t0 > 20.0:
            notes_msg.append("ingest_time_budget_reached (再次点击同步将继续增量补齐剩余笔记)")
            break
        sid = f"obsidian:{sha256_text(f'{vname}:{rel}')[:32]}"
        mtime_ms = int(mtime * 1000)
        if not rt.is_fixture_mode and seen_mtimes.get(sid) == mtime_ms:
            skipped_unchanged += 1
            continue
        ev = build_note_event(rt, mtime, vname, vdir, rel)
        if ev is not None:
            events.append(ev)
            seen_mtimes[sid] = mtime_ms

    ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
    if not rt.is_fixture_mode:
        # Keep checkpoint bounded to 10k entries
        if len(seen_mtimes) > 10000:
            newest_keys = sorted(seen_mtimes.items(), key=lambda kv: kv[1], reverse=True)[:10000]
            seen_mtimes = dict(newest_keys)
        rt.save_checkpoint({"last_sync_ms": now_ms(), "seen_mtimes": seen_mtimes})

    rt.emit_summary(
        status="ok",
        ingest=ingest,
        notes=notes_msg,
        extra={"skipped_unchanged": skipped_unchanged, "elapsed_s": round(time.monotonic() - t0, 2)},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
