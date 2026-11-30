#!/usr/bin/env python3
"""Obsidian Vault read-only connector for Raw Memory (`notes.obsidian`)."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import PluginRuntime, now_ms, parse_csv_list, sha256_text  # noqa: E402

PLUGIN_ID = "rawmemory-connector-obsidian"
SOURCE_NS = "notes.obsidian"
DEFAULT_PRIVACY = "shareable"

WIKILINK_RE = re.compile(r"\[\[([^\]|#]+)(?:[|#][^\]]*)?\]\]")
INLINE_TAG_RE = re.compile(r"(?:^|[\s(])#([A-Za-z0-9_\-/\u4e00-\u9fff]{1,48})")
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)


def discover_vaults(configured_paths: List[str]) -> List[Tuple[str, Path]]:
    """Locate configured or Obsidian-registered vaults cleanly without failing on missing dirs."""
    found: List[Tuple[str, Path]] = []
    seen: set = set()

    def _add(p: Path) -> None:
        try:
            rp = p.expanduser().resolve()
        except OSError:
            return
        if not rp.is_dir():
            return
        key = str(rp)
        if key in seen:
            return
        seen.add(key)
        found.append((rp.name or "vault", rp))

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


def scan_vault_notes(
    vault_name: str,
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
) -> List[Tuple[float, str, Path, Path]]:
    """Collect markdown files sorted by most recently modified first."""
    collected: List[Tuple[float, str, Path, Path]] = []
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
            if st.st_size == 0 or st.st_size > 2 * 1024 * 1024:
                continue
            collected.append((st.st_mtime, vault_name, vault_dir, full))
    collected.sort(key=lambda item: item[0], reverse=True)
    return collected[:max_files]


def build_note_event(rt: PluginRuntime, mtime: float, vault_name: str, vault_dir: Path, md_path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw_text = md_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    if not raw_text.strip():
        return None

    rel = md_path.relative_to(vault_dir).as_posix()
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

    folder = md_path.parent.relative_to(vault_dir).as_posix()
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
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "vault_paths": [],
            "exclude_folders": [".obsidian", ".trash", ".git", "templates", "Templates"],
            "max_files": "500",
        }
    )
    exclude = set(parse_csv_list(cfg.get("exclude_folders")))
    exclude.update({".obsidian", ".trash", ".git"})
    try:
        max_files = max(1, min(5000, int(str(cfg.get("max_files") or "500").strip())))
    except ValueError:
        max_files = 500

    notes_to_parse: List[Tuple[float, str, Path, Path]] = []
    notes_msg: List[str] = []

    if rt.is_fixture_mode:
        notes_to_parse = scan_vault_notes("demo-vault", rt.fixture_dir, exclude, max_files)
    else:
        vaults = discover_vaults(parse_csv_list(cfg.get("vault_paths")))
        if not vaults:
            rt.emit_summary(
                status="no_vaults_found",
                ingest={"submitted": 0, "created": 0, "existing": 0},
                notes=["未检测到 Obsidian Vault；请在插件设置中填写 vault_paths。"],
            )
            return 0
        per_vault_cap = max(50, max_files // max(1, len(vaults)))
        for vname, vdir in vaults:
            notes_to_parse.extend(scan_vault_notes(vname, vdir, exclude, per_vault_cap))
        notes_to_parse.sort(key=lambda item: item[0], reverse=True)
        notes_to_parse = notes_to_parse[:max_files]
        notes_msg.append(f"vaults_scanned={len(vaults)}")

    events: List[Dict[str, Any]] = []
    for mtime, vname, vdir, md_path in notes_to_parse:
        ev = build_note_event(rt, mtime, vname, vdir, md_path)
        if ev is not None:
            events.append(ev)

    ingest = rt.post_events(events)
    if not rt.is_fixture_mode:
        rt.save_checkpoint({"last_sync_ms": now_ms(), "events_submitted": len(events)})
    rt.emit_summary(status="ok", ingest=ingest, notes=notes_msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
