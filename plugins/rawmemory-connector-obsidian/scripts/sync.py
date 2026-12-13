#!/usr/bin/env python3
"""Obsidian Vault read-only connector for Raw Memory (`notes.obsidian`).

Hardened for macOS iCloud Drive / TCC-protected vaults & v2 Context Contract:
  - Scans each discovered vault in an isolated short-timeout subprocess so a single
    cloud-evicted or TCC-blocked folder never stalls other healthy local vaults.
  - Uses incremental mtime + content_hash checkpoint so edited notes re-sync with
    an updated `provenance.content_hash` while untouched notes are skipped.
  - Filters empty and template-only notes via `is_low_signal_empty` before ingest.
  - Emits `signal_hint` and `project_hint` under `consumption_mode: narrative`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    decode_text,
    is_low_signal_empty,
    now_ms,
    parse_csv_list,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-obsidian"
SOURCE_NS = "notes.obsidian"
DEFAULT_PRIVACY = "shareable"

WIKILINK_RE = re.compile(r"!?\[\[([^\[\]|#\n]+)(#[^\[\]|\n]*)?(?:\|([^\[\]\n]*))?\]\]")
CALLOUT_RE = re.compile(r"^(\s*>+\s*)\[![\w-]+\][+-]?\s*")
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
HIGH_SIGNAL_KEYWORDS = frozenset(
    {
        "decision",
        "decisions",
        "rfc",
        "adr",
        "architecture",
        "spec",
        "roadmap",
        "milestone",
        "design",
        "review",
        "postmortem",
        "summary",
        "playbook",
        "project",
        "决策",
        "架构",
        "方案",
        "复盘",
        "总结",
    }
)
LOW_SIGNAL_KEYWORDS = frozenset(
    {
        "scratch",
        "scratchpad",
        "inbox",
        "clippings",
        "archive",
        "tmp",
        "temp",
        "草稿",
        "暂存",
    }
)


def discover_vaults(configured_paths: List[str]) -> List[Tuple[str, Path]]:
    """Locate configured or Obsidian-registered vaults cleanly without blocking on disk."""
    found: List[Tuple[str, Path]] = []
    seen: set = set()

    def _add(p: Path) -> None:
        raw_str = os.path.expanduser(str(p))
        key = os.path.normpath(raw_str)
        if not os.path.isabs(key) or key in seen:
            return
        seen.add(key)
        path_obj = Path(key)
        found.append((path_obj.name or "vault", path_obj))

    for raw in configured_paths:
        if raw.strip():
            _add(Path(raw.strip()))

    # Configured roots are an allowlist, never a request to expand the scan.
    if configured_paths:
        return found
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
            data = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict):
                continue
            vaults = data.get("vaults") or {}
            if isinstance(vaults, dict):
                for entry in vaults.values():
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                        _add(Path(entry["path"]))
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
                meta[key] = []
            elif val.startswith("[") and val.endswith("]"):
                current_list_key = None
                meta[key] = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
            else:
                current_list_key = None
                meta[key] = val.strip("'\"")

    if not meta:
        return {}, raw_text
    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    return meta, body


def clean_markdown(body: str) -> Tuple[str, List[str]]:
    """Keep display labels in prose and collect link targets separately. Preserve fenced examples."""
    links = set()

    def label(match):
        target = match[1].strip()
        if target:
            links.add(target)
        return (match[3] or "").strip() or target + (match[2] or "")

    lines = []
    fence = ""
    for line in body.splitlines():
        marker = line.lstrip()[:3]
        if marker in ("~~~", "```"):
            if not fence or marker == fence:
                fence = "" if fence else marker
        elif not fence:
            line = CALLOUT_RE.sub(r"\1", line)
            line = WIKILINK_RE.sub(label, line)
        lines.append(line)
    return "\n".join(lines), sorted(links)[:40]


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
    offset: int = 0,
) -> List[Tuple[float, str]]:
    """Return [(mtime, rel_posix_path)] sorted newest-first inside one vault."""
    if vault_dir.is_symlink() or not vault_dir.is_dir():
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
                st = full.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > 2 * 1024 * 1024 or is_cloud_dataless(st):
                continue
            rel = full.relative_to(vault_dir).as_posix()
            collected.append((st.st_mtime, rel))
    collected.sort(key=lambda item: (-item[0], item[1]))
    return collected[offset:offset + max_files]


def scan_vault_isolated(
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
    timeout_s: float = 4.0,
    offset: int = 0,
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
            "--offset",
            str(offset),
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


def _is_template_frontmatter(meta: Dict[str, Any]) -> bool:
    if str(meta.get("template") or "").strip().lower() in {"true", "yes", "1"}:
        return True
    if str(meta.get("type") or "").strip().lower() in {"template", "templater"}:
        return True
    return False


def classify_note_signal(
    meta: Dict[str, Any],
    rel: str,
    body: str,
    tags: List[str],
    wikilinks: List[str],
) -> str:
    """Classify Obsidian note importance into v2 signal_hint ('high' | 'normal' | 'low')."""
    explicit = str(meta.get("signal") or meta.get("signal_hint") or "").strip().lower()
    if explicit in {"high", "normal", "low"}:
        return explicit

    if str(meta.get("pinned") or "").strip().lower() in {"true", "yes", "1"}:
        return "high"

    status = str(meta.get("status") or "").strip().lower()
    if status in {"decision", "rfc", "spec", "active", "accepted"}:
        return "high"

    tokens = {t.lower().split("/")[0] for t in tags if t}
    for part in Path(rel).parts:
        for tok in re.split(r"[^a-zA-Z0-9\u4e00-\u9fff]+", part.lower()):
            if tok:
                tokens.add(tok)

    if tokens & HIGH_SIGNAL_KEYWORDS:
        return "high"
    if tokens & LOW_SIGNAL_KEYWORDS:
        return "low"
    if len(body) >= 400 and (len(wikilinks) >= 2 or len(tags) >= 2):
        return "high"
    if len(body) < 80 and not wikilinks and not tags:
        return "low"
    return "normal"


def resolve_project_hint(meta: Dict[str, Any], vault_name: str, rel: str) -> str:
    fm_proj = str(meta.get("project") or "").strip()
    if fm_proj:
        return fm_proj
    parts = Path(rel).parts
    if len(parts) >= 3 and parts[0].lower() in {"projects", "project", "work", "项目"}:
        return parts[1]
    return vault_name


def build_note_event(
    rt: PluginRuntime, mtime: float, vault_name: str, vault_dir: Path, rel: str, *, identity: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    md_path = vault_dir / rel
    try:
        if vault_dir.is_symlink() or Path(rel).is_absolute() or ".." in Path(rel).parts:
            return None
        if md_path.resolve(strict=True) != vault_dir.resolve(strict=True) / rel:
            return None
        st = md_path.lstat()
        if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st) or st.st_size > 2 * 1024 * 1024:
            return None
        fd = os.open(md_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as handle:
            current = os.fstat(handle.fileno())
            if not os.path.samestat(current, st) or not stat.S_ISREG(current.st_mode):
                return None
            raw = handle.read(2 * 1024 * 1024 + 1)
            if len(raw) != st.st_size:
                return None
            raw_text = decode_text(raw)
    except (OSError, RuntimeError, ValueError):
        return None
    if not raw_text.strip():
        return None

    meta, body = parse_frontmatter(raw_text)
    if _is_template_frontmatter(meta):
        return None

    body, wikilinks = clean_markdown(body)
    h1_match = H1_RE.search(body)
    title = str(meta.get("title") or (h1_match.group(1) if h1_match else md_path.stem)).strip()
    if is_low_signal_empty(title, body):
        return None

    tags: List[str] = []
    fm_tags = meta.get("tags")
    if isinstance(fm_tags, list):
        tags.extend(str(t).lstrip("#") for t in fm_tags)
    elif isinstance(fm_tags, str):
        tags.extend(t.lstrip("#") for t in parse_csv_list(fm_tags))
    tags.extend(m.group(1) for m in INLINE_TAG_RE.finditer(body))
    sorted_tags = sorted({t.strip() for t in tags if t.strip()})

    anchors = [f"vault:{vault_name}", *[f"tag:{t}" for t in sorted_tags[:20]], *[f"link:{w}" for w in wikilinks[:20]]]

    folder = Path(rel).parent.as_posix()
    if folder == ".":
        folder = ""

    signal_hint = classify_note_signal(meta, rel, body, sorted_tags, wikilinks)
    project_hint = resolve_project_hint(meta, vault_name, rel)
    source_id = f"obsidian:{sha256_text(f'{identity or vault_name}:{rel}')[:32]}"
    t_start = int(mtime * 1000) if mtime > 0 else now_ms()
    return rt.make_event(
        kind="note",
        t_start=t_start,
        source_id=source_id,
        title=title,
        text=body,
        actor="owner",
        project=vault_name,
        project_hint=project_hint,
        signal_hint=signal_hint,
        tags=sorted_tags,
        extra_content={"wikilinks": wikilinks, "path": rel},
        context={"vault": vault_name, "folder": folder, "path": rel, "char_len": len(body)},
        anchors=anchors,
        locator=f"obsidian://open?vault={quote(vault_name, safe='')}&file={quote(rel)}",
        content_hash_extra={"tags": sorted_tags, "wikilinks": wikilinks},
    )


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--scan-vault", default=None)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--exclude", default="")
    parser.add_argument("--max-files", type=int, default=300)
    args, _ = parser.parse_known_args()

    if args.scan_vault:
        excl = set(parse_csv_list(args.exclude)) | DEFAULT_EXCLUDES
        root = Path(args.scan_vault)
        if root.is_symlink() or not root.is_dir() or not os.access(root, os.R_OK | os.X_OK):
            return 2
        items = scan_vault_notes_direct(root, excl, max(1, min(5000, args.max_files)), max(0, args.offset))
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

    ckpt = {} if rt.is_fixture_mode else rt.load_checkpoint()
    offsets = ckpt.get("offsets") if isinstance(ckpt.get("offsets"), dict) else {}
    bindings = ckpt.get("bindings") if isinstance(ckpt.get("bindings"), dict) else {}
    identities: Dict[Path, str] = {}
    pages: Dict[Path, Tuple[str, int, int, bool]] = {}
    candidates: List[Tuple[float, str, Path, str]] = []
    notes_msg: List[str] = []
    degraded = False
    turn = ckpt.get("next_vault", 0)
    if type(turn) is not int or turn < 0:
        turn = 0

    if rt.is_fixture_mode:
        for mtime, rel in scan_vault_notes_direct(rt.fixture_dir, exclude, max_files):
            candidates.append((mtime, "demo-vault", rt.fixture_dir, rel))
    else:
        selected = cfg.get("vault_paths")
        if not isinstance(selected, (list, str)) or (
            isinstance(selected, list) and not all(isinstance(value, str) for value in selected)
        ):
            raise RuntimeError("Invalid vault selection")
        configured = parse_csv_list(selected)
        if selected and not configured:
            raise RuntimeError("Empty vault selection")
        vaults = discover_vaults(configured)
        if not vaults:
            rt.emit_summary(
                status="degraded",
                ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                notes=["未检测到 Obsidian Vault；请在插件设置中填写 vault_paths。"],
            )
            return 0
        ok_vaults = 0
        skipped_vaults = 0
        # Keep the original ID for a previously bound root. A second vault with the
        # same basename must never overwrite its evidence at matching relative paths.
        for vname, vdir in vaults:
            root_key = sha256_text(os.path.normcase(os.path.abspath(vdir)))
            owner = bindings.setdefault(vname, root_key)
            identities[vdir] = vname if owner == root_key else f"{vname}@{root_key[:16]}"
        turn %= len(vaults)
        vaults = vaults[turn:] + vaults[:turn]
        turn = (turn + 1) % len(vaults)
        page_size = max(64, max_files)
        for vname, vdir in vaults:
            if time.monotonic() - t0 > 14.0:
                degraded = True
                notes_msg.append("scan_time_budget_reached")
                break
            key = sha256_text(identities[vdir])
            offset = offsets.get(key, 0)
            if type(offset) is not int or offset < 0:
                offset = 0
            rows, warn = scan_vault_isolated(vdir, exclude, page_size + 1, timeout_s=4.0, offset=offset)
            if not warn and offset and not rows:
                # The vault shrank since the last page. Resume from its current head immediately.
                offset = 0
                rows, warn = scan_vault_isolated(vdir, exclude, page_size + 1, timeout_s=4.0)
            if warn:
                skipped_vaults += 1
                degraded = True
                notes_msg.append(warn)
                continue
            ok_vaults += 1
            # Preserve each root's scan order. Advance only over rows examined before an acknowledged batch.
            pages[vdir] = (key, offset, min(len(rows), page_size), len(rows) > page_size)
            for mtime, rel in rows[:page_size]:
                candidates.append((mtime, vname, vdir, rel))
        notes_msg.append(f"vaults_ok={ok_vaults}, vaults_skipped={skipped_vaults}, total_discovered={len(candidates)}")

    # Incremental checkpoint filter (live mode only; fixture mode always submits to prove HubStore idempotency)
    consumed: Dict[Path, int] = {}
    seen_mtimes: Dict[str, int] = dict(ckpt.get("seen_mtimes") or {}) if isinstance(ckpt.get("seen_mtimes"), dict) else {}
    seen_hashes: Dict[str, str] = dict(ckpt.get("seen_hashes") or {}) if isinstance(ckpt.get("seen_hashes"), dict) else {}
    if ckpt.get("parser_version") != 2:
        # Re-parse older pages once, including previously garbled text with an unchanged mtime.
        seen_mtimes.clear()

    events: List[Dict[str, Any]] = []
    skipped_unchanged = 0
    skipped_empty = 0
    for mtime, vname, vdir, rel in candidates:
        if len(events) >= max_files:
            break
        if not rt.is_fixture_mode and time.monotonic() - t0 > 20.0:
            degraded = True
            notes_msg.append("ingest_time_budget_reached (再次点击同步将继续增量补齐剩余笔记)")
            break
        consumed[vdir] = consumed.get(vdir, 0) + 1
        identity = identities.get(vdir, vname)
        sid = f"obsidian:{sha256_text(f'{identity}:{rel}')[:32]}"
        mtime_ms = int(mtime * 1_000_000)
        if not rt.is_fixture_mode and seen_mtimes.get(sid) == mtime_ms and sid in seen_hashes:
            skipped_unchanged += 1
            continue
        ev = build_note_event(rt, mtime, vname, vdir, rel, identity=identity)
        if ev is None:
            skipped_empty += 1
            continue
        ev_hash = str((ev.get("provenance") or {}).get("content_hash") or "")
        if not rt.is_fixture_mode and ev_hash and seen_hashes.get(sid) == ev_hash:
            seen_mtimes[sid] = mtime_ms
            skipped_unchanged += 1
            continue
        events.append(ev)
        seen_mtimes[sid] = mtime_ms
        if ev_hash:
            seen_hashes[sid] = ev_hash

    ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
    if not rt.is_fixture_mode:
        # Keep checkpoint bounded to 10k entries
        if len(seen_mtimes) > 10000:
            newest_keys = sorted(seen_mtimes.items(), key=lambda kv: kv[1], reverse=True)[:10000]
            seen_mtimes = dict(newest_keys)
            keep_set = set(seen_mtimes.keys())
            seen_hashes = {k: v for k, v in seen_hashes.items() if k in keep_set}
        for root, (key, offset, available, more) in pages.items():
            used = consumed.get(root, 0)
            offsets[key] = offset + used if more or used < available else 0
        rt.save_checkpoint({
            "last_sync_ms": ckpt.get("last_sync_ms", 0) if degraded else now_ms(),
            "seen_mtimes": seen_mtimes, "seen_hashes": seen_hashes,
            "parser_version": 2,
            "offsets": offsets, "bindings": bindings, "next_vault": turn,
        })

    rt.emit_summary(
        status="degraded" if degraded else "ok",
        ingest=ingest,
        notes=notes_msg,
        extra={
            "skipped_unchanged": skipped_unchanged,
            "skipped_empty": skipped_empty,
            "elapsed_s": round(time.monotonic() - t0, 2),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
