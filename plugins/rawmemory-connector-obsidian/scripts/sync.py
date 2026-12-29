#!/usr/bin/env python3
"""Obsidian Vault read-only connector for Raw Memory (`notes.obsidian`).

Hardened for macOS iCloud Drive / TCC-protected vaults & v2 Context Contract:
  - Scans each discovered vault in an isolated short-timeout subprocess so a single
    cloud-evicted or TCC-blocked folder never stalls other healthy local vaults.
  - Performs full-vault lightweight stat inventory `(mtime_ns, size)` on every tick
    so newly created or edited notes anywhere in a large vault are ALWAYS detected
    immediately (never hidden behind historical pagination offsets).
  - Surfaces explicit iCloud `dataless` placeholder skip counts instead of reporting
    false-green empty vaults silently.
  - Extracts YAML Frontmatter, `#tags`, structured `[[wiki-links]]` reference graph,
    active `==highlight==` annotations, callout types, and unified `signal_strength` /
    `artifact_stage` metadata under `consumption_mode: narrative`.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    publication_declared,
    _read_regular,
    PluginRuntime,
    read_state,
    MAX_CONFIG_BYTES,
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
MAX_OBSIDIAN_CONFIG_BYTES = 2 * 1024 * 1024
PARSER_VERSION = 3
MAX_CHECKPOINT_ENTRIES = 50000
MAX_INVENTORY_FILES = 50000
IDLE_VERIFY_SLICE = 16
LEGACY_BODY_CHARS = 120000
# Stop before reading the next note, allowing one bounded event past this watermark.
STAGED_PAYLOAD_BYTES = 8 * 1024 * 1024
DEFAULT_SCAN_TIMEOUT_S = 8.0
MIN_SCAN_TIMEOUT_S = 1.0
MAX_SCAN_TIMEOUT_S = 30.0

WIKILINK_RE = re.compile(r"(!?)\[\[([^\[\]|#\n]+)(#[^\[\]|\n]*)?(?:\|([^\[\]\n]*))?\]\]")
CALLOUT_RE = re.compile(r"^(\s*>+\s*)\[![\w-]+\][+-]?\s*")
CALLOUT_TYPE_RE = re.compile(r"^\s*>+\s*\[!([\w-]+)\][+-]?\s*")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
HIGHLIGHT_RE = re.compile(
    r"(?<![A-Za-z0-9_=`!<>+\-/*%&|^~)\]}])"
    r"==(?![=\s])([^=\n]{2,300}?)(?<![=\s])=="
    r"(?![A-Za-z0-9_=`!<>+\-/*%&|^~(\[{])"
)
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
CLIPPING_KEYWORDS = frozenset(
    {
        "clippings",
        "clipping",
        "readwise",
        "bookmarks",
        "bookmark",
        "剪藏",
        "收藏",
        "摘录",
    }
)
LOW_SIGNAL_KEYWORDS = frozenset(
    {
        "scratch",
        "scratchpad",
        "inbox",
        "draft",
        "drafts",
        "clippings",
        "archive",
        "tmp",
        "temp",
        "草稿",
        "暂存",
    }
)
HIGH_SIGNAL_CALLOUTS = frozenset(
    {
        "decision",
        "important",
        "summary",
        "abstract",
        "tldr",
        "quote",
        "cite",
        "tip",
        "warning",
        "attention",
        "note",
    }
)
VALID_SIGNAL_STRENGTHS = frozenset({"passive", "reference", "annotated", "authored", "published"})
VALID_ARTIFACT_STAGES = frozenset({"viewed", "downloaded", "draft", "annotated", "edited", "exported", "published"})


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
        try:
            raw_bytes = _read_regular(cfg_file, max_bytes=MAX_OBSIDIAN_CONFIG_BYTES)
            if raw_bytes is None:
                continue
            data = json.loads(raw_bytes.decode("utf-8-sig"))
            if not isinstance(data, dict):
                continue
            vaults = data.get("vaults") or {}
            if isinstance(vaults, dict):
                for entry in vaults.values():
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                        _add(Path(entry["path"]))
        except (OSError, ValueError, RuntimeError):
            continue
    return found


def parse_frontmatter(raw_text: str) -> Tuple[Dict[str, Any], str]:
    """Minimal pure-stdlib YAML frontmatter parser covering title, tags, aliases, stage, signal."""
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


def extract_markdown_structure(body: str) -> Tuple[str, List[str], Dict[str, Any], List[str], List[str]]:
    """Clean markdown while extracting wiki-link reference graph, highlights, and callouts.

    Preserves fenced code blocks (` ``` ` / `~~~`) verbatim without extracting synthetic links.
    """
    links: set = set()
    embeds: set = set()
    heading_refs: set = set()
    annotations: List[str] = []
    seen_annotations: set = set()
    callout_types: set = set()
    total_link_refs = 0

    def label(match: re.Match) -> str:
        nonlocal total_link_refs
        is_embed = match.group(1) == "!"
        target = match.group(2).strip()
        heading = (match.group(3) or "").strip()
        alias = (match.group(4) or "").strip()
        if target:
            total_link_refs += 1
            links.add(target)
            if is_embed:
                embeds.add(target)
            if heading:
                heading_refs.add(f"{target}{heading}")
        return alias or (target + heading)

    lines: List[str] = []
    fence = ""
    for line in body.splitlines():
        marker = line.lstrip()[:3]
        if marker in ("~~~", "```"):
            if not fence or marker == fence:
                fence = "" if fence else marker
        elif not fence:
            cm = CALLOUT_TYPE_RE.match(line)
            if cm:
                callout_types.add(cm.group(1).strip().lower())
            line = CALLOUT_RE.sub(r"\1", line)
            line = WIKILINK_RE.sub(label, line)
            line_no_code = INLINE_CODE_RE.sub(" ", line)
            for hm in HIGHLIGHT_RE.finditer(line_no_code):
                excerpt = hm.group(1).strip()
                if excerpt and excerpt not in seen_annotations and len(annotations) < 20:
                    seen_annotations.add(excerpt)
                    annotations.append(excerpt)
        lines.append(line)

    sorted_links = sorted(links)[:40]
    wikilink_graph: Dict[str, Any] = {
        "targets": sorted_links,
        "embeds": sorted(embeds)[:20],
        "heading_refs": sorted(heading_refs)[:20],
        "outgoing_count": total_link_refs,
    }
    return "\n".join(lines), sorted_links, wikilink_graph, annotations, sorted(callout_types)[:12]


def clean_markdown(body: str) -> Tuple[str, List[str]]:
    """Keep display labels in prose and collect link targets separately. Preserve fenced examples."""
    cleaned, links, _, _, _ = extract_markdown_structure(body)
    return cleaned, links


SF_DATALESS = 0x40000000  # macOS APFS / FileProvider cloud-evicted placeholder


def is_cloud_dataless(st: os.stat_result) -> bool:
    """Treat sparse files as unreadable, but never use block count to authorize downloads."""
    return bool(getattr(st, "st_flags", 0) & SF_DATALESS) or (st.st_size > 0 and getattr(st, "st_blocks", 1) == 0)


def _excluded(rel: Path, excluded: set) -> bool:
    parts = [part.casefold() for part in rel.parts]
    return (rel.is_absolute() or any(part.startswith(".") or part in excluded for part in parts)
            or any("/".join(parts[:i]) in excluded for i in range(1, len(parts) + 1)))


def _request_downloads(rt, candidates, previous, excluded):
    """At most three requests, no waiting for materialization. Recheck every path in place."""
    now = now_ms()
    previous = previous if isinstance(previous, dict) else {}
    attempted = {}
    queue = []
    for mtime, size, root, rel in candidates:
        key = sha256_text(f"{root}/{rel}:{mtime}:{size}")
        last = previous.get(key)
        if type(last) is int and 0 < last <= now:
            attempted[key] = last
            if now - last < 1800000:
                continue
        queue.append((attempted.get(key, 0), -mtime, key, size, root, rel))
    requested = failed = 0
    # Failed or slow requests must not starve later notes after the cooldown.
    for _, neg_mtime, key, size, root, rel in sorted(queue):
        if requested + failed >= 3:
            break
        if _excluded(Path(rel), excluded) or not rel.lower().endswith(".md"):
            continue
        if sys.platform != "darwin":
            failed += 1
            break
        rt.ensure_active()
        path = root / rel
        try:
            if path.resolve(strict=True) != path:
                continue
            st = path.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not (getattr(st, "st_flags", 0) & SF_DATALESS)
                    or not 0 < size <= 2 * 1024 * 1024 or (-neg_mtime, size) != (st.st_mtime_ns, st.st_size)):
                continue
        except (OSError, RuntimeError):
            continue
        attempted[key] = now
        rc, _, _ = run_cmd_safe(["/usr/bin/brctl", "download", "--", str(path)], timeout_s=2)
        if rc == 0:
            requested += 1
        else:
            failed += 1
    return dict(sorted(attempted.items(), key=lambda pair: -pair[1])[:4096]), requested, failed


def scan_vault_inventory_direct(
    vault_dir: Path,
    exclude_folders: set,
    max_inventory: int = MAX_INVENTORY_FILES,
) -> Dict[str, Any]:
    """Walk one vault and return full newest-first `[(mtime_ns, size, rel)]` + dataless count."""
    if vault_dir.is_symlink() or not vault_dir.is_dir():
        return {"files": [], "dataless": 0, "total_md": 0}
    collected: List[Tuple[int, int, str]] = []
    dataless = []
    sparse = 0
    errors = 0
    def on_error(_exc):
        nonlocal errors
        errors += 1
    excluded = {name.casefold().strip("/") for name in exclude_folders}
    total_md = 0
    for dirpath, dirnames, filenames in os.walk(str(vault_dir), followlinks=False, onerror=on_error):
        parent = Path(dirpath).relative_to(vault_dir)
        dirnames[:] = sorted(
            d for d in dirnames if not _excluded(parent / d, excluded)
        )
        for fname in filenames:
            if not fname.lower().endswith(".md") or fname.startswith("."):
                continue
            full = Path(dirpath) / fname
            try:
                st = full.lstat()
            except OSError:
                errors += 1
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                continue
            total_md += 1
            if st.st_size == 0 or st.st_size > 2 * 1024 * 1024:
                continue
            rel = full.relative_to(vault_dir).as_posix()
            mtime_ns = getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))
            target = dataless if is_cloud_dataless(st) else collected
            if target is dataless and not (getattr(st, "st_flags", 0) & SF_DATALESS):
                sparse += 1
            target.append((int(mtime_ns), int(st.st_size), rel))
    collected.sort(key=lambda item: (-item[0], item[2]))
    return {
        "files": collected[:max_inventory],
        "dataless": len(dataless),
        "sparse": sparse,
        "placeholders": dataless[:max_inventory],
        "incomplete": bool(errors or max(len(collected), len(dataless)) > max_inventory),
        "total_md": total_md,
    }


def scan_vault_notes_direct(
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
    offset: int = 0,
) -> List[Tuple[float, str]]:
    """Return [(mtime, rel_posix_path)] sorted newest-first inside one vault."""
    inv = scan_vault_inventory_direct(vault_dir, exclude_folders)
    rows = [(mtime_ns / 1_000_000_000.0, rel) for mtime_ns, _, rel in inv["files"]]
    return rows[offset : offset + max_files]


def _parse_scan_timeout_s(raw: Any, default: float = DEFAULT_SCAN_TIMEOUT_S) -> float:
    """Parse optional per-vault scan timeout override, falling back cleanly to 8.0s."""
    if raw is None or isinstance(raw, bool):
        return default
    try:
        val = float(str(raw).strip())
    except ValueError:
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return max(MIN_SCAN_TIMEOUT_S, min(MAX_SCAN_TIMEOUT_S, val))


def scan_vault_isolated(
    vault_dir: Path,
    exclude_folders: set,
    max_files: int,
    timeout_s: float = DEFAULT_SCAN_TIMEOUT_S,
    offset: int = 0,
) -> Tuple[List[Tuple[float, str]], Optional[str]]:
    """Scan a single vault slice in an isolated child process (legacy helper)."""
    rc, stdout, _ = run_cmd_safe(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--scan-vault",
            str(vault_dir),
            f"--exclude={','.join(sorted(exclude_folders))}",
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


def scan_vault_inventory_isolated(
    vault_dir: Path,
    exclude_folders: set,
    timeout_s: float = DEFAULT_SCAN_TIMEOUT_S,
    max_inventory: int = MAX_INVENTORY_FILES,
) -> Tuple[List[Tuple[int, int, str]], Union[int, dict], Optional[str]]:
    """Scan a single vault's full lightweight stat inventory in an isolated child process."""
    rc, stdout, _ = run_cmd_safe(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--scan-inventory",
            str(vault_dir),
            "--excluded-json",
            json.dumps(sorted(exclude_folders)),
            "--max-files",
            str(max_inventory),
        ],
        timeout_s=timeout_s,
    )
    if rc == 124:
        return [], 0, "vault_scan_timeout"
    if rc != 0:
        return [], 0, f"vault_scan_skipped(rc={rc})"
    try:
        payload = json.loads(stdout)
        if not isinstance(payload, dict):
            raise ValueError
        legacy = "placeholders" not in payload and "incomplete" not in payload
        if legacy:
            payload.update(placeholders=[], incomplete=False)
        excluded = {name.casefold().strip("/") for name in exclude_folders}
        for field in ("files", "placeholders"):
            for mtime, size, rel in payload[field]:
                if (type(mtime) is not int or type(size) is not int or not 0 < size <= 2 * 1024 * 1024
                        or not isinstance(rel, str) or not rel.lower().endswith(".md")
                        or _excluded(Path(rel).parent, excluded) or Path(rel).name.startswith(".")):
                    raise ValueError
        if type(payload["dataless"]) is not int or type(payload["incomplete"]) is not bool:
            raise ValueError
        sparse = payload.get("sparse", 0)
        if type(sparse) is not int or not 0 <= sparse <= payload["dataless"]:
            raise ValueError
        # Older workers can report counts but cannot authorize downloads.
        return payload["files"], payload["dataless"] if legacy else payload, None
    except (KeyError, ValueError, TypeError):
        return [], 0, "vault_scan_parse_error"


def _is_template_frontmatter(meta: Dict[str, Any]) -> bool:
    if str(meta.get("template") or "").strip().lower() in {"true", "yes", "1"}:
        return True
    if str(meta.get("type") or "").strip().lower() in {"template", "templater"}:
        return True
    return False


def _collect_note_tokens(rel: str, tags: List[str]) -> set:
    tokens = {t.lower().split("/")[0] for t in tags if t}
    for part in Path(rel).parts:
        for tok in re.split(r"[^a-zA-Z0-9\u4e00-\u9fff]+", part.lower()):
            if tok:
                tokens.add(tok)
    return tokens


def classify_note_signal_detail(
    meta: Dict[str, Any],
    rel: str,
    body: str,
    tags: List[str],
    wikilinks: List[str],
    annotations: Optional[List[str]] = None,
    callout_types: Optional[List[str]] = None,
) -> Tuple[str, str, str]:
    """Classify Obsidian note into `(signal_hint, signal_strength, artifact_stage)`."""
    ann_list = annotations or []
    callouts = set(callout_types or [])
    tokens = _collect_note_tokens(rel, tags)

    explicit_hint = str(meta.get("signal") or meta.get("signal_hint") or "").strip().lower()
    explicit_strength = str(meta.get("signal_strength") or "").strip().lower()
    explicit_stage = str(meta.get("artifact_stage") or meta.get("stage") or "").strip().lower()
    status = str(meta.get("status") or "").strip().lower()
    is_pinned = str(meta.get("pinned") or "").strip().lower() in {"true", "yes", "1"}
    has_active_annotation = bool(ann_list) or bool(callouts & HIGH_SIGNAL_CALLOUTS)
    is_clipping = bool(tokens & CLIPPING_KEYWORDS)
    is_published = publication_declared(meta)
    is_high_authored = (
        is_pinned
        or status in {"decision", "rfc", "spec", "active"}
        or bool(tokens & HIGH_SIGNAL_KEYWORDS)
    )
    is_draft = (status in {"draft", "wip", "inbox"} or bool(tokens & (LOW_SIGNAL_KEYWORDS - CLIPPING_KEYWORDS))
                or str(meta.get("draft", "")).lower() in {"true", "yes", "1"})

    # Determine artifact_stage
    if explicit_stage in VALID_ARTIFACT_STAGES and explicit_stage != "published":
        stage = explicit_stage
    elif is_published:
        stage = "published"
    elif is_clipping and has_active_annotation:
        stage = "annotated"
    elif is_clipping:
        stage = "downloaded"
    elif has_active_annotation and not is_high_authored:
        stage = "annotated"
    elif is_draft:
        stage = "draft"
    else:
        stage = "edited"

    # Determine signal_strength
    if explicit_strength in VALID_SIGNAL_STRENGTHS and explicit_strength != "published":
        strength = explicit_strength
    elif stage == "published":
        strength = "published"
    elif stage == "annotated" or has_active_annotation:
        strength = "authored" if is_high_authored else "annotated"
    elif stage == "downloaded":
        strength = "reference"
    else:
        strength = "authored"

    # Determine v2 signal_hint ('high' | 'normal' | 'low')
    if explicit_hint in {"high", "normal", "low"}:
        hint = explicit_hint
    elif is_pinned or is_published or is_high_authored or has_active_annotation:
        hint = "high"
    elif is_clipping or (tokens & LOW_SIGNAL_KEYWORDS):
        hint = "low"
    elif len(body) >= 400 and (len(wikilinks) >= 2 or len(tags) >= 2):
        hint = "high"
    elif len(body) < 80 and not wikilinks and not tags:
        hint = "low"
    else:
        hint = "normal"

    return hint, strength, stage


def classify_note_signal(
    meta: Dict[str, Any],
    rel: str,
    body: str,
    tags: List[str],
    wikilinks: List[str],
) -> str:
    """Classify Obsidian note importance into v2 signal_hint ('high' | 'normal' | 'low')."""
    hint, _, _ = classify_note_signal_detail(meta, rel, body, tags, wikilinks)
    return hint


def resolve_project_hint(meta: Dict[str, Any], vault_name: str, rel: str) -> str:
    fm_proj = str(meta.get("project") or "").strip()
    if fm_proj:
        return fm_proj
    parts = Path(rel).parts
    if len(parts) >= 3 and parts[0].lower() in {"projects", "project", "work", "项目"}:
        return parts[1]
    return vault_name


def build_note_event(
    rt: PluginRuntime,
    mtime: float,
    vault_name: str,
    vault_dir: Path,
    rel: str,
    *,
    identity: Optional[str] = None,
    expected: Optional[Tuple[int, int]] = None,
) -> Optional[Dict[str, Any]]:
    md_path = vault_dir / rel
    try:
        if vault_dir.is_symlink() or Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise OSError
        if md_path.resolve(strict=True) != vault_dir.resolve(strict=True) / rel:
            raise OSError
        st = md_path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or is_cloud_dataless(st)
                or st.st_size > 2 * 1024 * 1024 or (expected and expected != (st.st_mtime_ns, st.st_size))):
            raise OSError
        fd = os.open(md_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as handle:
            current = os.fstat(handle.fileno())
            if not os.path.samestat(current, st) or not stat.S_ISREG(current.st_mode) or is_cloud_dataless(current):
                raise OSError
            raw = handle.read(2 * 1024 * 1024 + 1)
            after = os.fstat(handle.fileno())
            if (len(raw) != st.st_size or st.st_mtime_ns != after.st_mtime_ns
                    or st.st_ctime_ns != after.st_ctime_ns or not os.path.samestat(after, md_path.lstat())):
                raise OSError
            raw_text = decode_text(raw)
    except (OSError, RuntimeError, ValueError):
        raise OSError("note_not_stable") from None
    if not raw_text.strip():
        return None

    meta, raw_body = parse_frontmatter(raw_text)
    if _is_template_frontmatter(meta):
        return None

    body, wikilinks, wikilink_graph, annotations, callout_types = extract_markdown_structure(raw_body)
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

    signal_hint, signal_strength, artifact_stage = classify_note_signal_detail(
        meta, rel, body, sorted_tags, wikilinks, annotations, callout_types
    )
    project_hint = resolve_project_hint(meta, vault_name, rel)

    anchors = [
        f"vault:{vault_name}",
        f"stage:{artifact_stage}",
        f"signal:{signal_strength}",
        *[f"tag:{t}" for t in sorted_tags[:16]],
        *[f"link:{w}" for w in wikilinks[:16]],
        *[f"embed:{e}" for e in wikilink_graph["embeds"][:6]],
    ]

    folder = Path(rel).parent.as_posix()
    if folder == ".":
        folder = ""

    extra_content: Dict[str, Any] = {
        "wikilinks": wikilinks,
        "path": rel,
    }
    if wikilink_graph["outgoing_count"] > 0:
        extra_content["wikilink_graph"] = wikilink_graph
    if annotations:
        extra_content["annotations"] = annotations

    ev_context: Dict[str, Any] = {
        "vault": vault_name,
        "folder": folder,
        "path": rel,
        "file_path": rel,
        "doc_path": rel,
        "char_len": len(body),
        "signal_strength": signal_strength,
        "artifact_stage": artifact_stage,
        "outgoing_links_count": wikilink_graph["outgoing_count"],
        "annotation_count": len(annotations),
    }
    if callout_types:
        ev_context["callout_types"] = callout_types
    if meta.get("aliases"):
        aliases = meta["aliases"] if isinstance(meta["aliases"], list) else [str(meta["aliases"])]
        ev_context["aliases"] = [str(a).strip() for a in aliases if str(a).strip()][:10]

    source_id = f"obsidian:{sha256_text(f'{identity or vault_name}:{rel}')[:32]}"
    t_start = int(mtime * 1000) if mtime > 0 else now_ms()
    return rt.make_event(
        kind="note",
        t_start=t_start,
        source_id=source_id,
        title=title,
        text=body,
        actor="owner",
        project=project_hint or vault_name,
        project_hint=project_hint,
        signal_hint=signal_hint,
        tags=sorted_tags,
        extra_content=extra_content,
        context=ev_context,
        anchors=anchors,
        locator=f"obsidian://open?vault={quote(vault_name, safe='')}&file={quote(rel)}",
        content_hash_extra={
            "tags": sorted_tags,
            "wikilinks": wikilinks,
            "annotations": annotations,
            "signal_strength": signal_strength,
            "artifact_stage": artifact_stage,
        },
    )


def _prune_checkpoint_maps(
    seen_mtimes: Dict[str, int],
    seen_sizes: Dict[str, int],
    seen_hashes: Dict[str, str],
    seen_skipped: Dict[str, int],
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, str], Dict[str, int]]:
    if len(seen_mtimes) > MAX_CHECKPOINT_ENTRIES:
        newest_keys = sorted(seen_mtimes.items(), key=lambda kv: kv[1], reverse=True)[:MAX_CHECKPOINT_ENTRIES]
        seen_mtimes = dict(newest_keys)
        keep_set = set(seen_mtimes.keys())
        seen_hashes = {k: v for k, v in seen_hashes.items() if k in keep_set}
        seen_sizes = {k: v for k, v in seen_sizes.items() if k in keep_set}
    if len(seen_skipped) > MAX_CHECKPOINT_ENTRIES:
        newest_skip = sorted(seen_skipped.items(), key=lambda kv: kv[1], reverse=True)[:MAX_CHECKPOINT_ENTRIES]
        seen_skipped = dict(newest_skip)
    return seen_mtimes, seen_sizes, seen_hashes, seen_skipped



class SelectedRuntime(PluginRuntime):
    """Keep the independent SDK's privacy handling and recheck scope during this run."""
    _selection = None

    def load_config(self, defaults):
        self._selection = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
        config = super().load_config(defaults)
        self.ensure_active()
        return config

    def ensure_active(self):
        super().ensure_active()
        if self._selection is not None:
            if self._selection != read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES):
                raise RuntimeError("Connector selection changed")
            state = read_state(self.data_dir / "plugins" / "plugins_state.json")
            if state and state.get("enabled", {}).get(self.plugin_id) is not True:
                raise RuntimeError("Connector disabled")


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--scan-vault", default=None)
    parser.add_argument("--scan-inventory", default=None)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--exclude", default="")
    parser.add_argument("--excluded-json", default="[]")
    parser.add_argument("--max-files", type=int, default=500)
    args, _ = parser.parse_known_args()

    if args.scan_inventory:
        excl = set(parse_csv_list(args.exclude)) | set(json.loads(args.excluded_json)) | DEFAULT_EXCLUDES
        root = Path(args.scan_inventory)
        if root.is_symlink() or not root.is_dir() or not os.access(root, os.R_OK | os.X_OK):
            return 2
        inv = scan_vault_inventory_direct(root, excl, max(1, min(MAX_INVENTORY_FILES, args.max_files)))
        print(json.dumps(inv))
        return 0

    if args.scan_vault:
        excl = set(parse_csv_list(args.exclude)) | DEFAULT_EXCLUDES
        root = Path(args.scan_vault)
        if root.is_symlink() or not root.is_dir() or not os.access(root, os.R_OK | os.X_OK):
            return 2
        items = scan_vault_notes_direct(root, excl, max(1, min(5000, args.max_files)), max(0, args.offset))
        print(json.dumps([[m, r] for m, r in items], ensure_ascii=False))
        return 0

    t0 = time.monotonic()
    rt = SelectedRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "vault_paths": [],
            "exclude_folders": sorted(DEFAULT_EXCLUDES),
            "max_files": "500",
            "scan_timeout_s": "8",
        }
    )
    exclude = set(parse_csv_list(cfg.get("exclude_folders"))) | DEFAULT_EXCLUDES
    try:
        max_files = max(1, min(2000, int(str(cfg.get("max_files") or "500").strip())))
    except ValueError:
        max_files = 500
    scan_timeout_s = _parse_scan_timeout_s(cfg.get("scan_timeout_s"), DEFAULT_SCAN_TIMEOUT_S)
    scan_budget_s = max(16.0, min(45.0, scan_timeout_s * 2.0))
    ingest_budget_s = max(20.0, scan_budget_s + 6.0)
    verify_budget_s = max(18.0, scan_budget_s + 4.0)

    ckpt = {} if rt.is_fixture_mode else rt.load_checkpoint()
    offsets = ckpt.get("offsets") if isinstance(ckpt.get("offsets"), dict) else {}
    bindings = ckpt.get("bindings") if isinstance(ckpt.get("bindings"), dict) else {}
    seen_mtimes: Dict[str, int] = dict(ckpt.get("seen_mtimes") or {}) if isinstance(ckpt.get("seen_mtimes"), dict) else {}
    seen_sizes: Dict[str, int] = dict(ckpt.get("seen_sizes") or {}) if isinstance(ckpt.get("seen_sizes"), dict) else {}
    seen_hashes: Dict[str, str] = dict(ckpt.get("seen_hashes") or {}) if isinstance(ckpt.get("seen_hashes"), dict) else {}
    seen_skipped: Dict[str, int] = dict(ckpt.get("seen_skipped") or {}) if isinstance(ckpt.get("seen_skipped"), dict) else {}
    # The old checkpoint can prove a file was seen but not that its tail was saved.
    # Leave unselected, inaccessible and unacknowledged entries eligible on a later run.
    checked = ckpt.get("full_body_checked", [])
    if not isinstance(checked, list) or any(not isinstance(k, str) for k in checked):
        raise RuntimeError("Invalid full body checkpoint")
    full_body_checked = set(checked)
    if not rt.is_fixture_mode and ckpt.get("parser_version") != PARSER_VERSION:
        # Re-evaluate notes once on parser/metadata upgrade without duplicating unchanged hashes.
        seen_mtimes.clear()
        seen_sizes.clear()
        seen_skipped.clear()
        full_body_checked.clear()

    identities: Dict[Path, str] = {}
    dirty_candidates: List[Tuple[int, int, str, Path, str, str]] = []
    recheck_candidates = []
    verify_candidates: List[Tuple[int, int, str, Path, str, str]] = []
    verify_pages: Dict[Path, Tuple[str, int, int, int]] = {}
    notes_msg: List[str] = []
    degraded = False
    turn = ckpt.get("next_vault", 0)
    if type(turn) is not int or turn < 0:
        turn = 0

    limits: List[str] = []
    inventory_known = True
    total_inventory = 0
    total_dataless = 0
    total_sparse = 0
    dataless_only_vaults = 0
    downloads = []
    download_roots = set()
    download_state, requested, failed = {}, 0, 0
    read_errors = 0
    verified = 0

    if rt.is_fixture_mode:
        inv = scan_vault_inventory_direct(rt.fixture_dir, exclude, max_files)
        total_inventory = len(inv["files"])
        total_dataless = inv["dataless"]
        total_sparse = inv.get("sparse", 0)
        inventory_known = not inv.get("incomplete", False)
        if not inventory_known:
            limits.append("partial")
        for mtime_ns, size, rel in inv["files"]:
            sid = f"obsidian:{sha256_text(f'demo-vault:{rel}')[:32]}"
            dirty_candidates.append((mtime_ns, size, "demo-vault", rt.fixture_dir, rel, sid))
    else:
        selected = cfg.get("vault_paths")
        if not isinstance(selected, (list, str)) or (
            isinstance(selected, list) and not all(isinstance(value, str) for value in selected)
        ):
            raise RuntimeError("Invalid vault selection")
        configured = parse_csv_list(selected)
        if selected and not configured:
            raise RuntimeError("Empty vault selection")
        approved = cfg.get("download_vault_paths", [])
        if not isinstance(approved, list) or any(
            not isinstance(v, str) or not v.strip() or v not in configured for v in approved
        ):
            rt.emit_summary(status="degraded", notes=["invalid_download_vault_selection"])
            return 0
        for raw in approved:
            vdir = Path(raw).expanduser()
            if (not vdir.is_absolute() or ".." in vdir.parts or len(vdir.parts) < 3
                    or vdir in (Path.home(), rt.data_dir) or rt.data_dir in vdir.parents
                    or vdir in Path.home().parents or vdir.resolve() != vdir
                    or any(part.startswith(".") for part in vdir.parts)):
                rt.emit_summary(status="degraded", notes=["invalid_download_vault_selection"])
                return 0
            download_roots.add(str(vdir))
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

        for vname, vdir in vaults:
            if time.monotonic() - t0 > scan_budget_s:
                degraded = True
                inventory_known = False
                limits.append("time_budget")
                notes_msg.append("scan_time_budget_reached")
                break
            key = sha256_text(identities[vdir])
            rt.ensure_active()
            rows, inventory, warn = scan_vault_inventory_isolated(vdir, exclude, timeout_s=scan_timeout_s)
            if warn:
                inventory_known = False
                limits.append("time_budget" if warn == "vault_scan_timeout" else "unreadable")
                skipped_vaults += 1
                degraded = True
                notes_msg.append(warn)
                continue
            if type(inventory) is int:
                inventory = {"incomplete": False, "dataless": inventory, "placeholders": []}
            if inventory["incomplete"]:
                inventory_known = False
                degraded = True
                notes_msg.append("vault_inventory_incomplete")
            dataless = inventory["dataless"]
            if str(vdir) in download_roots:
                downloads.extend((m, sz, vdir, rel) for m, sz, rel in inventory["placeholders"])
            ok_vaults += 1
            total_inventory += len(rows)
            total_dataless += dataless
            total_sparse += inventory.get("sparse", 0)
            if not rows and dataless > 0:
                dataless_only_vaults += 1
            identity = identities[vdir]

            # Priority 1: Scan EVERY resident file's `(mtime_ns, size)` across the whole vault
            # so newly created or edited notes are NEVER hidden behind historical pagination offsets.
            unchanged_rows: List[Tuple[int, int, str, str]] = []
            for mtime_ns, size, rel in rows:
                sid = f"obsidian:{sha256_text(f'{identity}:{rel}')[:32]}"
                is_known_valid = (
                    seen_mtimes.get(sid) == mtime_ns
                    and sid in seen_hashes
                    and (sid not in seen_sizes or seen_sizes.get(sid) == size)
                )
                is_known_skipped = seen_skipped.get(sid) == mtime_ns
                if (is_known_valid and not is_known_skipped and size > LEGACY_BODY_CHARS
                        and sid not in full_body_checked):
                    # Byte length is only a cheap upper bound. Compare the full normalized
                    # hash before posting, so large multibyte files are not replayed.
                    recheck_candidates.append((mtime_ns, size, vname, vdir, rel, sid))
                elif is_known_valid or is_known_skipped:
                    unchanged_rows.append((mtime_ns, size, rel, sid))
                else:
                    dirty_candidates.append((mtime_ns, size, vname, vdir, rel, sid))

            # Priority 2: Small rolling hash-verification window over unchanged rows on idle ticks
            # so even rare same-timestamp same-byte-length edits are detected cleanly.
            if unchanged_rows:
                raw_off = offsets.get(key, 0)
                offset = raw_off if isinstance(raw_off, int) and 0 <= raw_off < len(unchanged_rows) else 0
                slice_len = min(IDLE_VERIFY_SLICE, max_files, len(unchanged_rows) - offset)
                verify_pages[vdir] = (key, offset, slice_len, len(unchanged_rows))
                for mtime_ns, size, rel, sid in unchanged_rows[offset : offset + slice_len]:
                    verify_candidates.append((mtime_ns, size, vname, vdir, rel, sid))
            else:
                offsets[key] = 0

        dirty_candidates.extend(recheck_candidates)
        notes_msg.append(
            f"vaults_ok={ok_vaults}, vaults_skipped={skipped_vaults}, "
            f"total_discovered={total_inventory}, dirty_candidates={len(dirty_candidates)}"
            + (f", dataless_skipped={total_dataless}" if total_dataless > 0 else "")
        )
        if total_dataless:
            notes_msg.append(f"icloud_dataless_only_vaults={dataless_only_vaults}")

    events: List[Dict[str, Any]] = []
    staged_bytes = 0
    skipped_unchanged = 0
    skipped_empty = 0
    verify_consumed: Dict[Path, int] = {}

    # Always process Priority 1 (new / modified / unindexed) candidates first
    for mtime_ns, size, vname, vdir, rel, sid in dirty_candidates:
        if len(events) >= max_files or staged_bytes >= STAGED_PAYLOAD_BYTES:
            degraded = True
            limits.append("pagination")
            notes_msg.append("vault_delivery_pending")
            break
        if not rt.is_fixture_mode and time.monotonic() - t0 > ingest_budget_s:
            degraded = True
            limits.append("time_budget")
            notes_msg.append("ingest_time_budget_reached (再次点击同步将继续增量补齐剩余笔记)")
            break
        identity = identities.get(vdir, vname)
        mtime = mtime_ns / 1_000_000_000.0
        try:
            ev = build_note_event(rt, mtime, vname, vdir, rel, identity=identity, expected=(mtime_ns, size))
        except OSError:
            read_errors += 1
            continue
        if ev is None:
            skipped_empty += 1
            if not rt.is_fixture_mode:
                seen_skipped[sid] = mtime_ns
            continue
        ev_hash = str((ev.get("provenance") or {}).get("content_hash") or "")
        if size > LEGACY_BODY_CHARS and rt.max_body_chars >= 2 * 1024 * 1024:
            full_body_checked.add(sid)
        else:
            full_body_checked.discard(sid)
        if not rt.is_fixture_mode and ev_hash and seen_hashes.get(sid) == ev_hash:
            seen_mtimes[sid] = mtime_ns
            seen_sizes[sid] = size
            seen_skipped.pop(sid, None)
            skipped_unchanged += 1
            continue
        events.append(ev)
        staged_bytes += len(json.dumps(ev, ensure_ascii=False).encode("utf-8"))
        seen_mtimes[sid] = mtime_ns
        seen_sizes[sid] = size
        seen_skipped.pop(sid, None)
        if ev_hash:
            seen_hashes[sid] = ev_hash

    # Only run lightweight Priority 2 rolling hash verification when we still have budget & time
    if not rt.is_fixture_mode and len(events) < max_files and not dirty_candidates:
        for mtime_ns, size, vname, vdir, rel, sid in verify_candidates:
            if (len(events) >= min(max_files, IDLE_VERIFY_SLICE)
                    or staged_bytes >= STAGED_PAYLOAD_BYTES or time.monotonic() - t0 > verify_budget_s):
                break
            verify_consumed[vdir] = verify_consumed.get(vdir, 0) + 1
            identity = identities.get(vdir, vname)
            mtime = mtime_ns / 1_000_000_000.0
            try:
                ev = build_note_event(rt, mtime, vname, vdir, rel, identity=identity, expected=(mtime_ns, size))
            except OSError:
                read_errors += 1
                continue
            if ev is None:
                seen_skipped[sid] = mtime_ns
                skipped_empty += 1
                continue
            ev_hash = str((ev.get("provenance") or {}).get("content_hash") or "")
            if size > LEGACY_BODY_CHARS and rt.max_body_chars >= 2 * 1024 * 1024:
                full_body_checked.add(sid)
            else:
                full_body_checked.discard(sid)
            if ev_hash and seen_hashes.get(sid) == ev_hash:
                # A checkpoint alone cannot prove delivery after a Hub rebuild.
                # Reconcile the small rolling slice via idempotent Hub ingest.
                # The Hub honors tombstones and existing audience restrictions.
                verified += 1
                if cfg.get("reconcile_resident") is not True:
                    skipped_unchanged += 1
                    continue
            events.append(ev)
            staged_bytes += len(json.dumps(ev, ensure_ascii=False).encode("utf-8"))
            seen_mtimes[sid] = mtime_ns
            seen_sizes[sid] = size
            seen_skipped.pop(sid, None)
            if ev_hash:
                seen_hashes[sid] = ev_hash

    ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
    if not rt.is_fixture_mode:
        if read_errors:
            notes_msg.append(f"vault_read_pending={read_errors}")
            degraded = True
        if total_dataless:
            degraded = True
            if downloads:
                download_state, requested, failed = _request_downloads(
                    rt, downloads, ckpt.get("download_attempts"), {name.casefold().strip("/") for name in exclude}
                )
                notes_msg.append(f"download_requested={requested}, download_failed={failed}")
        rt.ensure_active()
        seen_mtimes, seen_sizes, seen_hashes, seen_skipped = _prune_checkpoint_maps(
            seen_mtimes, seen_sizes, seen_hashes, seen_skipped
        )
        for root, (key, offset, _slice_len, total_unchanged) in verify_pages.items():
            used = verify_consumed.get(root, 0)
            if used > 0:
                next_off = offset + used
                offsets[key] = next_off if next_off < total_unchanged else 0
            elif key not in offsets:
                offsets[key] = 0
        rt.save_checkpoint(
            {
                "last_sync_ms": ckpt.get("last_sync_ms", 0) if degraded else now_ms(),
                "seen_mtimes": seen_mtimes,
                "seen_sizes": seen_sizes,
                "seen_hashes": seen_hashes,
                "seen_skipped": seen_skipped,
                "full_body_checked": sorted(full_body_checked.intersection(seen_hashes)),
                "parser_version": PARSER_VERSION,
                "offsets": offsets,
                "bindings": bindings,
                "next_vault": turn,
                "download_attempts": download_state,
            }
        )

    # Dirty delivery and idle verification are mutually exclusive. A download
    # request never counts as a read. A skipped vault has no known denominator.
    read = len(events) + skipped_unchanged + skipped_empty
    counts = {
        "read": read, "parsed": read - skipped_empty,
        "filtered": skipped_empty + skipped_unchanged, "failed": read_errors,
    }
    if inventory_known:
        counts["discovered"] = total_inventory + total_dataless
    if inventory_known or total_dataless:
        counts["unavailable"] = total_dataless
    if total_dataless > total_sparse:
        limits.append("cloud_placeholder")
    if read_errors or total_sparse:
        limits.append("unreadable")
    if dirty_candidates:
        counts["pending"] = len(dirty_candidates) - read - read_errors

    rt.emit_summary(
        status="degraded" if degraded else "ok",
        ingest=ingest,
        capture_counts=counts,
        capture_limits=limits,
        notes=notes_msg,
        extra={
            "skipped_unchanged": skipped_unchanged,
            "skipped_empty": skipped_empty,
            "resident": total_inventory,
            "rechecked": verified,
            "read_errors": read_errors,
            "download_requested": requested,
            "download_failed": failed,
            "dataless_skipped": total_dataless,
            "dirty_candidates": len(dirty_candidates),
            "elapsed_s": round(time.monotonic() - t0, 2),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
