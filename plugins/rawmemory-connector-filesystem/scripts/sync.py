#!/usr/bin/env python3
"""Local filesystem work-artifact read-only connector for Raw Memory (`files.local`).

Design guarantees (Plugin Rules v2 + strict local security):
  - Pure Python 3.9+ stdlib only (zero pip dependencies, zero external network calls).
  - Strict fail-closed privacy (`default_privacy = "local_only"`) and explicit `watch_paths`
    allowlist (never scans `$HOME`, system paths, Vault dirs, `.ssh`, `.env`, or browser stores).
  - Strict anti-symlink & TOCTOU guards (`followlinks=False`, canonical containment check,
    `os.open(..., O_NOFOLLOW)`, and `os.path.samestat(fstat, lstat)`).
  - Streams SHA-256 content hashes, detects create/modify/move-or-rename/export transitions,
    infers `project_hint`, and classifies `signal_strength` & `artifact_stage`
    (`downloaded` / `draft` / `annotated` / `edited` / `exported` / `published`).
"""

from __future__ import annotations

import argparse
import hashlib
import html
import io
import json
import mimetypes
import os
import re
import stat
import struct
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    publication_declared,
    PluginRuntime,
    decode_text,
    is_low_signal_empty,
    now_ms,
    parse_csv_list,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-filesystem"
SOURCE_NS = "files.local"
DEFAULT_PRIVACY = "local_only"
PARSER_VERSION = 1
MAX_CHECKPOINT_ENTRIES = 25000
MAX_SCAN_ENTRIES = 10000
MAX_PREVIEW_CHARS = 12000
MAX_TEXT_READ_BYTES = 512 * 1024
MAX_OOXML_UNCOMPRESSED = 2 * 1024 * 1024
MAX_OOXML_MEMBERS = 120
SF_DATALESS = 0x40000000

DEFAULT_EXTENSIONS = {
    ".md",
    ".markdown",
    ".txt",
    ".rst",
    ".pdf",
    ".docx",
    ".pptx",
    ".xlsx",
    ".csv",
    ".tsv",
    ".html",
    ".htm",
    ".json",
    ".yaml",
    ".yml",
    ".pages",
    ".numbers",
    ".fig",
    ".sketch",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
}

TEXT_EXTENSIONS = frozenset({".md", ".markdown", ".txt", ".rst", ".org", ".adoc", ".tex", ".csv", ".tsv", ".json", ".yaml", ".yml", ".html", ".htm"})
OOXML_EXTENSIONS = frozenset({".docx", ".pptx", ".xlsx"})
IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".svg"})
EXPORT_BINARY_EXTENSIONS = frozenset({".pdf", ".docx", ".pptx", ".xlsx", ".pages", ".numbers", ".fig", ".sketch"})

# Sensitive directory names that MUST NEVER appear anywhere in a watched root's path
HARD_FORBIDDEN_ROOT_PARTS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".ssh",
        ".gnupg",
        ".gpg",
        ".aws",
        ".kube",
        ".docker",
        ".gemini",
        ".claude",
        ".codex",
        ".obsidian",
        ".trash",
        ".Trash",
        "node_modules",
        ".venv",
        "Keychains",
        "Passwords",
        "1Password",
        "Bitwarden",
        "KeePassXC",
        "Cookies",
        "Chrome",
        "Chromium",
        "Safari",
        "Firefox",
        "BraveSoftware",
        "Arc",
        "context-hub-v2",
        "raw_memory_vault",
        "ephemeral_deliveries",
    }
)

# Hard-blocked directory names (never traversed regardless of user config)
HARD_FORBIDDEN_DIRS = HARD_FORBIDDEN_ROOT_PARTS | frozenset(
    {
        ".config",
        ".npm",
        ".cargo",
        ".local",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".cache",
        "dist",
        "build",
        "target",
        "DerivedData",
        "Pods",
        ".gradle",
    }
)

HARD_FORBIDDEN_ROOT_PARTS_LOWER = frozenset(p.lower() for p in HARD_FORBIDDEN_ROOT_PARTS)
HARD_FORBIDDEN_DIRS_LOWER = frozenset(p.lower() for p in HARD_FORBIDDEN_DIRS)
HARD_FORBIDDEN_NAME_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"(?:^|[^a-z0-9])client[_-]?secret(?:s)?(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])service[_-]?account(?:s)?(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])credential(?:s)?(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])secrets(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])secret\.(?:json|ya?ml|toml|ini|cfg|conf|txt|xml|properties)$"),
    re.compile(r"(?:^|[^a-z0-9])keystore(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])private[_-]?key(?:s)?(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])id_(?:rsa|ed25519|ecdsa|dsa)(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])(?:auth|access|refresh|api)[_-]?token(?:s)?(?:[^a-z0-9]|$)"),
    re.compile(r"(?:^|[^a-z0-9])api[_-]?key(?:s)?(?:[^a-z0-9]|$)"),
)
HARD_FORBIDDEN_EXACT_NAMES = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".bash_history",
        ".zsh_history",
        ".ds_store",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "secret.json",
        "token.json",
        "auth.json",
        "cookies.sqlite",
        "login data",
        "key4.db",
        "web data",
        "vault.sqlite3",
        "hub.sqlite3",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    }
)
HARD_FORBIDDEN_SUFFIXES = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".kdbx",
        ".keystore",
        ".ppk",
        ".mobileprovision",
        ".p8",
        ".crdownload",
        ".part",
        ".download",
        ".tmp",
        ".swp",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".enc",
    }
)
HARD_FORBIDDEN_ROOT_PREFIXES_LOWER = (
    "/system",
    "/library",
    "/applications",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/dev",
    "/proc",
    "/sys",
)
HARD_FORBIDDEN_EXACT_ROOTS_LOWER = frozenset(
    {"/", "/var", "/private/var", "/tmp", "/private/tmp", "/users", "/home"}
)

INLINE_SECRET_PATTERNS: Tuple[re.Pattern, ...] = (
    # Full multi-line PEM private key block (header + base64 body + footer)
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    # Truncated PEM fallback when max_body_chars/read-cap cuts off the END line (supports YAML indent & `>` quotes)
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[ \t]+[A-Za-z0-9+/=_-]+)*"
        r"(?:\r?\n[ \t>]*[A-Za-z0-9-]+:[ \t]*[^\r\n]*)*"
        r"(?:(?:\r?\n[ \t>]*)?(?:\r?\n[ \t>]*[A-Za-z0-9+/=_-]+[ \t]*)+)?"
        r"(?:\r?\n[ \t>]*-----END[^\r\n]*)?"
    ),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
)

GENERIC_PROJECT_DIRS = frozenset(
    {
        "",
        ".",
        "home",
        "users",
        "desktop",
        "downloads",
        "documents",
        "work",
        "workspace",
        "workspaces",
        "projects",
        "project",
        "repos",
        "files",
        "docs",
        "doc",
        "notes",
        "drafts",
        "draft",
        "exports",
        "export",
        "output",
        "outputs",
        "deliverables",
        "reports",
        "decks",
        "slides",
        "archive",
        "archives",
        "specs",
        "design",
        "designs",
        "fixtures",
        "tmp",
        "temp",
        "inbox",
        "misc",
        "shared",
        "public",
        "private",
        "assets",
        "images",
        "media",
    }
)

EXPORTED_TOKENS = frozenset({"exports", "export", "exported", "导出"})
DOWNLOADED_TOKENS = frozenset(
    {
        "downloads",
        "download",
        "downloaded",
        "incoming",
        "received",
        "attachments",
        "下载",
        "附件",
    }
)
DRAFT_TOKENS = frozenset(
    {
        "draft",
        "drafts",
        "wip",
        "scratch",
        "scratchpad",
        "inbox",
        "rough",
        "outline",
        "草稿",
        "初稿",
        "暂存",
    }
)
HIGH_AUTHORED_TOKENS = frozenset(
    {
        "rfc",
        "adr",
        "spec",
        "specs",
        "architecture",
        "proposal",
        "design",
        "roadmap",
        "postmortem",
        "decision",
        "decisions",
        "playbook",
        "summary",
        "review",
        "plan",
        "strategy",
        "方案",
        "架构",
        "决策",
        "复盘",
        "总结",
        "规划",
    }
)

WIKILINK_RE = re.compile(r"!?\[\[([^\[\]|#\n]+)(?:#[^\[\]|\n]*)?(?:\|([^\[\]\n]*))?\]\]")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
HIGHLIGHT_RE = re.compile(
    r"(?<![A-Za-z0-9_=`!<>+\-/*%&|^~)\]}])"
    r"==(?![=\s])([^=\n]{2,300}?)(?<![=\s])=="
    r"(?![A-Za-z0-9_=`!<>+\-/*%&|^~(\[{])"
)
INLINE_TAG_RE = re.compile(r"(?:^|[\s(])#([A-Za-z0-9_\-/\u4e00-\u9fff]{1,48})")
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
HTML_STRIP_BLOCK_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_fenced_code_lines(text: str) -> str:
    """Drop fenced code block lines (``` / ~~~) before extracting Markdown tags/links/highlights."""
    out: List[str] = []
    fence = ""
    for line in text.splitlines():
        marker = line.lstrip()[:3]
        if marker in ("```", "~~~"):
            if not fence or marker == fence:
                fence = "" if fence else marker
            continue
        if not fence:
            out.append(line)
    return "\n".join(out)


def is_cloud_dataless(st: os.stat_result) -> bool:
    if getattr(st, "st_flags", 0) & SF_DATALESS:
        return True
    if st.st_size > 0 and getattr(st, "st_blocks", 1) == 0:
        return True
    return False


def is_forbidden_root(root: Path) -> Tuple[bool, str]:
    """Fail-closed check rejecting $HOME, its ancestors, system roots, sensitive dirs, and symlinks.

    Uses case-insensitive comparisons so macOS APFS cannot bypass blocks with `/library` or `~/library`.
    """
    if root.is_symlink():
        return True, "symlink_root_rejected"
    raw_low = os.path.normpath(os.path.abspath(str(root))).lower()
    if raw_low in HARD_FORBIDDEN_EXACT_ROOTS_LOWER:
        return True, "system_root_rejected"
    for pfx in HARD_FORBIDDEN_ROOT_PREFIXES_LOWER:
        if raw_low == pfx or raw_low.startswith(pfx + "/"):
            return True, "system_prefix_rejected"
    try:
        resolved = root.resolve(strict=True)
    except OSError:
        return True, "unresolvable_root"
    resolved_low = str(resolved).lower()
    if resolved_low in HARD_FORBIDDEN_EXACT_ROOTS_LOWER:
        return True, "system_root_rejected"
    for pfx in HARD_FORBIDDEN_ROOT_PREFIXES_LOWER:
        if resolved_low == pfx or resolved_low.startswith(pfx + "/"):
            return True, "system_prefix_rejected"
    try:
        home_resolved = Path.home().resolve()
        home_low = str(home_resolved).lower()
        # Block $HOME itself AND any ancestor of $HOME (e.g., `/Users`, `/`)
        if resolved_low == home_low or home_low.startswith(resolved_low.rstrip("/") + "/"):
            return True, "home_root_rejected"
        # Block sensitive subdirectories directly under $HOME (case-insensitive for APFS)
        for sens in (
            "library",
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".docker",
            ".config",
            ".gemini",
            ".claude",
            ".codex",
            ".local",
        ):
            sens_low = f"{home_low.rstrip('/')}/{sens}"
            if resolved_low == sens_low or resolved_low.startswith(sens_low + "/"):
                return True, "sensitive_home_subdir_rejected"
    except OSError:
        pass
    for part in resolved.parts:
        if part.lower() in HARD_FORBIDDEN_ROOT_PARTS_LOWER:
            return True, f"forbidden_dir:{part}"
    return False, ""


def _is_os_library_dir(path: Path) -> bool:
    """Return True only for OS-sensitive Library roots (`/Library`, `/System/Library`, `~/Library`),
    allowing ordinary project subdirectories named `library/`."""
    try:
        res_low = str(path.resolve(strict=True)).lower().rstrip("/")
    except OSError:
        return False
    if res_low in {"/library", "/system/library"}:
        return True
    try:
        home_lib = f"{str(Path.home().resolve()).lower().rstrip('/')}/library"
        if res_low == home_lib or res_low.startswith(home_lib + "/"):
            return True
    except OSError:
        pass
    return False


def is_forbidden_filename(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or low.startswith(".") or low.startswith("~$") or low.startswith(".~lock."):
        return True
    if low in HARD_FORBIDDEN_EXACT_NAMES:
        return True
    if low.startswith(".env") or low.startswith("id_rsa") or low.startswith("id_ed25519") or low.startswith("id_ecdsa"):
        return True
    for sfx in HARD_FORBIDDEN_SUFFIXES:
        if low.endswith(sfx):
            return True
    for pat in HARD_FORBIDDEN_NAME_PATTERNS:
        if pat.search(low):
            return True
    return False


def _tokenize_parts(parts: Sequence[str]) -> set:
    tokens = set()
    for part in parts:
        for tok in re.split(r"[^a-zA-Z0-9\u4e00-\u9fff]+", str(part).lower()):
            if tok:
                tokens.add(tok)
    return tokens


def _tokenize_path(rel_posix: str, root_label: str = "") -> set:
    return _tokenize_parts((root_label, *Path(rel_posix).parts))


def parse_frontmatter(raw_text: str) -> Tuple[Dict[str, Any], str]:
    if not raw_text.startswith("---"):
        return {}, raw_text
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw_text
    end_idx = None
    for idx in range(1, min(len(lines), 80)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        return {}, raw_text
    meta: Dict[str, Any] = {}
    cur_list: Optional[str] = None
    for line in lines[1:end_idx]:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("- ") and cur_list:
            meta.setdefault(cur_list, []).append(s[2:].strip().strip("'\""))
            continue
        if ":" in s:
            k, v = s.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if not val:
                cur_list = key
                meta[key] = []
            elif val.startswith("[") and val.endswith("]"):
                cur_list = None
                meta[key] = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
            else:
                cur_list = None
                meta[key] = val.strip("'\"")
    if not meta:
        return {}, raw_text
    return meta, "\n".join(lines[end_idx + 1 :]).lstrip("\n")


def _redact_inline_secrets(text: str) -> Tuple[str, bool]:
    found = False
    out = text
    for pat in INLINE_SECRET_PATTERNS:
        if pat.search(out):
            found = True
            out = pat.sub("[REDACTED_SECRET]", out)
    return out, found


def _redact_meta_value(value: Any) -> Tuple[Any, bool]:
    """Recursively redact strings, lists (e.g. XLSX sheet names), and nested dicts in doc_meta."""
    if isinstance(value, str):
        return _redact_inline_secrets(value)
    if isinstance(value, list):
        found_any = False
        cleaned_list: List[Any] = []
        for item in value:
            c_item, found = _redact_meta_value(item)
            found_any = found_any or found
            cleaned_list.append(c_item)
        return cleaned_list, found_any
    if isinstance(value, dict):
        found_any = False
        cleaned_dict: Dict[str, Any] = {}
        for k, v in value.items():
            c_v, found = _redact_meta_value(v)
            found_any = found_any or found
            cleaned_dict[k] = c_v
        return cleaned_dict, found_any
    return value, False


def _detect_mime(path: Path, head: bytes) -> str:
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    ext = path.suffix.lower()
    if ext == ".md" or ext == ".markdown":
        return "text/markdown"
    if ext == ".docx":
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    if ext == ".pptx":
        return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    if ext == ".xlsx":
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    if ext == ".svg":
        return "image/svg+xml"
    if ext == ".fig":
        return "application/x-figma"
    if ext == ".sketch":
        return "application/x-sketch"
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def _decode_pdf_string(raw: bytes) -> str:
    raw = raw.strip()
    if raw.startswith(b"<") and raw.endswith(b">"):
        hex_str = re.sub(rb"\s+", b"", raw[1:-1])
        if len(hex_str) % 2 == 1:
            hex_str += b"0"
        try:
            b = bytes.fromhex(hex_str.decode("ascii"))
            if b.startswith(b"\xfe\xff"):
                return b[2:].decode("utf-16-be", errors="ignore").strip()
            return decode_text(b).strip()
        except ValueError:
            return ""
    if raw.startswith(b"(") and raw.endswith(b")"):
        inner = raw[1:-1]
        inner = inner.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        if inner.startswith(b"\xfe\xff"):
            return inner[2:].decode("utf-16-be", errors="ignore").strip()
        return decode_text(inner).strip()
    return ""


def _extract_pdf_metadata(head: bytes, tail: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    if not head.startswith(b"%PDF-"):
        return info
    ver_m = re.match(rb"%PDF-(\d+\.\d+)", head[:20])
    if ver_m:
        info["pdf_version"] = ver_m.group(1).decode("ascii", errors="ignore")
    blob = head if (not tail or tail == head) else (head + b"\n" + tail)
    page_count = len(re.findall(rb"/Type\s*/Page(?![a-zA-Z])", blob))
    if page_count > 0:
        info["page_count"] = page_count
    for field in (b"Title", b"Author", b"Subject", b"Creator"):
        m = re.search(rb"/" + field + rb"\s*(\((?:\\.|[^\\)]){1,400}\)|<[0-9A-Fa-f\s]{2,800}>)", blob)
        if m:
            val = _decode_pdf_string(m.group(1))
            if val:
                info[field.decode("ascii").lower()] = val[:200]
    # Also inspect XMP dc:title if present
    if "title" not in info:
        xmp_m = re.search(rb"<dc:title[^>]*>.*?<rdf:li[^>]*>(.*?)</rdf:li>", blob, re.S | re.I)
        if xmp_m:
            val = html.unescape(decode_text(xmp_m.group(1))).strip()
            if val:
                info["title"] = val[:200]
    return info


def _extract_ooxml_preview(raw_bytes: bytes, ext: str) -> Tuple[Dict[str, Any], str]:
    meta: Dict[str, Any] = {}
    parts: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_MEMBERS:
                infos = infos[:MAX_OOXML_MEMBERS]
            total_read = 0

            def _read_member(name: str) -> Optional[bytes]:
                nonlocal total_read
                try:
                    zi = zf.getinfo(name)
                except KeyError:
                    return None
                remaining = MAX_OOXML_UNCOMPRESSED - total_read
                if remaining <= 0 or zi.file_size > remaining:
                    return None
                # Stream-read with hard byte cap so forged central-directory sizes cannot exhaust RAM
                with zf.open(zi) as zfh:
                    data = zfh.read(remaining + 1)
                if len(data) > remaining:
                    return None
                total_read += len(data)
                return data

            core_xml = _read_member("docProps/core.xml")
            if core_xml:
                try:
                    root = ET.fromstring(core_xml)
                    for el in root.iter():
                        tag = el.tag.rsplit("}", 1)[-1].lower()
                        txt = (el.text or "").strip()
                        if txt and tag in {"title", "creator", "subject", "description", "keywords"}:
                            meta[tag] = txt[:240]
                except ET.ParseError:
                    pass

            if ext == ".docx":
                doc_xml = _read_member("word/document.xml")
                if doc_xml:
                    try:
                        root = ET.fromstring(doc_xml)
                        for p_el in root.iter():
                            if p_el.tag.rsplit("}", 1)[-1] == "p":
                                p_txt = "".join(
                                    t.text for t in p_el.iter() if t.tag.rsplit("}", 1)[-1] == "t" and t.text
                                ).strip()
                                if p_txt:
                                    parts.append(p_txt)
                    except ET.ParseError:
                        pass
            elif ext == ".pptx":
                slide_names = sorted(
                    (zi.filename for zi in infos if re.fullmatch(r"ppt/slides/slide\d+\.xml", zi.filename)),
                    key=lambda n: int(re.search(r"(\d+)", n).group(1)),
                )
                meta["slide_count"] = len(slide_names)
                for sname in slide_names[:40]:
                    s_xml = _read_member(sname)
                    if not s_xml:
                        continue
                    try:
                        root = ET.fromstring(s_xml)
                        s_texts = [
                            t.text.strip()
                            for t in root.iter()
                            if t.tag.rsplit("}", 1)[-1] == "t" and t.text and t.text.strip()
                        ]
                        if s_texts:
                            parts.append(" ".join(s_texts))
                    except ET.ParseError:
                        continue
            elif ext == ".xlsx":
                wb_xml = _read_member("xl/workbook.xml")
                if wb_xml:
                    try:
                        root = ET.fromstring(wb_xml)
                        sheets = [
                            el.attrib.get("name", "").strip()
                            for el in root.iter()
                            if el.tag.rsplit("}", 1)[-1] == "sheet" and el.attrib.get("name")
                        ]
                        if sheets:
                            meta["sheets"] = sheets[:20]
                            parts.append("Sheets: " + ", ".join(sheets[:20]))
                    except ET.ParseError:
                        pass
                ss_xml = _read_member("xl/sharedStrings.xml")
                if ss_xml:
                    try:
                        root = ET.fromstring(ss_xml)
                        vals = [
                            t.text.strip()
                            for t in root.iter()
                            if t.tag.rsplit("}", 1)[-1] == "t" and t.text and t.text.strip()
                        ]
                        if vals:
                            parts.append(" | ".join(vals[:80]))
                    except ET.ParseError:
                        pass
    except (zipfile.BadZipFile, OSError, ValueError):
        return meta, ""
    return meta, "\n".join(parts)[:MAX_PREVIEW_CHARS]


def _extract_image_dimensions(head: bytes, mime: str) -> Optional[Tuple[int, int]]:
    try:
        if mime == "image/png" and len(head) >= 24 and head[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack(">II", head[16:24])
            return (w, h) if w > 0 and h > 0 else None
        if mime == "image/jpeg" and head.startswith(b"\xff\xd8"):
            idx = 2
            while idx + 9 < len(head):
                if head[idx] != 0xFF:
                    idx += 1
                    continue
                marker = head[idx + 1]
                if marker in (0xC0, 0xC1, 0xC2):
                    h, w = struct.unpack(">HH", head[idx + 5 : idx + 9])
                    return (w, h) if w > 0 and h > 0 else None
                seg_len = struct.unpack(">H", head[idx + 2 : idx + 4])[0]
                if seg_len < 2:
                    break
                idx += 2 + seg_len
        if mime == "image/webp" and len(head) >= 30 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            chunk = head[12:16]
            if chunk == b"VP8X":
                w = 1 + int.from_bytes(head[24:27], "little")
                h = 1 + int.from_bytes(head[27:30], "little")
                return (w, h)
    except (struct.error, IndexError, ValueError):
        return None
    return None


def _human_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def infer_project_hint(
    watch_root: Path,
    root_label: str,
    rel_posix: str,
    frontmatter: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Infer canonical project_hint strictly inside watch_root (never escaping above watch_root)."""
    if isinstance(frontmatter, dict):
        fm_proj = str(frontmatter.get("project") or "").strip()
        if fm_proj:
            return fm_proj[:120]

    parts = Path(rel_posix).parts
    # 1. Check for a `.git` directory along parent directories strictly within watch_root
    cur = (watch_root / rel_posix).parent
    try:
        root_res = watch_root.resolve(strict=True)
        for _ in range(8):
            if (cur / ".git").exists():
                cand = cur.name.strip()
                if cand and cand.lower() not in GENERIC_PROJECT_DIRS:
                    return cand[:120]
            if cur.resolve(strict=True) == root_res or cur.parent == cur:
                break
            cur = cur.parent
    except OSError:
        pass

    # 2. Check explicit `projects/<name>/...` pattern inside rel path
    if len(parts) >= 3 and parts[0].lower() in {"projects", "project", "workspaces", "work", "repos", "项目"}:
        cand = parts[1].strip()
        if cand and cand.lower() not in GENERIC_PROJECT_DIRS:
            return cand[:120]

    # 3. Walk parent folders from shallowest to deepest for first non-generic project directory
    for part in parts[:-1]:
        clean = part.strip()
        if clean and clean.lower() not in GENERIC_PROJECT_DIRS and not re.fullmatch(r"\d{4}(?:-\d{2})?", clean):
            return clean[:120]

    # 4. Fallback to root_label only if the watched root itself is a project folder
    if root_label and root_label.lower() not in GENERIC_PROJECT_DIRS:
        return root_label[:120]
    return None


def classify_artifact_signal(
    rel_posix: str,
    root_label: str,
    ext: str,
    frontmatter: Dict[str, Any],
    annotations: List[str],
    body_text: str,
) -> Tuple[str, str, str]:
    """Classify local file into `(signal_hint, signal_strength, artifact_stage)`."""
    rel_parts = Path(rel_posix).parts
    dir_tokens = _tokenize_parts((root_label, *rel_parts[:-1]))
    name_tokens = _tokenize_parts((Path(rel_posix).stem,))
    tokens = dir_tokens | name_tokens
    fm_stage = str(frontmatter.get("artifact_stage") or frontmatter.get("stage") or "").strip().lower()
    fm_strength = str(frontmatter.get("signal_strength") or "").strip().lower()
    fm_signal = str(frontmatter.get("signal") or frontmatter.get("signal_hint") or "").strip().lower()
    fm_status = str(frontmatter.get("status") or "").strip().lower()
    is_published = publication_declared(frontmatter)

    is_downloaded_dir = bool(dir_tokens & DOWNLOADED_TOKENS)
    is_draft_dir = bool(dir_tokens & DRAFT_TOKENS)
    is_exported_dir = bool(dir_tokens & EXPORTED_TOKENS)
    is_draft = (fm_status in {"draft", "wip"} or bool(tokens & DRAFT_TOKENS)
                or str(frontmatter.get("draft", "")).lower() in {"true", "yes", "1"})
    is_exported_path = is_exported_dir or (
        bool(name_tokens & EXPORTED_TOKENS) and not is_downloaded_dir and not is_draft_dir
    )
    is_downloaded = (is_downloaded_dir and not is_exported_dir and not is_published) or (
        bool(name_tokens & DOWNLOADED_TOKENS) and not is_exported_path and not is_published
    )
    is_high_authored = bool(tokens & HIGH_AUTHORED_TOKENS) or fm_status in {"decision", "rfc", "spec", "active"}
    has_annotations = bool(annotations)

    # 1. artifact_stage
    if fm_stage in {"viewed", "downloaded", "draft", "annotated", "edited", "exported"}:
        stage = fm_stage
    elif is_published:
        stage = "published"
    elif is_exported_path and not is_draft and not is_downloaded_dir:
        stage = "exported"
    elif is_downloaded:
        stage = "downloaded"
    elif is_draft:
        stage = "draft"
    elif ext in EXPORT_BINARY_EXTENSIONS | IMAGE_EXTENSIONS and not has_annotations:
        stage = "viewed"
    elif has_annotations and not is_high_authored:
        stage = "annotated"
    else:
        stage = "edited"

    # 2. signal_strength
    if fm_strength in {"passive", "reference", "annotated", "authored"}:
        strength = fm_strength
    elif stage == "published":
        strength = "published"
    elif stage in {"downloaded", "viewed"}:
        strength = "passive"
    elif stage == "annotated" or has_annotations:
        strength = "authored" if is_high_authored else "annotated"
    else:
        strength = "authored"

    # 3. signal_hint ('high' | 'normal' | 'low')
    if fm_signal in {"high", "normal", "low"}:
        hint = fm_signal
    elif stage in {"downloaded", "viewed"}:
        hint = "high" if has_annotations else "low"
    elif stage in {"published", "exported"} or is_high_authored or has_annotations:
        hint = "high"
    elif stage == "draft":
        hint = "normal" if len(body_text) >= 120 else "low"
    else:
        hint = "normal"

    return hint, strength, stage


def _position(mtime_ns: int, rel: str) -> Tuple[int, str]:
    # Stable ordering even if traversal order changes. Only a digest, never
    # an individual file path, needs to cross the subprocess boundary.
    return -mtime_ns, sha256_text(rel)


def scan_root_inventory_direct(
    watch_root: Path,
    exclude_folders: set,
    include_exts: set,
    max_file_bytes: int,
    max_depth: int,
    max_entries: int = MAX_SCAN_ENTRIES,
    after: Optional[Tuple[int, str]] = None,
) -> Dict[str, Any]:
    """Walk one validated root safely with `followlinks=False` and return newest-first inventory."""
    blocked, reason = is_forbidden_root(watch_root)
    if blocked:
        return {"files": [], "dataless": 0, "blocked_reason": reason}
    if not watch_root.is_dir():
        return {"files": [], "dataless": 0, "blocked_reason": "not_a_directory"}

    all_excludes_lower = {d.lower() for d in exclude_folders} | HARD_FORBIDDEN_DIRS_LOWER
    collected: List[Tuple[int, int, str]] = []
    dataless = 0
    root_depth = len(watch_root.parts)
    root_resolved = watch_root.resolve(strict=True)

    incomplete = False
    more = False

    def unreadable(_error: OSError) -> None:
        nonlocal incomplete
        incomplete = True

    for dirpath, dirnames, filenames in os.walk(str(watch_root), followlinks=False, onerror=unreadable):
        cur = Path(dirpath)
        depth = len(cur.parts) - root_depth
        if depth >= max_depth:
            dirnames[:] = []
        else:
            safe_dirs: List[str] = []
            for d in sorted(dirnames):
                if d.startswith(".") or d.lower() in all_excludes_lower:
                    continue
                child = cur / d
                if child.is_symlink() or _is_os_library_dir(child):
                    continue
                safe_dirs.append(d)
            dirnames[:] = safe_dirs

        for fname in filenames:
            if is_forbidden_filename(fname):
                continue
            ext = Path(fname).suffix.lower()
            if include_exts and ext not in include_exts:
                continue
            full = cur / fname
            try:
                st = full.lstat()
            except OSError:
                incomplete = True
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if is_cloud_dataless(st):
                dataless += 1
                continue
            if st.st_size <= 0 or st.st_size > max_file_bytes:
                continue
            try:
                rel = full.resolve(strict=True).relative_to(root_resolved).as_posix()
            except (OSError, ValueError):
                incomplete = True
                continue
            mtime_ns = int(st.st_mtime_ns)
            if after and _position(mtime_ns, rel) <= after:
                continue
            collected.append((mtime_ns, int(st.st_size), rel))
            # Bound memory, not traversal. The newest file may be in the last directory.
            if len(collected) >= max(2, max_entries * 2):
                collected.sort(key=lambda item: _position(item[0], item[2]))
                del collected[max_entries:]
                more = True

    collected.sort(key=lambda item: _position(item[0], item[2]))
    return {"files": collected[:max_entries], "dataless": dataless, "blocked_reason": "",
            "has_more": more or len(collected) > max_entries, "incomplete": incomplete}


def scan_root_isolated(
    watch_root: Path,
    exclude_folders: set,
    include_exts: set,
    max_file_bytes: int,
    max_depth: int,
    timeout_s: float = 8.0,
    after: str = "",
) -> Tuple[List[Tuple[int, int, str]], int, Optional[str], bool]:
    rc, stdout, _ = run_cmd_safe(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--scan-root",
            str(watch_root),
            f"--after={after}",
            f"--exclude={','.join(sorted(exclude_folders))}",
            f"--exts={','.join(sorted(include_exts))}",
            "--max-bytes",
            str(max_file_bytes),
            "--max-depth",
            str(max_depth),
        ],
        timeout_s=timeout_s,
    )
    if rc == 124:
        return [], 0, "root_scan_timeout (疑似受 macOS TCC 权限或云端目录阻塞，已自动跳过)", False
    if rc != 0:
        return [], 0, f"root_scan_skipped(rc={rc})", False
    try:
        payload = json.loads(stdout.strip() or "{}")
        if not isinstance(payload, dict):
            return [], 0, "root_scan_parse_error", False
        blocked = str(payload.get("blocked_reason") or "").strip()
        if blocked:
            return [], 0, f"root_blocked({blocked})", False
        rows = [
            (int(r[0]), int(r[1]), str(r[2]))
            for r in (payload.get("files") or [])
            if isinstance(r, list) and len(r) == 3
        ]
        if not isinstance(payload.get("files"), list) or len(rows) != len(payload["files"]):
            return [], 0, "root_scan_parse_error", False
        warning = "root_partly_unreadable" if payload.get("incomplete") else None
        return rows, int(payload["dataless"]), warning, payload.get("has_more") is True
    except (KeyError, ValueError, TypeError):
        return [], 0, "root_scan_parse_error", False


def _read_file_safe_and_hash(
    watch_root: Path,
    rel: str,
    max_file_bytes: int,
    *,
    read_full_if_under: int = MAX_OOXML_UNCOMPRESSED,
) -> Optional[Tuple[os.stat_result, str, bytes, bytes, Optional[bytes]]]:
    """Safely open file with `O_NOFOLLOW`, verify `samestat` & containment, stream SHA-256."""
    if watch_root.is_symlink() or Path(rel).is_absolute() or ".." in Path(rel).parts:
        return None
    full = watch_root / rel
    if is_forbidden_filename(full.name):
        return None
    try:
        root_res = watch_root.resolve(strict=True)
        file_res = full.resolve(strict=True)
        file_res.relative_to(root_res)
        st = full.lstat()
        if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st) or st.st_size <= 0 or st.st_size > max_file_bytes:
            return None
        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            cur = os.fstat(fh.fileno())
            if not os.path.samestat(cur, st) or not stat.S_ISREG(cur.st_mode):
                return None
            hasher = hashlib.sha256()
            head_chunks: List[bytes] = []
            head_len = 0
            tail_buf = b""
            full_buf: Optional[List[bytes]] = [] if st.st_size <= read_full_if_under else None
            total = 0
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_file_bytes:
                    return None
                hasher.update(chunk)
                if head_len < MAX_TEXT_READ_BYTES:
                    take = chunk[: MAX_TEXT_READ_BYTES - head_len]
                    head_chunks.append(take)
                    head_len += len(take)
                if full_buf is not None:
                    full_buf.append(chunk)
                # Maintain rolling 64KB tail window for PDF trailer / Info dict inspection
                tail_buf = (tail_buf + chunk)[-65536:]
            if total != st.st_size:
                return None
            head = b"".join(head_chunks)
            full_bytes = b"".join(full_buf) if full_buf is not None else None
            # When the entire file already fits inside `head`, leave `tail` empty so PDF
            # inspection never concatenates overlapping bytes and double-counts pages.
            final_tail = b"" if total <= MAX_TEXT_READ_BYTES else tail_buf
            return st, hasher.hexdigest(), head, final_tail, full_bytes
    except (OSError, RuntimeError, ValueError):
        return None


def build_file_event(
    rt: PluginRuntime,
    watch_root: Path,
    root_label: str,
    rel: str,
    *,
    identity: Optional[str] = None,
    max_file_bytes: int = 50 * 1024 * 1024,
    extract_text_preview: bool = True,
    change_type: str = "created",
    moved_from: Optional[str] = None,
    read_result: Optional[Tuple[os.stat_result, str, bytes, bytes, Optional[bytes]]] = None,
) -> Optional[Dict[str, Any]]:
    """Inspect a local file safely and build a v2 `files.local` RawEvent payload."""
    res = read_result or _read_file_safe_and_hash(watch_root, rel, max_file_bytes)
    if res is None:
        return None
    st, file_sha256, head, tail, full_bytes = res
    rel_path = Path(rel)
    ext = rel_path.suffix.lower()
    mime_type = _detect_mime(rel_path, head)

    frontmatter: Dict[str, Any] = {}
    wikilinks: List[str] = []
    annotations: List[str] = []
    tags: List[str] = [ext.lstrip(".")] if ext else []
    doc_meta: Dict[str, Any] = {}
    title = rel_path.stem
    body_text = ""
    secret_redacted = False

    if extract_text_preview and ext in TEXT_EXTENSIONS:
        raw_text, secret_redacted = _redact_inline_secrets(decode_text(head))
        if ext in {".md", ".markdown"}:
            frontmatter, body_part = parse_frontmatter(raw_text)
            h1 = H1_RE.search(body_part)
            if frontmatter.get("title"):
                title = str(frontmatter["title"]).strip()
            elif h1:
                title = h1.group(1).strip()
            prose_only = _strip_fenced_code_lines(body_part)
            prose_no_code = INLINE_CODE_RE.sub(" ", prose_only)
            wikilinks = sorted({m.group(1).strip() for m in WIKILINK_RE.finditer(prose_only) if m.group(1).strip()})[:30]
            annotations = list(
                dict.fromkeys(m.group(1).strip() for m in HIGHLIGHT_RE.finditer(prose_no_code) if m.group(1).strip())
            )[:20]
            fm_tags = frontmatter.get("tags")
            if isinstance(fm_tags, list):
                tags.extend(str(t).lstrip("#") for t in fm_tags)
            elif isinstance(fm_tags, str):
                tags.extend(t.lstrip("#") for t in parse_csv_list(fm_tags))
            tags.extend(m.group(1) for m in INLINE_TAG_RE.finditer(prose_only))
            body_text = body_part.strip()[:MAX_PREVIEW_CHARS]
        elif ext in {".html", ".htm"}:
            title_m = re.search(r"<title[^>]*>(.*?)</title>", raw_text, re.I | re.S)
            if title_m:
                t_cand = html.unescape(HTML_TAG_RE.sub(" ", title_m.group(1))).strip()
                if t_cand:
                    title = t_cand[:200]
            cleaned = HTML_STRIP_BLOCK_RE.sub(" ", raw_text)
            cleaned = html.unescape(HTML_TAG_RE.sub("\n", cleaned))
            body_text = re.sub(r"\n{3,}", "\n\n", cleaned).strip()[:MAX_PREVIEW_CHARS]
        else:
            body_text = raw_text.strip()[:MAX_PREVIEW_CHARS]

        if is_low_signal_empty(title, body_text):
            return None

    elif extract_text_preview and ext in OOXML_EXTENSIONS and full_bytes is not None:
        doc_meta, extracted = _extract_ooxml_preview(full_bytes, ext)
        if doc_meta.get("title"):
            title = str(doc_meta["title"]).strip()
        if extracted:
            extracted, secret_redacted = _redact_inline_secrets(extracted)
        summary_line = f"[{ext.lstrip('.').upper()} · {_human_size(st.st_size)}] {rel}"
        body_text = f"{summary_line}\n\n{extracted}".strip() if extracted else summary_line

    elif ext == ".pdf":
        doc_meta = _extract_pdf_metadata(head, tail) if extract_text_preview else {}
        if doc_meta.get("title"):
            title = str(doc_meta["title"]).strip()
        bits = [f"[PDF · {_human_size(st.st_size)}] {rel}"]
        if doc_meta.get("page_count"):
            bits.append(f"pages={doc_meta['page_count']}")
        if doc_meta.get("author"):
            bits.append(f"author={doc_meta['author']}")
        if doc_meta.get("subject"):
            bits.append(f"subject={doc_meta['subject']}")
        body_text = " · ".join(bits)

    elif ext in IMAGE_EXTENSIONS:
        dims = _extract_image_dimensions(head, mime_type)
        if dims:
            doc_meta["width"], doc_meta["height"] = dims
        if ext == ".svg" and extract_text_preview:
            svg_txt = decode_text(head[:32768])
            tm = re.search(r"<title[^>]*>(.*?)</title>", svg_txt, re.I | re.S)
            if tm and tm.group(1).strip():
                title = html.unescape(tm.group(1)).strip()[:200]
        dim_str = f" · {doc_meta['width']}x{doc_meta['height']}" if doc_meta.get("width") else ""
        body_text = f"[{ext.lstrip('.').upper()}{dim_str} · {_human_size(st.st_size)}] {rel}"

    else:
        body_text = f"[{ext.lstrip('.').upper() or 'FILE'} · {_human_size(st.st_size)}] {rel}"

    # Redact any inline secrets across title, body, annotations, and extracted file metadata
    title, sec_t = _redact_inline_secrets(title)
    body_text, sec_b = _redact_inline_secrets(body_text)
    secret_redacted = secret_redacted or sec_t or sec_b
    if doc_meta:
        doc_meta, sec_m = _redact_meta_value(doc_meta)
        secret_redacted = secret_redacted or sec_m

    signal_hint, signal_strength, artifact_stage = classify_artifact_signal(
        rel, root_label, ext, frontmatter, annotations, body_text
    )
    resolved_change = "exported" if (change_type == "created" and artifact_stage == "exported") else change_type
    project_hint = infer_project_hint(watch_root, root_label, rel, frontmatter)

    if moved_from:
        body_text = f"{body_text}\n\n[moved_from: {moved_from}]"

    sorted_tags = sorted({t.strip() for t in tags if t and t.strip()})[:30]
    anchors = [
        f"file_sha256:{file_sha256[:16]}",
        f"stage:{artifact_stage}",
        f"signal:{signal_strength}",
        f"change:{resolved_change}",
        f"root:{root_label}",
        *([] if not ext else [f"ext:{ext.lstrip('.')}"]),
        *[f"tag:{t}" for t in sorted_tags[:12]],
        *[f"link:{w}" for w in wikilinks[:12]],
    ]

    folder = rel_path.parent.as_posix()
    if folder == ".":
        folder = ""

    ev_context: Dict[str, Any] = {
        "root_label": root_label,
        "path": rel,
        "file_path": rel,
        "doc_path": rel,
        "folder": folder,
        "extension": ext,
        "mime_type": mime_type,
        "size_bytes": int(st.st_size),
        "file_sha256": file_sha256,
        "mtime_ms": int(st.st_mtime * 1000),
        "change_type": resolved_change,
        "signal_strength": signal_strength,
        "artifact_stage": artifact_stage,
    }
    if moved_from:
        ev_context["moved_from"] = moved_from
    if doc_meta:
        ev_context["file_meta"] = doc_meta
    if annotations:
        ev_context["annotation_count"] = len(annotations)

    extra_content: Dict[str, Any] = {
        "path": rel,
        "file_sha256": file_sha256,
        "mime_type": mime_type,
        "size_bytes": int(st.st_size),
    }
    if wikilinks:
        extra_content["wikilinks"] = wikilinks
    if annotations:
        extra_content["annotations"] = annotations

    source_id = f"fs:{sha256_text(f'{identity or root_label}:{rel}')[:32]}"
    t_start = int(st.st_mtime * 1000) if st.st_mtime > 0 else now_ms()
    pii_tags = ["secret_redacted"] if secret_redacted else []
    ev = rt.make_event(
        kind="file_artifact",
        t_start=t_start,
        source_id=source_id,
        title=title,
        text=body_text,
        actor="owner",
        project=project_hint,
        project_hint=project_hint,
        signal_hint=signal_hint,
        tags=sorted_tags,
        extra_content=extra_content,
        context=ev_context,
        anchors=anchors,
        locator=f"localfile://{quote(root_label, safe='')}/{quote(rel)}",
        privacy_tier="local_only",
        pii_tags=pii_tags,
        content_hash_extra={
            "file_sha256": file_sha256,
            "size_bytes": int(st.st_size),
            "mime_type": mime_type,
            "signal_strength": signal_strength,
            "artifact_stage": artifact_stage,
            "change_type": resolved_change,
            "moved_from": moved_from or "",
        },
    )
    if secret_redacted:
        # Force local_only even if plugin-level privacy override was raised.
        ev["privacy"]["tier"] = "local_only"
    return ev


def _normalize_extensions(raw: Any) -> set:
    items = parse_csv_list(raw)
    if not items:
        return set(DEFAULT_EXTENSIONS)
    out = set()
    for item in items:
        s = item.strip().lower()
        if not s:
            continue
        out.add(s if s.startswith(".") else "." + s)
    return out


def _resolve_watch_roots(configured_paths: Sequence[str]) -> List[Tuple[str, Path]]:
    found: List[Tuple[str, Path]] = []
    seen: set = set()
    for raw in configured_paths:
        s = str(raw or "").strip()
        if not s:
            continue
        expanded = os.path.normpath(os.path.expanduser(s))
        if not os.path.isabs(expanded) or expanded in seen:
            continue
        seen.add(expanded)
        p = Path(expanded)
        found.append((p.name or "root", p))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--scan-root", default=None)
    parser.add_argument("--after", default="")
    parser.add_argument("--exclude", default="")
    parser.add_argument("--exts", default="")
    parser.add_argument("--max-bytes", type=int, default=50 * 1024 * 1024)
    parser.add_argument("--max-depth", type=int, default=6)
    args, _ = parser.parse_known_args()

    if args.scan_root:
        after = None
        if args.after:
            if not re.fullmatch(r"-?[0-9]{1,22}:[0-9a-f]{64}", args.after):
                parser.error("Invalid inventory cursor")
            stamp, digest = args.after.split(":")
            after = int(stamp), digest
        excl = set(parse_csv_list(args.exclude)) | HARD_FORBIDDEN_DIRS
        exts = _normalize_extensions(args.exts)
        inv = scan_root_inventory_direct(
            Path(args.scan_root),
            excl,
            exts,
            max(1024, min(200 * 1024 * 1024, args.max_bytes)),
            max(1, min(12, args.max_depth)),
            after=after,
        )
        print(
            json.dumps(
                {
                    "files": [[m, sz, r] for m, sz, r in inv["files"]],
                    "dataless": inv["dataless"],
                    "blocked_reason": inv["blocked_reason"],
                    "has_more": inv.get("has_more", False),
                    "incomplete": inv.get("incomplete", False),
                },
                ensure_ascii=False,
            )
        )
        return 0

    t0 = time.monotonic()
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "watch_paths": [],
            "exclude_folders": sorted(HARD_FORBIDDEN_DIRS & {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".cache", ".Trash"}),
            "include_extensions": sorted(DEFAULT_EXTENSIONS),
            "max_files": "200",
            "max_file_size_mb": "50",
            "max_depth": "6",
            "extract_text_preview": True,
        }
    )
    exclude = set(parse_csv_list(cfg.get("exclude_folders"))) | HARD_FORBIDDEN_DIRS
    include_exts = _normalize_extensions(cfg.get("include_extensions"))
    extract_preview = str(cfg.get("extract_text_preview", True)).strip().lower() not in {"false", "0", "no"}
    try:
        max_files = max(1, min(500, int(str(cfg.get("max_files") or "200").strip())))
    except ValueError:
        max_files = 200
    try:
        max_file_bytes = max(1, min(200, int(str(cfg.get("max_file_size_mb") or "50").strip()))) * 1024 * 1024
    except ValueError:
        max_file_bytes = 50 * 1024 * 1024
    try:
        max_depth = max(1, min(12, int(str(cfg.get("max_depth") or "6").strip())))
    except ValueError:
        max_depth = 6

    if rt.is_fixture_mode:
        inv = scan_root_inventory_direct(rt.fixture_dir, exclude, include_exts, max_file_bytes, max_depth)
        events: List[Dict[str, Any]] = []
        for _mtime_ns, _size, rel in inv["files"][:max_files]:
            ev = build_file_event(
                rt,
                rt.fixture_dir,
                "workspace-fixtures",
                rel,
                identity="workspace-fixtures",
                max_file_bytes=max_file_bytes,
                extract_text_preview=extract_preview,
                change_type="created",
            )
            if ev is not None:
                events.append(ev)
        ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    raw_watch = cfg.get("watch_paths")
    if raw_watch is not None and not isinstance(raw_watch, (list, str)):
        raise RuntimeError("Invalid watch_paths configuration")
    if isinstance(raw_watch, list) and not all(isinstance(v, str) for v in raw_watch):
        raise RuntimeError("Invalid watch_paths entry")
    watch_roots = _resolve_watch_roots(parse_csv_list(raw_watch))
    if not watch_roots:
        rt.emit_summary(
            status="not_configured",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["尚未配置监控目录（默认 fail-closed 不扫描全盘）；请在插件设置 watch_paths 中添加需要追踪的工作区文档、Downloads 或 Exports 目录。"],
        )
        return 0

    ckpt = rt.load_checkpoint()
    bindings = ckpt.get("bindings") if isinstance(ckpt.get("bindings"), dict) else {}
    known_files: Dict[str, Dict[str, Any]] = (
        dict(ckpt.get("known_files") or {}) if isinstance(ckpt.get("known_files"), dict) else {}
    )
    seen_skipped: Dict[str, int] = (
        dict(ckpt.get("seen_skipped") or {}) if isinstance(ckpt.get("seen_skipped"), dict) else {}
    )
    if ckpt.get("parser_version") != PARSER_VERSION:
        seen_skipped.clear()

    identities: Dict[Path, str] = {}
    root_keys: Dict[Path, str] = {}
    for rlabel, rdir in watch_roots:
        rkey = sha256_text(os.path.normcase(os.path.abspath(rdir)))
        owner = bindings.setdefault(rlabel, rkey)
        identities[rdir] = rlabel if owner == rkey else f"{rlabel}@{rkey[:16]}"
        root_keys[rdir] = rkey

    notes_msg: List[str] = []
    degraded = False
    ok_roots = 0
    skipped_roots = 0
    total_discovered = 0
    total_dataless = 0
    current_sids_by_root: Dict[str, set] = {}
    cursors: Dict[str, str] = {}
    for key, marker in dict(ckpt.get("inventory_cursors") or {}).items():
        if key in root_keys.values() and isinstance(marker, str) and re.fullmatch(r"-?[0-9]{1,22}:[0-9a-f]{64}", marker):
            cursors[key] = marker
    page_ends: Dict[str, str] = {}
    dirty_candidates: List[Tuple[int, int, str, Path, str, str, str]] = []

    for rlabel, rdir in watch_roots:
        if time.monotonic() - t0 > 14.0:
            degraded = True
            notes_msg.append("scan_time_budget_reached")
            break
        rkey = root_keys[rdir]
        marker = cursors.get(rkey, "")
        rows, dataless, warn, more = scan_root_isolated(
            rdir, exclude, include_exts, max_file_bytes, max_depth, timeout_s=8.0, after=marker,
        )
        if warn:
            degraded = True
            notes_msg.append(warn)
            if not rows:
                skipped_roots += 1
                continue
        ok_roots += 1
        total_discovered += len(rows)
        total_dataless += dataless
        identity = identities[rdir]
        if dataless:
            degraded = True
        if more and rows:
            key = _position(rows[-1][0], rows[-1][2])
            page_ends[rkey] = f"{key[0]}:{key[1]}"
        else:
            page_ends[rkey] = ""
        live_sids: set = set()
        for mtime_ns, size, rel in rows:
            sid = f"fs:{sha256_text(f'{identity}:{rel}')[:32]}"
            live_sids.add(sid)
            prev = known_files.get(sid)
            if isinstance(prev, dict) and prev.get("mtime_ns") == mtime_ns and prev.get("size") == size and prev.get("content_hash"):
                continue
            if seen_skipped.get(sid) == mtime_ns:
                continue
            dirty_candidates.append((mtime_ns, size, rlabel, rdir, rel, sid, rkey))
        # Partial snapshots cannot establish that a file disappeared or moved.
        if not (marker or more or dataless or warn):
            current_sids_by_root[rkey] = live_sids

    # Build map of vanished files (file_sha256 -> previous rel path) for rename/move detection
    vanished_by_sha256: Dict[str, Tuple[str, str]] = {}
    vanished_sids_by_root: Dict[str, List[str]] = {}
    for prev_sid, prev_meta in list(known_files.items()):
        if not isinstance(prev_meta, dict):
            continue
        prev_rkey = str(prev_meta.get("root_key") or "")
        if prev_rkey in current_sids_by_root and prev_sid not in current_sids_by_root[prev_rkey]:
            vanished_sids_by_root.setdefault(prev_rkey, []).append(prev_sid)
            sha = str(prev_meta.get("file_sha256") or "")
            prev_rel = str(prev_meta.get("rel") or "")
            if sha and prev_rel and sha not in vanished_by_sha256:
                vanished_by_sha256[sha] = (prev_sid, prev_rel)

    # Sort dirty candidates newest-first across all watched roots
    dirty_candidates.sort(key=lambda item: _position(item[0], item[4]))

    events: List[Dict[str, Any]] = []
    skipped_unchanged = 0
    skipped_empty = 0
    renamed_count = 0
    consumed_vanished_sids: set = set()
    dirty_truncated = False
    processed: Dict[str, str] = {}
    pending: set = set()
    read_errors = 0

    for index, (mtime_ns, size, rlabel, rdir, rel, sid, rkey) in enumerate(dirty_candidates):
        if len(events) >= max_files:
            dirty_truncated = True
            break
        if time.monotonic() - t0 > 20.0:
            degraded = True
            dirty_truncated = True
            notes_msg.append("ingest_time_budget_reached")
            break
        key = _position(mtime_ns, rel)
        processed[rkey] = f"{key[0]}:{key[1]}"
        read_res = _read_file_safe_and_hash(rdir, rel, max_file_bytes)
        if read_res is None:
            # Access may be transient. Never permanently suppress this version.
            read_errors += 1
            degraded = True
            continue
        _st, file_sha256, _head, _tail, _full = read_res
        prev = known_files.get(sid)
        moved_from: Optional[str] = None
        if isinstance(prev, dict):
            if prev.get("file_sha256") == file_sha256 and prev.get("content_hash"):
                # Touch/mtime-only bump with identical bytes: refresh stat without emitting noise
                known_files[sid] = {**prev, "mtime_ns": mtime_ns, "size": size}
                skipped_unchanged += 1
                continue
            change_type = "modified"
        elif file_sha256 in vanished_by_sha256:
            old_sid, old_rel = vanished_by_sha256.pop(file_sha256)
            change_type = "moved_or_renamed"
            moved_from = old_rel
            consumed_vanished_sids.add(old_sid)
            renamed_count += 1
        else:
            change_type = "created"

        ev = build_file_event(
            rt,
            rdir,
            rlabel,
            rel,
            identity=identities[rdir],
            max_file_bytes=max_file_bytes,
            extract_text_preview=extract_preview,
            change_type=change_type,
            moved_from=moved_from,
            read_result=read_res,
        )
        if ev is None:
            skipped_empty += 1
            seen_skipped[sid] = mtime_ns
            continue
        ev_hash = str((ev.get("provenance") or {}).get("content_hash") or "")
        if isinstance(prev, dict) and ev_hash and prev.get("content_hash") == ev_hash:
            known_files[sid] = {**prev, "mtime_ns": mtime_ns, "size": size}
            skipped_unchanged += 1
            continue

        events.append(ev)
        seen_skipped.pop(sid, None)
        known_files[sid] = {
            "mtime_ns": mtime_ns,
            "size": size,
            "file_sha256": file_sha256,
            "content_hash": ev_hash,
            "rel": rel,
            "root_key": rkey,
            "stage": (ev.get("context") or {}).get("artifact_stage") or "edited",
        }

    if dirty_truncated:
        pending.update(candidate[-1] for candidate in dirty_candidates[index:])
    # Persist only after post_events has checked every batch. A bounded page
    # can itself exceed the delivery budget, so continue at the last handled
    # file rather than skipping the unsubmitted tail.
    for rkey, end in page_ends.items():
        if rkey in pending:
            end = processed.get(rkey, cursors.get(rkey, ""))
        if end:
            cursors[rkey] = end
        else:
            cursors.pop(rkey, None)
    if cursors or pending:
        degraded = True
        notes_msg.append(f"inventory_pending={len(cursors.keys() | pending)}")
    if read_errors:
        notes_msg.append(f"file_reads_failed={read_errors}")
    notes_msg.append(
        f"roots_ok={ok_roots}, roots_skipped={skipped_roots}, "
        f"total_discovered={total_discovered}, dirty_candidates={len(dirty_candidates)}"
        + (f", renamed={renamed_count}" if renamed_count else "")
        + (f", dataless_skipped={total_dataless}" if total_dataless else "")
    )

    ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)

    # Clean up confirmed vanished entries after acknowledged delivery
    for old_sid in consumed_vanished_sids:
        known_files.pop(old_sid, None)
    if not degraded and not dirty_truncated:
        for _rk, stale_sids in vanished_sids_by_root.items():
            for stale_sid in stale_sids:
                known_files.pop(stale_sid, None)
    if len(known_files) > MAX_CHECKPOINT_ENTRIES:
        newest = sorted(
            known_files.items(),
            key=lambda kv: int((kv[1] or {}).get("mtime_ns") or 0),
            reverse=True,
        )[:MAX_CHECKPOINT_ENTRIES]
        known_files = dict(newest)
    if len(seen_skipped) > MAX_CHECKPOINT_ENTRIES:
        seen_skipped = dict(sorted(seen_skipped.items(), key=lambda kv: kv[1], reverse=True)[:MAX_CHECKPOINT_ENTRIES])

    rt.save_checkpoint(
        {
            "last_sync_ms": ckpt.get("last_sync_ms", 0) if degraded else now_ms(),
            "parser_version": PARSER_VERSION,
            "bindings": bindings,
            "inventory_cursors": cursors,
            "known_files": known_files,
            "seen_skipped": seen_skipped,
        }
    )
    rt.emit_summary(
        status="degraded" if degraded else "ok",
        ingest=ingest,
        notes=notes_msg,
        extra={
            "skipped_unchanged": skipped_unchanged,
            "skipped_empty": skipped_empty,
            "renamed": renamed_count,
            "dataless_skipped": total_dataless,
            "elapsed_s": round(time.monotonic() - t0, 2),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
