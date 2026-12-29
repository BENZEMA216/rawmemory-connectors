"""Pure-stdlib Python 3.9+ SDK for Raw Memory community connector plugins.

Single-file module vendored into each plugin's `scripts/rm_plugin_sdk.py` so every
`.rmplugin` archive runs standalone with zero third-party pip dependencies.

Design guarantees:
  - Python 3.9+ stdlib only (works with macOS system `/usr/bin/python3`)
  - Atomic JSON checkpoint writes (`tmp` + `fsync` + `os.replace`)
  - Safe config loading from `RAW_MEMORY_PLUGIN_CONFIG` with defaults
  - Respects user plugin-level privacy overrides (`RAW_MEMORY_PLUGIN_PRIVACY` /
    `config.default_privacy_override`) while keeping fail-closed `local_only`
    defaults when no explicit override is set
  - Automatic conformance fixture mode detection (`RAW_MEMORY_CONFORMANCE_FIXTURE=1`)
  - Deterministic SHA-256 helpers for stable `provenance.source_id`, `source_hash`,
    and v2 `provenance.content_hash` (3-pass update contract)
  - Pre-ingest noise filter (`is_low_signal_empty`) and v2 context hints
    (`valid_until`, `signal_hint`, `project_hint`)
  - Chunked HTTP POST to `{RAW_MEMORY_WORKBENCH_URL}/api/v2/events/batch`
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ALLOWED_PRIVACY_TIERS = frozenset({"local_only", "redacted", "shareable"})
VALID_SIGNAL_HINTS = frozenset({"high", "normal", "low"})
SF_DATALESS = 0x40000000  # macOS APFS / FileProvider cloud-evicted placeholder
MAX_CONFIG_BYTES = 1024 * 1024  # 1 MiB
MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB
MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_PAUSE_BYTES = 16384  # 16 KiB
MAX_CMD_STDOUT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_CMD_STDERR_BYTES = 1 * 1024 * 1024  # 1 MiB
REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET]"

_TEMPLATE_TOKEN_RE = re.compile(r"\{\{.*?\}\}|<%.*?%>|\[\[?\s*\]?\]", re.DOTALL)
_EMPTY_CHECKBOX_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s*(?:\[[ xX]?\]\s*)?$")
_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}\s*(.*)$")
_DIVIDER_RE = re.compile(r"^\s*(?:[-*_]\s*){3,}$")
_CJK_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")
_ASCII_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_PLACEHOLDER_WORDS = frozenset(
    {
        "todo",
        "tbd",
        "wip",
        "draft",
        "untitled",
        "template",
        "placeholder",
        "none",
        "n/a",
        "na",
        "null",
        "empty",
        "test",
        "待办",
        "草稿",
        "未命名",
        "模板",
        "空白",
        "占位",
        "无",
        "暂无",
    }
)
_PLACEHOLDER_TITLE_RE = re.compile(
    r"^(?:untitled(?:\s*\d+)?|new\s+(?:note|file|doc|draft)(?:\s*\d+)?|draft(?:\s*\d+)?|"
    r"template(?:\s*\d+)?|未命名(?:\s*\d+)?|新建笔记(?:\s*\d+)?|新建文档(?:\s*\d+)?|\d{4}-\d{2}-\d{2})$",
    re.IGNORECASE,
)

# Linear-time O(N) PEM/PGP private/secret key scanner patterns (Python 3.9+ safe, zero ReDoS).
_PEM_BEGIN_RE = re.compile(
    r"-{4,5}[ \t]*BEGIN[ \t]+(?:[A-Z0-9_-]{1,24}[ \t]+){0,6}"
    r"(?:PRIVATE|SECRET)[ \t]+KEY(?:[ \t]+BLOCK)?[ \t]*-{4,5}",
    re.IGNORECASE,
)
_PEM_ARMOR_HEADER_RE = re.compile(
    r"^(?:Proc-Type|DEK-Info|Version|Comment|MessageID|Hash|Charset|Subject|Cipher|MAC|KDF|"
    r"X-[A-Za-z0-9-]{1,24}):[ \t]*[^\r\n]{0,200}$",
    re.IGNORECASE,
)
_PEM_END_LINE_RE = re.compile(r"^-{4,5}[ \t]*END(?:\b|[ \t]).*$", re.IGNORECASE)
_PEM_END_INLINE_RE = re.compile(
    r"-{4,5}[ \t]*END(?:[ \t]+(?:[A-Z0-9_-]{1,24}[ \t]+){0,6}"
    r"(?:PRIVATE|SECRET)[ \t]+KEY(?:[ \t]+BLOCK)?[ \t]*-{4,5}|[^\r\n\"'\\}\]),;`<>]{0,80})",
    re.IGNORECASE,
)
_PEM_B64_TOKEN_RE = re.compile(
    r"^(?:=[A-Za-z0-9+/]{4}|[A-Za-z0-9+/=_-]{2,}={1,2}|"
    r"(?=[a-z_-]{0,128}[A-Z0-9+/])[A-Za-z0-9+/=_-]{4,}|[A-Za-z0-9+/=_-]{24,})$"
)
_PEM_INLINE_STOP = frozenset(" \t\r\n\"'\\}]),;`<>")

# High-confidence inline secret detectors (most-specific first; Python 3.9+ safe, O(N) bounded).
# Tuple format: (tag, compiled_regex, value_group_index)
_INLINE_SECRET_RULES: Tuple[Tuple[str, re.Pattern, int], ...] = (
    (
        "anthropic_key",
        re.compile(r"(?<![A-Za-z0-9_])(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "openai_key",
        re.compile(r"(?<![A-Za-z0-9_])(sk-(?:proj-|svcacct-|admin-|live-|test-)?(?!ant-)[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "stripe_key",
        re.compile(r"(?<![A-Za-z0-9_])((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "github_pat",
        re.compile(r"(?<![A-Za-z0-9_])(github_pat_[A-Za-z0-9_]{30,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "github_token",
        re.compile(r"(?<![A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "gitlab_token",
        re.compile(r"(?<![A-Za-z0-9_])(gl(?:pat|ptt|rt|oas|imt|ft|cbt)-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "slack_token",
        re.compile(r"(?<![A-Za-z0-9_])(xox[baprs]-[0-9A-Za-z-]{10,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "aws_key",
        re.compile(r"(?<![A-Za-z0-9_])((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "google_api_key",
        re.compile(r"(?<![A-Za-z0-9_])(AIza[0-9A-Za-z_-]{30,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "linear_api_key",
        re.compile(r"(?<![A-Za-z0-9_])(lin_api_[A-Za-z0-9]{24,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "supabase_key",
        re.compile(r"(?<![A-Za-z0-9_])((?:sbp_[A-Za-z0-9_-]{24,}|sb_secret_[A-Za-z0-9_-]{20,}))(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "groq_key",
        re.compile(r"(?<![A-Za-z0-9_])(gsk_[A-Za-z0-9]{24,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "huggingface_token",
        re.compile(r"(?<![A-Za-z0-9_])(hf_[A-Za-z0-9]{24,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "perplexity_key",
        re.compile(r"(?<![A-Za-z0-9_])(pplx-[A-Za-z0-9]{24,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "xai_key",
        re.compile(r"(?<![A-Za-z0-9_])(xai-[A-Za-z0-9]{24,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "bearer_jwt",
        re.compile(r"(?<![A-Za-z0-9_])(eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})(?![A-Za-z0-9_-])"),
        1,
    ),
    (
        "bearer_auth",
        re.compile(
            r"((?<![A-Za-z0-9_-])(?:proxy[-_])?authorization[*_`~\"']{0,4}[ \t]{0,8}[:=：][ \t]{0,8}"
            r"(?:[*_`~\"']{1,4}[ \t]{0,4})?bearer[ \t]{1,8}[*_`~\"']{0,4})"
            r"((?=[-_=/+.]{0,64}[A-Za-z0-9])[A-Za-z0-9+/=_.-]{16,})(?![A-Za-z0-9+/=_.-])",
            re.IGNORECASE,
        ),
        2,
    ),
    (
        "bearer_auth",
        re.compile(
            r"((?<![A-Za-z0-9_-])Bearer[ \t]{1,8}[*_`~\"']{0,4})"
            r"((?=[A-Za-z0-9._+/=-]{0,128}[0-9])(?=[A-Za-z0-9._+/=-]{0,128}[A-Za-z])[A-Za-z0-9._+/=-]{20,})"
            r"(?![A-Za-z0-9._+/=-])"
        ),
        2,
    ),
    (
        "basic_auth",
        re.compile(
            r"((?<![A-Za-z0-9_-])(?:proxy[-_])?authorization[*_`~\"']{0,4}[ \t]{0,8}[:=：][ \t]{0,8}"
            r"(?:[*_`~\"']{1,4}[ \t]{0,4})?basic[ \t]{1,8}[*_`~\"']{0,4})"
            r"((?!(?-i:[a-z]+)(?![A-Za-z0-9+/=]))[A-Za-z0-9+/=]{12,})(?![A-Za-z0-9+/=])",
            re.IGNORECASE,
        ),
        2,
    ),
    (
        "basic_auth",
        re.compile(r"(https?://[^/\s:@\[\]]{1,64}:)([^/\s@\[\]]{6,128})(?=@[A-Za-z0-9.-]+)", re.IGNORECASE),
        2,
    ),
    (
        "secret_assignment",
        re.compile(
            r"((?:\b|(?<=_))(?:api[_-]?key|api[_-]?secret|api[_-]?token|"
            r"(?:aws[_-]?)?(?:client[_-]?)?secret(?:[_-]?(?:access[_-]?)?key)?|"
            r"(?:access|refresh|auth|bearer|id|private|webhook|signing)[_-]?(?:token|secret|key))"
            r"[*_`~\"']{0,4}[ \t]{0,8}[:=：][ \t]{0,8}(?:[*_`~\"']{1,4}[ \t]{0,4})?)"
            r"((?!https?://)(?!(?-i:[a-z]+(?:_[a-z]+)*)(?![A-Za-z0-9+/=_-]))"
            r"(?!(?-i:[A-Z]+(?:_[A-Z]+)+)(?![A-Za-z0-9+/=_-]))"
            r"(?=[-_=/+]{0,64}[A-Za-z0-9])[A-Za-z0-9+/=_-]{16,})(?![A-Za-z0-9+/=_-])",
            re.IGNORECASE,
        ),
        2,
    ),
    (
        "password_assignment",
        re.compile(
            r"((?:\b|(?<=_))pass(?:word|wd)[*_`~\"']{0,4}[ \t]{0,8}[:=：][ \t]{0,8}(?:[*_`~\"']{1,4}[ \t]{0,4})?)"
            r"((?=[0-9!@#$%^&*+=._-]{0,128}[A-Za-z])(?=[A-Za-z!@#$%^&*+=._-]{0,128}[0-9])"
            r"[A-Za-z0-9!@#$%^&*+=._-]{10,})(?![A-Za-z0-9!@#$%^&*+=._-])",
            re.IGNORECASE,
        ),
        2,
    ),
)


def _extract_cf_chars(text: str) -> List[str]:
    """Return unique Unicode Format (`Cf`) characters in `text` (O(1) fast path on ASCII)."""
    if not text or text.isascii():
        return []
    return [ch for ch in set(text) if ord(ch) >= 0x80 and unicodedata.category(ch) == "Cf"]


def _strip_pem_line_prefix(raw_line: str) -> str:
    i = 0
    n = len(raw_line)
    while i < n and raw_line[i] in " \t>":
        i += 1
    j = n
    while j > i and raw_line[j - 1] in " \t":
        j -= 1
    return raw_line[i:j]


def _is_pem_b64_token(tok: str) -> bool:
    if not tok:
        return False
    if tok.endswith("..."):
        tok = tok[:-3]
    elif tok.endswith("\u2026"):
        tok = tok[:-1]
    return bool(tok and _PEM_B64_TOKEN_RE.match(tok))


def _find_pem_spans(text: str) -> List[Tuple[int, int]]:
    """Find full and truncated PEM/PGP private/secret key spans in strict O(N) time."""
    if not text or "----" not in text:
        return []
    spans: List[Tuple[int, int]] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _PEM_BEGIN_RE.search(text, pos)
        if not m:
            break
        start = m.start()
        cur = m.end()
        end = cur
        found_end = False

        # 1. Optional inline base64 tokens and/or inline END marker on the same line
        scan = cur
        while scan < n:
            ws = scan
            while ws < n and text[ws] in " \t":
                ws += 1
            if ws >= n or text[ws] in "\r\n":
                break
            em = _PEM_END_INLINE_RE.match(text, ws)
            if em:
                end = em.end()
                scan = end
                found_end = True
                break
            if text.startswith("\\n", ws) or text.startswith("\\r\\n", ws):
                break
            tok_end = ws
            while tok_end < n and text[tok_end] not in _PEM_INLINE_STOP:
                if text[tok_end] == "-" and text.startswith("----", tok_end):
                    break
                tok_end += 1
            if tok_end == ws:
                break
            if _is_pem_b64_token(text[ws:tok_end]):
                end = tok_end
                scan = tok_end
                continue
            break

        # 2. Multi-line or JSON/env escaped-newline continuation
        if not found_end:
            ws_end = end
            while ws_end < n and text[ws_end] in " \t":
                ws_end += 1
            if ws_end < n and text[ws_end] in "\r\n":
                line_scan = ws_end
                saw_body = end > cur
                pending_blanks = 0
                while line_scan < n:
                    if text.startswith("\r\n", line_scan):
                        nl_end = line_scan + 2
                    elif text[line_scan] in "\r\n":
                        nl_end = line_scan + 1
                    else:
                        break
                    next_lf = text.find("\n", nl_end)
                    next_cr = text.find("\r", nl_end)
                    if next_lf == -1:
                        line_end = next_cr if next_cr != -1 else n
                    elif next_cr == -1:
                        line_end = next_lf
                    else:
                        line_end = next_cr if next_cr < next_lf else next_lf
                    stripped = _strip_pem_line_prefix(text[nl_end:line_end])
                    if not stripped:
                        if pending_blanks < 2:
                            pending_blanks += 1
                            line_scan = line_end
                            continue
                        break
                    if _PEM_END_LINE_RE.match(stripped):
                        end = line_end
                        break
                    if not saw_body and _PEM_ARMOR_HEADER_RE.match(stripped):
                        pending_blanks = 0
                        end = line_end
                        line_scan = line_end
                        continue
                    if (pending_blanks == 0 or not saw_body) and _is_pem_b64_token(stripped):
                        saw_body = True
                        pending_blanks = 0
                        end = line_end
                        line_scan = line_end
                        continue
                    break
            elif text.startswith("\\n", ws_end) or text.startswith("\\r\\n", ws_end):
                esc_scan = ws_end
                saw_body = end > cur
                pending_blanks = 0
                while esc_scan < n:
                    if text.startswith("\\r\\n", esc_scan):
                        seg_start = esc_scan + 4
                    elif text.startswith("\\n", esc_scan):
                        seg_start = esc_scan + 2
                    else:
                        break
                    seg_end = seg_start
                    while seg_end < n and text[seg_end] not in "\r\n\"'\\}]":
                        seg_end += 1
                    seg_raw = text[seg_start:seg_end]
                    stripped = _strip_pem_line_prefix(seg_raw)
                    if not stripped:
                        if pending_blanks < 2:
                            pending_blanks += 1
                            esc_scan = seg_end
                            continue
                        break
                    if _PEM_END_LINE_RE.match(stripped):
                        end = seg_end
                        break
                    if not saw_body and _PEM_ARMOR_HEADER_RE.match(stripped):
                        pending_blanks = 0
                        end = seg_end
                        esc_scan = seg_end
                        continue
                    if (pending_blanks == 0 or not saw_body) and _is_pem_b64_token(stripped):
                        saw_body = True
                        pending_blanks = 0
                        end = seg_end
                        esc_scan = seg_end
                        continue
                    break

        spans.append((start, end))
        pos = max(end, cur)
    return spans


def _replace_spans(text: str, spans: Sequence[Tuple[int, int]], repl: str) -> str:
    parts: List[str] = []
    prev = 0
    for s, e in spans:
        if e <= s or s < prev:
            continue
        if s > prev:
            parts.append(text[prev:s])
        parts.append(repl)
        prev = e
    if prev < len(text):
        parts.append(text[prev:])
    return "".join(parts)


def redact_inline_secrets(text: str) -> Tuple[str, List[str]]:
    """Redact inline secrets and PEM/PGP private key blocks in linear O(N) time.

    Returns `(redacted_text, matched_tags)` while preserving surrounding safe text.
    Unicode Format (`Cf`) characters inserted inside secrets cannot bypass redaction,
    while unrelated `Cf` characters (such as ZWJ emoji sequences) stay intact.
    """
    if not text:
        return text, []

    matched: List[str] = []

    def _record_tag(tag: str) -> None:
        if tag not in matched:
            matched.append(tag)

    cf_chars = _extract_cf_chars(text)
    if not cf_chars:
        out = text
        pem_spans = _find_pem_spans(out)
        if pem_spans:
            out = _replace_spans(out, pem_spans, REDACTED_SECRET_PLACEHOLDER)
            _record_tag("private_key")
        for tag, pattern, group_idx in _INLINE_SECRET_RULES:
            spans = [(m.start(group_idx), m.end(group_idx)) for m in pattern.finditer(out)]
            if spans:
                out = _replace_spans(out, spans, REDACTED_SECRET_PLACEHOLDER)
                _record_tag(tag)
        return out, matched

    cf_set = set(cf_chars)
    cur_text = text
    cur_stripped = text.translate(str.maketrans("", "", "".join(cf_chars)))
    orig_indices: Optional[List[int]] = None

    def _apply_stripped_spans(tag: str, spans: Sequence[Tuple[int, int]]) -> None:
        nonlocal cur_text, cur_stripped, orig_indices
        if not spans:
            return
        _record_tag(tag)
        if orig_indices is None and len(cur_stripped) == len(cur_text):
            cur_text = _replace_spans(cur_text, spans, REDACTED_SECRET_PLACEHOLDER)
            cur_stripped = cur_text
            return
        if orig_indices is None:
            orig_indices = [i for i, ch in enumerate(cur_text) if ch not in cf_set]

        repl = REDACTED_SECRET_PLACEHOLDER
        repl_len = len(repl)
        new_text_parts: List[str] = []
        new_stripped_parts: List[str] = []
        new_orig_indices: List[int] = []
        prev_o = 0
        prev_s = 0
        new_text_pos = 0

        for s_start, s_end in spans:
            if s_end <= s_start or s_start < prev_s:
                continue
            o_start = orig_indices[s_start]
            o_end = orig_indices[s_end - 1] + 1
            if o_start > prev_o:
                new_text_parts.append(cur_text[prev_o:o_start])
            if s_start > prev_s:
                new_stripped_parts.append(cur_stripped[prev_s:s_start])
                shift = new_text_pos - prev_o
                new_orig_indices.extend(idx + shift for idx in orig_indices[prev_s:s_start])
            new_text_pos += o_start - prev_o

            new_text_parts.append(repl)
            new_stripped_parts.append(repl)
            new_orig_indices.extend(range(new_text_pos, new_text_pos + repl_len))
            new_text_pos += repl_len

            prev_o = o_end
            prev_s = s_end

        if prev_o < len(cur_text):
            new_text_parts.append(cur_text[prev_o:])
        if prev_s < len(cur_stripped):
            new_stripped_parts.append(cur_stripped[prev_s:])
            shift = new_text_pos - prev_o
            new_orig_indices.extend(idx + shift for idx in orig_indices[prev_s:])

        cur_text = "".join(new_text_parts)
        cur_stripped = "".join(new_stripped_parts)
        orig_indices = new_orig_indices

    pem_spans = _find_pem_spans(cur_stripped)
    if pem_spans:
        _apply_stripped_spans("private_key", pem_spans)

    for tag, pattern, group_idx in _INLINE_SECRET_RULES:
        spans = [(m.start(group_idx), m.end(group_idx)) for m in pattern.finditer(cur_stripped)]
        if spans:
            _apply_stripped_spans(tag, spans)

    return cur_text, matched


def _redact_nested_value(value: Any, _depth: int = 0) -> Tuple[Any, bool]:
    """Recursively redact secrets inside strings, lists, tuples, and dicts without mutating input."""
    if _depth > 24:
        return value, False
    if isinstance(value, str):
        cleaned, tags = redact_inline_secrets(value)
        return cleaned, bool(tags)
    if isinstance(value, list):
        found_any = False
        cleaned_list: List[Any] = []
        for item in value:
            c_item, found = _redact_nested_value(item, _depth + 1)
            found_any = found_any or found
            cleaned_list.append(c_item)
        return cleaned_list, found_any
    if isinstance(value, tuple):
        found_any = False
        cleaned_items: List[Any] = []
        for item in value:
            c_item, found = _redact_nested_value(item, _depth + 1)
            found_any = found_any or found
            cleaned_items.append(c_item)
        return tuple(cleaned_items), found_any
    if isinstance(value, dict):
        found_any = False
        cleaned_dict: Dict[str, Any] = {}
        for k, v in value.items():
            c_v, found = _redact_nested_value(v, _depth + 1)
            found_any = found_any or found
            cleaned_dict[k] = c_v
        return cleaned_dict, found_any
    return value, False


def compute_content_hash(
    title: str,
    body_text: str,
    t_start: Optional[int] = None,
    t_end: Optional[int] = None,
    extra: Optional[Any] = None,
) -> str:
    """Compute a deterministic 16-hex-char SHA-256 content fingerprint for v2 updates."""
    payload: Dict[str, Any] = {
        "title": (title or "").strip(),
        "body": (body_text or "").strip(),
        "t_start": int(t_start) if t_start is not None else None,
        "t_end": int(t_end) if t_end is not None else None,
    }
    if extra is not None:
        payload["extra"] = extra
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _effective_signal_weight(text: str) -> int:
    cjk = len(_CJK_CHAR_RE.findall(text))
    alnum = len(_ASCII_ALNUM_RE.findall(text))
    return cjk * 2 + alnum


def is_low_signal_empty(title: str, body_text: str) -> bool:
    """Return True when a note/file is blank, placeholder-only, or an unfilled template."""
    clean_title = (title or "").strip()
    clean_body = (body_text or "").strip()
    if not clean_title and not clean_body:
        return True

    stripped_body = _TEMPLATE_TOKEN_RE.sub(" ", clean_body)
    if not stripped_body.strip():
        return True

    norm_title = re.sub(r"\s+", " ", clean_title).strip().lower()
    content_lines: List[str] = []
    for raw_line in stripped_body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _DIVIDER_RE.match(line) or _EMPTY_CHECKBOX_RE.match(line):
            continue
        if _HEADING_LINE_RE.match(line):
            continue
        cleaned_line = re.sub(
            r"^(?:>+\s*|[-*+]\s+(?:\[[ xX]?\]\s*)?|\d+\.\s+)",
            "",
            line,
        ).strip()
        if not cleaned_line:
            continue
        low_line = re.sub(r"\s+", " ", cleaned_line).lower().strip(" .,:;!?-_`~*")
        if not low_line or low_line in _PLACEHOLDER_WORDS:
            continue
        if norm_title and low_line == norm_title:
            continue
        content_lines.append(cleaned_line)

    if not content_lines:
        return True

    combined = " ".join(content_lines)
    weight = _effective_signal_weight(combined)
    if weight < 6:
        return True
    if _PLACEHOLDER_TITLE_RE.match(clean_title) and weight < 12:
        return True
    return False


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _loopback_endpoint(base: str) -> str:
    try:
        parts = urllib.parse.urlsplit(base)
        if (parts.scheme in ("http", "https") and parts.hostname in ("127.0.0.1", "::1", "localhost")
                and parts.path in ("", "/") and parts.port != 0 and not parts.query and not parts.fragment
                and parts.username is None and parts.password is None):
            return base.rstrip("/") + "/api/v2/events/batch"
    except ValueError:
        pass
    raise RuntimeError("Connector output requires a loopback Workbench URL")


def is_cloud_dataless(st: os.stat_result) -> bool:
    """Detect macOS iCloud / FileProvider evicted placeholder files whose read blocks."""
    if getattr(st, "st_flags", 0) & SF_DATALESS:
        return True
    if st.st_size > 0 and getattr(st, "st_blocks", 1) == 0:
        return True
    return False


def _paused(path: Path) -> bool:
    try:
        raw = _read_regular(path, max_bytes=MAX_PAUSE_BYTES)
        if raw is None:
            return False
        state = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError, RuntimeError):
        return True
    if not isinstance(state, dict) or type(state.get("paused", False)) is not bool:
        return True
    for key in ("paused_until_ms", "until_ms"):
        if state.get(key) is not None and type(state[key]) is not int:
            return True
    if (state.get("paused_until_ms") or 0) > now_ms():
        return True
    return bool(state.get("paused") and (state.get("until_ms") is None or state["until_ms"] > now_ms()))


def _read_regular(path: Path, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Optional[bytes]:
    """Missing is distinct from unsafe, oversized, or unreadable configuration."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError("Not a regular connector state file")
            if is_cloud_dataless(st):
                raise RuntimeError("Connector state file is cloud-evicted")
            if st.st_size > max_bytes:
                raise RuntimeError("Connector state file exceeds size limit")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise RuntimeError("Connector state file exceeds size limit")
            return data
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise RuntimeError("Cannot read connector state") from None


def backup_invalid(path: Path, *, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Optional[str]:
    """Preserve evidence once per version, without replacing the fail-closed original."""
    try:
        data = _read_regular(path, max_bytes=max_bytes)
        if data is None:
            return None
        copy = path.with_name(f"{path.name}.corrupt-{path.stat().st_mtime_ns}")
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            copy.unlink()
            raise
        return copy.name
    except (OSError, RuntimeError):
        return None


def read_state(path: Path, *, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Dict[str, Any]:
    data = _read_regular(path, max_bytes=max_bytes)
    if data is None:
        return {}
    try:
        raw = json.loads(data.decode("utf-8"))
        if isinstance(raw, dict):
            return raw
    except (ValueError, RecursionError):
        pass
    backup_invalid(path, max_bytes=max_bytes)
    raise RuntimeError("Invalid connector state")


def fully_acknowledged(receipt: Any, count: int) -> bool:
    """Only a complete, consistent Hub acknowledgement can move a checkpoint."""
    if not isinstance(receipt, dict) or type(count) is not int or count < 0:
        return False
    if receipt.get("ok", True) is not True or receipt.get("error") or receipt.get("errors"):
        return False
    if receipt.get("status", "ok") not in ("ok", "success"):
        return False
    if any(receipt.get(key) for key in ("failed", "rejected", "dropped", "spooled")):
        return False
    for key in ("submitted", "accepted"):
        if key in receipt and (type(receipt[key]) is not int or receipt[key] != count):
            return False
    amounts = [receipt.get(key, 0) for key in ("created", "updated", "existing", "deleted_skipped")]
    return all(type(n) is int and n >= 0 for n in amounts) and sum(amounts) == count


_RECEIPT_ACK = ("submitted", "created", "updated", "existing", "deleted_skipped")
_RECEIPT_COUNTS = (
    "discovered", "read", "parsed", "filtered", "pending", "failed", "excluded", "unavailable", "truncated",
)
_RECEIPT_LIMITS = (
    "source_cap", "cloud_placeholder", "pagination", "unreadable", "time_budget", "partial", "content_truncated",
)


def _capture_receipt(status, ingest, scope, counts, limits):
    """Summarize one acknowledged sync, never certify a population or echo upstream data."""
    if (status not in ("ok", "degraded") or scope not in ("incremental", "sample", "snapshot")
            or not isinstance(ingest, dict) or not all(k in ingest for k in _RECEIPT_ACK)
            or not fully_acknowledged(ingest, ingest["submitted"])):
        return None
    result = {"schema": "capture-receipt-v1", "scope": scope, **{k: ingest[k] for k in _RECEIPT_ACK}}
    for name in _RECEIPT_COUNTS:
        if name in counts:
            if type(counts[name]) is not int or counts[name] < 0:
                return None
            result[name] = counts[name]
    stages = [result[k] for k in ("discovered", "read", "parsed") if k in result]
    if stages != sorted(stages, reverse=True):
        return None
    if status == "degraded":
        limits.append("partial")
    if result.get("truncated"):
        limits.append("content_truncated")
    if any(v not in _RECEIPT_LIMITS for v in limits):
        return None
    if limits:
        result["limits"] = [v for v in _RECEIPT_LIMITS if v in limits]
    return result


def build_capture_reference(
    *, source: str, connector: str, since_ms: int, through_ms: int, snapshot_ms: int,
    total: int, items: Iterable[Dict[str, Any]], complete: bool = False,
) -> Dict[str, Any]:
    """Build a local capture-reference-v1 from an independent, authorized source inventory.

    Supply the same native identity used by provenance.source_id and exact selected fields.
    Never derive this inventory from submitted events or an index. Keep it out of sync output.
    The caller alone can attest to an exhaustive enumeration of the closed time interval.
    """
    def valid_name(value, limit):
        return isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value

    if (not valid_name(source, 100) or source.partition(".")[0] == "vault"
            or not re.fullmatch(r"[a-z][a-z0-9_-]*(?:[.][a-z][a-z0-9_-]*)*", source)
            or not valid_name(connector, 256) or type(complete) is not bool
            or any(type(n) is not int for n in (since_ms, through_ms, snapshot_ms, total))
            or not 0 < since_ms <= through_ms <= snapshot_ms <= now_ms()
            or through_ms - since_ms > 90 * 86400000 or not 0 <= total < 2**63):
        raise ValueError("Invalid capture reference scope")
    entries = []
    keys = set()
    for row in items:
        if (len(entries) >= 100000 or not isinstance(row, dict)
                or not isinstance(row.get("source_id"), str) or not row["source_id"].strip()):
            raise ValueError("Invalid capture reference identity or size")
        identity = json.dumps([source, connector, row["source_id"]], ensure_ascii=False, separators=(",", ":"))
        key = hashlib.sha256(identity.encode()).hexdigest()
        if key in keys:
            raise ValueError("Duplicate capture reference identity")
        keys.add(key)
        state = row.get("state", "expected")
        entry = {"key": key, "state": state}
        if state in ("excluded", "withdrawn", "expired"):
            if set(row) != {"source_id", "state"}:
                raise ValueError("Restricted reference cannot carry fields")
        elif state == "expected":
            fields = {"body", "title", "window_title"}.intersection(row)
            if (not fields or (source == "window") != ("window_title" in fields)
                    or type(row.get("t_start")) is not int or not since_ms <= row["t_start"] <= through_ms
                    or not valid_name(row.get("kind"), 100)
                    or (row["kind"] in ("page_read", "chat_turn", "copy", "transcript_segment", "message")
                        and "body" not in fields)
                    or ("version" in row and not valid_name(row["version"], 256))
                    or set(row) - fields - {"source_id", "state", "t_start", "kind", "version"}):
                raise ValueError("Invalid expected reference fields")
            entry.update({k: row[k] for k in ("kind", "t_start", "version") if k in row})
            for field in sorted(fields):
                if not isinstance(row[field], str) or not row[field].strip():
                    raise ValueError("Empty capture reference field")
                entry[field + "_sha256"] = hashlib.sha256(row[field].encode()).hexdigest()
        else:
            raise ValueError("Invalid capture reference state")
        entries.append(entry)
    if len(entries) > total or (complete and len(entries) != total):
        raise ValueError("Inconsistent capture reference total")
    doc = {
        "schema": "capture-reference-v1", "source": source, "connector": connector,
        "since_ms": since_ms, "through_ms": through_ms, "snapshot_ms": snapshot_ms,
        "complete": complete, "total": total, "items": entries,
    }
    if len(json.dumps(doc, ensure_ascii=False).encode()) > 32 * 1024 * 1024:
        raise ValueError("Capture reference exceeds the local audit limit")
    return doc


_BATCH_TARGET_BYTES = 2 * 1024 * 1024
_MAX_POST_BYTES = 16 * 1024 * 1024


def _delivery_batches(events, chunk_size):
    """Keep a single native event intact. Count wire bytes including JSON escapes."""
    prefix, suffix = b'{"events": [', b']}'
    parts, batch = [], []
    envelope = len(prefix) + len(suffix)
    size = envelope
    for event in events:
        part = json.dumps(event, ensure_ascii=False).encode("utf-8")
        if len(part) + envelope > _MAX_POST_BYTES:
            raise RuntimeError("Event exceeds the loopback request limit")
        if batch and (len(batch) >= chunk_size or size + 2 + len(part) > _BATCH_TARGET_BYTES):
            yield batch, prefix + b", ".join(parts) + suffix
            parts, batch, size = [], [], envelope
        size += len(part) + (2 if parts else 0)
        parts.append(part)
        batch.append(event)
    if batch:
        yield batch, prefix + b", ".join(parts) + suffix


class PluginRuntime:
    """Execution context resolved from Raw Memory plugin environment variables."""

    def __init__(self, plugin_id: str, source_namespace: str, default_privacy: str) -> None:
        self.plugin_id = plugin_id
        self.source_namespace = source_namespace
        self.default_privacy = default_privacy
        self.workbench_url = os.environ.get("RAW_MEMORY_WORKBENCH_URL", "http://127.0.0.1:8765").rstrip("/")
        self.data_dir = Path(
            os.environ.get("RAW_MEMORY_DATA_DIR") or (Path.home() / ".local" / "share" / "context-hub-v2")
        ).expanduser()
        self.plugin_dir = Path(
            os.environ.get("RAW_MEMORY_PLUGIN_DIR") or Path(__file__).resolve().parent.parent
        ).expanduser()
        self.config_path = Path(
            os.environ.get("RAW_MEMORY_PLUGIN_CONFIG")
            or (self.data_dir / "plugins" / plugin_id / "config.json")
        ).expanduser()
        configured_state = os.environ.get("RAW_MEMORY_PLUGIN_STATE_DIR")
        self.state_dir = Path(configured_state).expanduser() if configured_state else self.data_dir / "plugins" / plugin_id
        self.checkpoint_path = self.state_dir / "checkpoint.json"
        self._undated: Dict[str, int] = {}
        # Correlation only. Consume it before launching any provider subprocess.
        run = os.environ.pop("RAW_MEMORY_CAPTURE_RUN", "")
        self._capture_run = run if re.fullmatch(r"[0-9a-f]{32}", run) else ""
        self._capture_paginated = False
        self._capture_truncated = 0
        self.is_fixture_mode = os.environ.get("RAW_MEMORY_CONFORMANCE_FIXTURE", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        raw_fixture = os.environ.get("RAW_MEMORY_FIXTURE_DIR", "").strip()
        self.fixture_dir = Path(raw_fixture).expanduser() if raw_fixture else (self.plugin_dir / "fixtures")
        self.privacy_override: Optional[str] = self._resolve_privacy_override()
        self.max_body_chars = 120000
        self.rate_cap = 10000
        manifest_path = self.plugin_dir / "manifest.json"
        raw_manifest = _read_regular(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
        if raw_manifest is not None:
            manifest = json.loads(raw_manifest.decode("utf-8"))
            if isinstance(manifest, dict) and manifest.get("id") == plugin_id and manifest.get("schema_version") == 2:
                self.max_body_chars = int(manifest.get("max_body_chars", 32768))
                self.rate_cap = int(manifest.get("rate_cap_per_sync", 500))
                if not (512 <= self.max_body_chars <= 2 * 1024 * 1024 and 10 <= self.rate_cap <= 10000):
                    raise RuntimeError("Invalid context contract limits")
        self.ensure_active()

    def ensure_active(self) -> None:
        if _paused(self.data_dir / "privacy_pause.json"):
            raise RuntimeError("Capture paused")

    def _resolve_privacy_override(self, cfg: Optional[Dict[str, Any]] = None) -> Optional[str]:
        """Resolve explicit user privacy override from Workbench env or plugin config."""
        env_val = os.environ.get("RAW_MEMORY_PLUGIN_PRIVACY", "").strip().lower()
        if env_val:
            return env_val if env_val in ALLOWED_PRIVACY_TIERS else "local_only"
        if cfg is None:
            try:
                cfg = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
            except RuntimeError:
                return "local_only"
        cfg_val = str(cfg.get("default_privacy_override") or "").strip().lower()
        if cfg_val:
            return cfg_val if cfg_val in ALLOWED_PRIVACY_TIERS else "local_only"
        return None

    @property
    def effective_privacy(self) -> str:
        """Return effective privacy tier honoring explicit user override or fail-closed default."""
        if self.privacy_override in ALLOWED_PRIVACY_TIERS:
            return self.privacy_override
        if self.default_privacy in ALLOWED_PRIVACY_TIERS:
            return self.default_privacy
        return "local_only"

    def load_config(self, defaults: Dict[str, Any]) -> Dict[str, Any]:
        """Load user plugin config merged on top of safe defaults."""
        merged = dict(defaults)
        raw = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
        merged.update({k: v for k, v in raw.items() if v is not None})
        self.privacy_override = self._resolve_privacy_override(merged)
        return merged

    def load_checkpoint(self) -> Dict[str, Any]:
        """Only an absent checkpoint starts a new sync."""
        raw = read_state(self.checkpoint_path, max_bytes=MAX_CHECKPOINT_BYTES)
        if "undated" in raw:
            values = raw["undated"]
            if not isinstance(values, dict) or any(type(v) is not int or v <= 0 for v in values.values()):
                backup_invalid(self.checkpoint_path)
                raise RuntimeError("Invalid undated connector state")
            self._undated = dict(values)
        return raw

    def save_checkpoint(self, data: Dict[str, Any]) -> None:
        """Persist checkpoint atomically via tmp file + fsync + os.replace."""
        if self._undated:
            data = dict(data, undated=dict(sorted(self._undated.items(), key=lambda p: -p[1])[:10000]))
        atomic_write_json(self.checkpoint_path, data)

    def first_seen_ms(self, source_id: str, now: int) -> int:
        """Stable fallback for sources with no date. Persist only a digest after acknowledgement."""
        return self._undated.setdefault(sha256_text(source_id), now)

    def bounded_page(
        self, events: List[Dict[str, Any]], checkpoint: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Rotate a full-snapshot feed under the manifest cap. Never store titles.

        The cursor and any state derived from this page must be committed only
        after post_events succeeds. Unlike slicing at the head, this also works
        for reordered snapshots and for removals between polls.
        """
        if len(events) <= self.rate_cap:
            return events, ""

        self._capture_paginated = True

        def order(ev: Dict[str, Any]) -> str:
            ctx = ev.get("context") or {}
            state = str(ctx.get("status") or ctx.get("state") or "").casefold()
            priority = "0" if state in {"closed", "cancelled", "canceled", "declined", "completed"} else "1"
            return priority + sha256_text(ev["provenance"]["source_id"])

        after = checkpoint.get("page_after")
        if not isinstance(after, str) or not re.fullmatch(r"[01][0-9a-f]{64}", after):
            after = ""
        ordered = sorted(((order(e), e) for e in events), key=lambda pair: pair[0])
        pos = next((i for i, pair in enumerate(ordered) if pair[0] > after), 0)
        chosen = (ordered[pos:] + ordered[:pos])[:self.rate_cap]
        keep = {key[1:] for key, _ in chosen}
        prior = checkpoint.get("undated") or {}
        self._undated = {k: v for k, v in self._undated.items() if k in prior or k in keep}
        return [ev for _, ev in chosen], chosen[-1][0]

    def make_event(
        self,
        *,
        kind: str,
        t_start: int,
        source_id: str,
        title: str,
        text: str,
        t_end: Optional[int] = None,
        actor: str = "owner",
        project: Optional[str] = None,
        project_hint: Optional[str] = None,
        tags: Optional[List[str]] = None,
        extra_content: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        anchors: Optional[List[str]] = None,
        locator: Optional[str] = None,
        privacy_tier: Optional[str] = None,
        pii_tags: Optional[List[str]] = None,
        valid_until: Optional[int] = None,
        signal_hint: Optional[str] = None,
        content_hash: Optional[str] = None,
        content_hash_extra: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Construct a schema-valid RawEventIn v2 payload bound to this plugin's namespace."""
        user_override = self.privacy_override
        if user_override in ALLOWED_PRIVACY_TIERS:
            tier = user_override
        else:
            tier = str(privacy_tier or self.default_privacy or "local_only").strip().lower()
            # Fail-closed guard: local_only plugins never upgrade privacy automatically without explicit user override
            if self.default_privacy == "local_only" and tier != "local_only":
                tier = "local_only"
            if tier not in ALLOWED_PRIVACY_TIERS:
                tier = "local_only"

        secret_redacted = False

        raw_title = (title or "").strip()
        redacted_title, title_tags = redact_inline_secrets(raw_title)
        if title_tags:
            secret_redacted = True
        clean_title = redacted_title[:240]

        raw_text = (text or "").strip()
        redacted_text, text_tags = redact_inline_secrets(raw_text)
        if text_tags:
            secret_redacted = True
        clean_text = redacted_text
        if len(clean_text) > self.max_body_chars:
            self._capture_truncated += 1
            suffix = "\n...[truncated]"
            clean_text = clean_text[:self.max_body_chars - len(suffix)] + suffix

        t_start_int = int(t_start)
        t_end_int: Optional[int] = int(t_end) if (t_end is not None and int(t_end) >= t_start_int) else None

        content: Dict[str, Any] = {
            "title": clean_title,
            "text": clean_text,
        }
        if tags:
            clean_tags: List[str] = []
            for t in tags:
                ts = str(t).strip()
                if not ts:
                    continue
                red_t, t_hits = redact_inline_secrets(ts)
                if t_hits:
                    secret_redacted = True
                if red_t:
                    clean_tags.append(red_t)
            if clean_tags:
                content["tags"] = sorted(set(clean_tags))[:50]
        if extra_content:
            red_extra, extra_hit = _redact_nested_value(extra_content)
            if extra_hit:
                secret_redacted = True
            for k, v in red_extra.items():
                if v is not None:
                    content[k] = v

        red_hash_extra = content_hash_extra
        if content_hash_extra is not None:
            red_hash_extra, hash_extra_hit = _redact_nested_value(content_hash_extra)
            if hash_extra_hit:
                secret_redacted = True

        source_hash = sha256_text(f"{kind}|{clean_title}|{clean_text[:4096]}")
        computed_content_hash = (
            str(content_hash).strip().lower()
            if content_hash and str(content_hash).strip()
            else compute_content_hash(
                clean_title,
                clean_text,
                t_start_int,
                t_end_int,
                extra=red_hash_extra,
            )
        )
        provenance: Dict[str, Any] = {
            "connector": self.plugin_id,
            "source_id": str(source_id)[:512],
            "source_hash": source_hash,
            "content_hash": computed_content_hash,
        }
        if locator:
            red_loc, loc_hits = redact_inline_secrets(str(locator))
            if loc_hits:
                secret_redacted = True
            provenance["locator"] = red_loc[:1024]

        ev_context: Dict[str, Any]
        if context:
            red_ctx, ctx_hit = _redact_nested_value(dict(context))
            if ctx_hit:
                secret_redacted = True
            ev_context = red_ctx
        else:
            ev_context = {}

        norm_signal: Optional[str] = None
        if signal_hint is not None and str(signal_hint).strip():
            norm_signal = str(signal_hint).strip().lower()
            if norm_signal not in VALID_SIGNAL_HINTS:
                raise ValueError(f"signal_hint must be one of {sorted(VALID_SIGNAL_HINTS)}, got {signal_hint!r}")
            ev_context["signal_hint"] = norm_signal

        valid_until_int: Optional[int] = None
        if valid_until is not None:
            valid_until_int = int(valid_until)
            if valid_until_int > 0:
                ev_context["valid_until"] = valid_until_int
            else:
                valid_until_int = None

        clean_project_hint: Optional[str] = None
        if project_hint and str(project_hint).strip():
            red_ph, ph_hits = redact_inline_secrets(str(project_hint).strip())
            if ph_hits:
                secret_redacted = True
            clean_project_hint = red_ph[:160]
        if clean_project_hint:
            ev_context["project_hint"] = clean_project_hint

        resolved_project: Optional[str] = clean_project_hint
        if project and str(project).strip():
            red_proj, proj_hits = redact_inline_secrets(str(project).strip())
            if proj_hits:
                secret_redacted = True
            resolved_project = red_proj[:160]

        clean_actor = actor or "owner"
        red_actor, actor_hits = redact_inline_secrets(str(clean_actor))
        if actor_hits:
            secret_redacted = True
        clean_actor = red_actor or "owner"

        clean_anchors: List[str] = []
        for a in anchors or []:
            astr = str(a).strip()
            if not astr:
                continue
            red_a, a_hits = redact_inline_secrets(astr)
            if a_hits:
                secret_redacted = True
            if red_a:
                clean_anchors.append(red_a)

        ev_pii_tags: List[str] = []
        for tag in pii_tags or []:
            ts = str(tag).strip()
            if ts and ts not in ev_pii_tags:
                ev_pii_tags.append(ts)
        if secret_redacted or "secret_redacted" in ev_pii_tags:
            tier = "local_only"
            if "secret_redacted" not in ev_pii_tags:
                ev_pii_tags.append("secret_redacted")

        ev: Dict[str, Any] = {
            "source": self.source_namespace,
            "kind": kind,
            "t_start": t_start_int,
            "t_observed": now_ms(),
            "actor": clean_actor,
            "content": content,
            "context": ev_context,
            "anchors": sorted(set(clean_anchors))[:40],
            "provenance": provenance,
            "privacy": {
                "tier": tier,
                "pii_tags": ev_pii_tags,
            },
        }
        if t_end_int is not None:
            ev["t_end"] = t_end_int
        if resolved_project:
            ev["project"] = resolved_project
        if valid_until_int is not None:
            ev["valid_until"] = valid_until_int
        if norm_signal is not None:
            ev["signal_hint"] = norm_signal
        if clean_project_hint is not None:
            ev["project_hint"] = clean_project_hint
        return ev

    # Alias for v2 connector authoring ergonomic compatibility
    build_event = make_event

    def post_events(self, events: Sequence[Dict[str, Any]], chunk_size: int = 100, timeout_s: float = 20.0) -> Dict[str, Any]:
        """Upload events in chunks to `/api/v2/events/batch` and aggregate totals."""
        totals = {
            "submitted": len(events),
            "created": 0,
            "updated": 0,
            "existing": 0,
            "deleted_skipped": 0,
            "batches": 0,
        }
        if not events:
            return totals

        if chunk_size <= 0 or len(events) > self.rate_cap:
            raise RuntimeError("Invalid chunk size or per-sync event budget exceeded")
        url = _loopback_endpoint(self.workbench_url)
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirects())
        for batch, body in _delivery_batches(events, chunk_size):
            self.ensure_active()
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            if self._capture_run:
                req.add_unredirected_header("X-Raw-Memory-Run", self._capture_run)
            try:
                with client.open(req, timeout=timeout_s) as resp:
                    if not 200 <= resp.status < 300:
                        raise RuntimeError("Unexpected Workbench status")
                    res = json.loads(resp.read(1024 * 1024).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                exc.close()
                raise RuntimeError(f"Ingest HTTP {exc.code}") from None
            except (OSError, http.client.HTTPException):
                raise RuntimeError("Workbench unreachable or interrupted response") from None
            except ValueError:
                raise RuntimeError("Invalid Workbench response") from None

            fields = ("created", "updated", "existing", "deleted_skipped")
            if not fully_acknowledged(res, len(batch)):
                raise RuntimeError("Incomplete Workbench acknowledgement; checkpoint not advanced")
            totals["batches"] += 1
            for key in fields:
                totals[key] += res.get(key, 0)
        return totals

    def emit_summary(
        self,
        *,
        status: str = "ok",
        ingest: Optional[Dict[str, Any]] = None,
        notes: Optional[List[str]] = None,
        extra: Optional[Dict[str, Any]] = None,
        capture_scope: str = "incremental",
        capture_counts: Optional[Dict[str, int]] = None,
        capture_limits: Sequence[str] = (),
    ) -> None:
        """Print concise structured JSON summary to stdout (never prints raw personal payloads)."""
        payload: Dict[str, Any] = {
            "plugin_id": self.plugin_id,
            "source_namespace": self.source_namespace,
            "mode": "fixture" if self.is_fixture_mode else "live",
            "status": status,
        }
        if ingest is not None:
            payload["ingest"] = ingest
        if notes:
            payload["notes"] = notes
        if extra:
            payload.update(extra)
        # Reserved field. Only project known aggregate counters from a balanced acknowledgement.
        payload.pop("capture_receipt", None)
        counts = dict(capture_counts or {})
        limits = list(capture_limits)
        if self._capture_paginated:
            limits.append("pagination")
        if self._capture_truncated:
            counts["truncated"] = self._capture_truncated
        receipt = _capture_receipt(status, ingest, capture_scope, counts, limits)
        if receipt is not None and payload.get("ingest") is ingest and payload["status"] == status:
            payload["capture_receipt"] = receipt
        print(json.dumps(payload, ensure_ascii=False))


def now_ms() -> int:
    return int(time.time() * 1000)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def decode_text(raw: bytes, charset: Optional[str] = None) -> str:
    """Try a declared text encoding, then UTF-8 and legacy Chinese exports without dropping bytes."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    for encoding in (charset, "utf-8-sig", "gb18030"):
        if encoding:
            try:
                return raw.decode(encoding).lstrip("\ufeff")
            except (LookupError, UnicodeError):
                continue
    return raw.decode("utf-8", errors="replace")


def parse_csv_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return []


def publication_declared(meta: Dict[str, Any]) -> bool:
    """Infer publication only from consistent, explicit source metadata, never a file name."""
    def field(key: str) -> str:
        return str(meta.get(key, "")).strip().casefold()

    status = field("status")
    stage = field("artifact_stage") or field("stage")
    yes = {"true", "yes", "1"}
    no = {"false", "no", "0"}
    if (status in {"draft", "wip", "unpublished", "private", "scheduled", "withdrawn", "internal"}
            or field("draft") in yes or field("published") in no or field("publish") in no
            or (stage and stage != "published")):
        return False
    if field("published") in yes or status in {"published", "released", "shipped"} or stage == "published":
        return True
    try:
        url = urllib.parse.urlsplit(field("published_url"))
        if url.scheme in {"https", "http"} and url.hostname:
            return True
    except ValueError:
        pass
    stamp = parse_iso_to_ms(field("published_at").upper(), 0)
    return 0 < stamp <= now_ms()


def parse_iso_to_ms(value: Any, fallback_ms: Optional[int] = None) -> int:
    """Parse ISO-8601 / RFC3339 / YYYYMMDD / epoch seconds or ms into Unix milliseconds."""
    if value is None or value == "" or isinstance(value, bool):
        return fallback_ms if fallback_ms is not None else now_ms()
    if isinstance(value, (int, float)):
        num = float(value)
        if num > 1e11:
            return int(num)
        if num > 1e8:
            return int(num * 1000)
        return fallback_ms if fallback_ms is not None else now_ms()
    s = str(value).strip()
    if not s:
        return fallback_ms if fallback_ms is not None else now_ms()
    if s.isascii() and s.isdigit():
        if len(s) == 8:
            try:
                dt = datetime.strptime(s, "%Y%m%d").replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                pass
        num = int(s)
        if num > 10**11:
            return num
        if num > 10**8:
            return num * 1000
        return fallback_ms if fallback_ms is not None else now_ms()
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y%m%dT%H%M%SZ", "%Y%m%d"):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            continue
    return fallback_ms if fallback_ms is not None else now_ms()


def atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    if path.is_symlink():
        raise RuntimeError("Refusing a linked connector state file")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Terminate a spawned subprocess and its entire POSIX process group."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _drain_pipe_bounded(pipe: Any, cap: int, out_buf: bytearray, truncated: List[bool]) -> None:
    """Read a pipe in fixed chunks while capping retained RAM at `cap` bytes."""
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                break
            rem = cap - len(out_buf)
            if rem > 0:
                out_buf.extend(chunk[:rem])
                if len(chunk) > rem:
                    truncated[0] = True
            else:
                truncated[0] = True
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _write_stdin_pipe(pipe: Any, data: bytes) -> None:
    try:
        pipe.write(data)
        pipe.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def run_cmd_safe(
    cmd: Sequence[str],
    timeout_s: float = 15.0,
    *,
    stdin_text: Optional[str] = None,
    max_stdout_bytes: int = MAX_CMD_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_CMD_STDERR_BYTES,
) -> Tuple[int, str, str]:
    """Run an external CLI safely with bounded output caps and POSIX process-group kill on timeout."""
    cmd_list = list(cmd)
    if not cmd_list:
        return 127, "", "command not found: "

    stdin_bytes: Optional[bytes] = None
    if stdin_text is not None:
        try:
            stdin_bytes = stdin_text.encode("utf-8")
        except UnicodeError:
            return 65, "", "invalid command encoding"

    stdout_cap = max(0, int(max_stdout_bytes))
    stderr_cap = max(0, int(max_stderr_bytes))
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd_list, **popen_kwargs)
    except UnicodeError:
        return 65, "", "invalid command encoding"
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd_list[0]}"
    except OSError as exc:
        return 126, "", str(exc)

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stdout_trunc = [False]
    stderr_trunc = [False]

    t_out = threading.Thread(
        target=_drain_pipe_bounded,
        args=(proc.stdout, stdout_cap, stdout_buf, stdout_trunc),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_pipe_bounded,
        args=(proc.stderr, stderr_cap, stderr_buf, stderr_trunc),
        daemon=True,
    )
    t_in: Optional[threading.Thread] = None
    if stdin_bytes is not None and proc.stdin is not None:
        t_in = threading.Thread(target=_write_stdin_pipe, args=(proc.stdin, stdin_bytes), daemon=True)
        t_in.start()
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    timed_out = False
    try:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        if timed_out:
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
        else:
            t_out.join(timeout=max(0.0, deadline - time.monotonic()))
            t_err.join(timeout=max(0.0, deadline - time.monotonic()))
            if t_out.is_alive() or t_err.is_alive():
                # An orphan grandchild in the same process group is still holding stdout/stderr open.
                timed_out = True
                _kill_process_group(proc)
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
        if t_in is not None:
            t_in.join(timeout=0.5)
    except BaseException:
        if proc.poll() is None:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
        raise
    finally:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    if timed_out:
        return 124, "", f"command timed out after {timeout_s}s"
    return (
        proc.returncode if proc.returncode is not None else 0,
        bytes(stdout_buf).decode("utf-8-sig", errors="replace"),
        bytes(stderr_buf).decode("utf-8", errors="replace"),
    )


def iter_files_limited(root: Path, suffixes: Sequence[str], max_files: int = 500) -> Iterable[Path]:
    """Walk directory safely with suffix filtering, symlink/dataless skip, and hard cap."""
    suffix_set = {s.lower() for s in suffixes}
    count = 0
    if max_files <= 0 or root.is_symlink() or not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if p.suffix.lower() not in suffix_set:
                continue
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st):
                continue
            yield p
            count += 1
            if count >= max_files:
                return
