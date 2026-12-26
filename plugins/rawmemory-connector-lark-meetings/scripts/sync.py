#!/usr/bin/env python3
"""Lark / Feishu Meetings & Minutes read-only v2 connector (`meetings.lark`).

Reuses the user's locally authenticated official `lark-cli` (`vc`, `note`, `minutes`, `docs`):
  - Strictly read-only, bounded timeouts, graceful `not_configured` degradation when
    `lark-cli` is missing or user identity is not yet authorized.
  - Emits normalized Raw Event v2 records under `meetings.lark` with strict fail-closed
    `default_privacy: "local_only"` (honoring explicit Workbench privacy overrides via SDK).
  - Emits deterministic `provenance.source_id` (`lark:meeting:<meeting_id>`), 16-hex
    `provenance.content_hash` (3-pass create / idempotent / update contract), and
    standardized `participants`, `meeting_id`, `calendar_event_id`, and `doc_tokens`
    anchors for cross-channel voice × calendar × meeting correlation.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    is_low_signal_empty,
    now_ms,
    parse_iso_to_ms,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-lark-meetings"
SOURCE_NS = "meetings.lark"
DEFAULT_PRIVACY = "local_only"
MAX_TRANSCRIPT_CHARS = 48000
MAX_DOC_MARKDOWN_CHARS = 24000
SYNC_WALL_BUDGET_S = 45.0
AUTH_LOGIN_HINT = "lark-cli auth login --domain vc,minutes,note,docs,calendar"

_SPEAKER_LINE_RE = re.compile(
    r"^([^\s:：][^\n:：]{0,48}?)\s+(?:\d{1,2}:)?\d{2}:\d{2}(?:\.\d{1,3})?\s*$"
)
_DOC_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{5,127}$")
_CLI_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SAFE_URL_RE = re.compile(r"^https?://[^\s<>\"']{4,1000}$", re.IGNORECASE)
_OPAQUE_ID_RE = re.compile(
    r"^(?:(?:ou|on|cli|oc|om|u|user|uid|usr|open)_[A-Za-z0-9_-]{4,}|"
    r"[0-9a-f]{16,}|[0-9]{12,}|"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)
INLINE_SECRET_PATTERNS: Tuple[re.Pattern, ...] = (
    # Full multi-line PEM private key block (header + base64 body + footer)
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    # Truncated PEM fallback when max_body_chars cuts off the END line (supports YAML indent & `>` quotes)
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


def _redact_inline_secrets(text: str) -> Tuple[str, bool]:
    """Scrub embedded private keys and high-confidence API tokens before storing."""
    if not text:
        return text, False
    redacted = text
    changed = False
    for pat in INLINE_SECRET_PATTERNS:
        updated, count = pat.subn("[REDACTED_SECRET]", redacted)
        if count:
            redacted = updated
            changed = True
    return redacted, changed


def _is_safe_cli_id(value: str) -> bool:
    return bool(value and _CLI_ID_RE.match(value))


def _is_safe_page_token(value: str) -> bool:
    return bool(value and len(value) <= 512 and not value.startswith("-") and all(32 < ord(c) < 127 for c in value))


def _is_opaque_platform_id(value: str) -> bool:
    """Return True for raw platform IDs (`ou_*`, `on_*`, hex/numeric IDs) rather than human names."""
    s = (value or "").strip()
    return bool(s and _OPAQUE_ID_RE.match(s))


def _parse_cli_json(stdout: str) -> Any:
    """Parse JSON from lark-cli stdout/stderr, skipping diagnostic/proxy warning lines."""
    text = (stdout or "").lstrip("\ufeff").strip()
    if not text:
        return None
    decoder = json.JSONDecoder()
    fallback: Any = None
    for match in re.finditer(r"(?m)^[ \t]*(?:\{|\[(?!\s*[A-Za-z0-9_.-]+\s*\]))", text):
        pos = match.start()
        while pos < len(text) and text[pos] in " \t":
            pos += 1
        try:
            obj, end = decoder.raw_decode(text, pos)
        except ValueError:
            continue
        if isinstance(obj, (dict, list)):
            if not text[end:].strip():
                return obj
            if fallback is None:
                fallback = obj
    return fallback


def _run_lark_cli(
    args: Sequence[str],
    *,
    timeout_s: float = 20.0,
    cwd: Optional[Path] = None,
) -> Tuple[int, str, str]:
    """Invoke `lark-cli` with strict timeout, proxy-warn & notifier suppression."""
    env = dict(os.environ)
    env["LARKSUITE_CLI_NO_UPDATE_NOTIFIER"] = "1"
    env["LARKSUITE_CLI_NO_SKILLS_NOTIFIER"] = "1"
    env["LARK_CLI_NO_PROXY_WARN"] = "1"
    try:
        proc = subprocess.run(
            ["lark-cli", *list(args)],
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8-sig", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_s}s"
    except FileNotFoundError:
        return 127, "", "lark-cli not found"
    except OSError as exc:
        return 126, "", str(exc)


def _classify_cli_error(rc: int, stdout: str, stderr: str) -> str:
    """Return a clean, PII-free error code from lark-cli output."""
    if rc == 124:
        return "timeout"
    if rc == 127:
        return "cli_missing"
    for parsed in (_parse_cli_json(stderr), _parse_cli_json(stdout)):
        if not isinstance(parsed, dict):
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            etype = str(err.get("type") or "").strip().lower()
            emsg = str(err.get("message") or "").strip().lower()
            if (
                etype in {"authentication", "auth", "unauthorized"}
                or "need_user_authorization" in emsg
                or "user identity" in emsg
                or "no token in keychain" in emsg
                or "unauthorized" in emsg
            ):
                return "auth_required"
            if re.search(r"missing.scope|insufficient.scope|token.{0,16}(?:revoked|expired|invalid)", emsg):
                return "auth_required"
            if etype in {"permission", "forbidden", "no_permission"}:
                return "permission_denied"
            if etype in {"revoked", "deleted"}:
                return "revoked"
            if etype in {"rate_limit", "network", "validation", "not_found"}:
                return f"error:{etype}"
        code = parsed.get("code")
        if code not in (None, 0, "0"):
            return f"api_code:{code}"
    low = f"{stderr}\n{stdout}".lower()
    if "no token in keychain" in low or "auth login" in low or "user identity: missing" in low:
        return "auth_required"
    # Local file errors and account failures cannot revoke a meeting.
    # Require a structured per-resource error before clearing an artifact.
    if "2091005" in low:
        return "permission_denied"
    return f"rc={rc}" if rc else "invalid_response"


def _is_revocation_reason(reason: str) -> bool:
    return reason in {"permission_denied", "error:not_found", "revoked", "error:revoked", "error:deleted"}


def _is_item_revoked(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    for flag in ("revoked", "deleted", "transcript_revoked", "minutes_revoked"):
        if item.get(flag) is True:
            return True
    status = str(item.get("status") or item.get("transcript_status") or "").strip().lower()
    if status in {"revoked", "deleted", "removed", "forbidden", "permission_denied", "not_found"}:
        return True
    arts = item.get("artifacts")
    if isinstance(arts, dict):
        for flag in ("revoked", "deleted", "transcript_revoked"):
            if arts.get(flag) is True:
                return True
        astatus = str(arts.get("status") or arts.get("transcript_status") or "").strip().lower()
        if astatus in {"revoked", "deleted", "removed", "forbidden", "permission_denied", "not_found"}:
            return True
    err = item.get("error")
    if isinstance(err, dict):
        return str(err.get("type") or "").lower() in {"revoked", "deleted"}
    return False


def _check_lark_user_auth(timeout_s: float = 10.0) -> Tuple[bool, str]:
    """Verify `lark-cli` exists and has an available user identity."""
    if not shutil.which("lark-cli"):
        return False, "cli_missing"
    rc, out, err = _run_lark_cli(["auth", "status", "--json"], timeout_s=timeout_s)
    if rc == 124:
        return False, "auth_timeout"
    if rc == 127:
        return False, "cli_missing"
    parsed = _parse_cli_json(out)
    if not isinstance(parsed, dict):
        reason = _classify_cli_error(rc, out, err)
        return False, "user_auth_missing" if reason == "auth_required" else reason
    identities = parsed.get("identities")
    if isinstance(identities, dict):
        user_info = identities.get("user")
        if isinstance(user_info, dict):
            if user_info.get("available") is True or str(user_info.get("status") or "").lower() == "ready":
                return True, "ok"
            return False, "user_auth_missing"
    if str(parsed.get("identity") or "").lower() == "user":
        return True, "ok"
    return False, "user_auth_missing"


def _unwrap_data(payload: Any) -> Any:
    if isinstance(payload, dict):
        if payload.get("ok") is False or payload.get("error") or payload.get("code") not in (None, 0, "0"):
            return None
        return payload.get("data", payload)
    return payload


def _extract_list(payload: Any, keys: Sequence[str]) -> Optional[List[Dict[str, Any]]]:
    data = _unwrap_data(payload)
    if data is None:
        return None
    if isinstance(data, dict):
        for key in keys:
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        return None
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return None


def _time_field_ms(raw: Any, fallback_ms: int = 0) -> int:
    if isinstance(raw, dict):
        for key in ("timestamp", "ts", "time", "date", "iso"):
            if raw.get(key) not in (None, ""):
                return parse_iso_to_ms(raw[key], fallback_ms)
        return fallback_ms
    return parse_iso_to_ms(raw, fallback_ms)


def _safe_str(val: Any, max_len: int = 400) -> str:
    return str(val or "").strip()[:max_len]


def _read_contained_text(base_dir: Path, raw_path: str, *, max_bytes: int = 2 * 1024 * 1024) -> str:
    """Safely read a bounded prefix of a CLI-emitted transcript file strictly inside `base_dir`.

    Rejects `..` traversal, external absolute paths, leaf symlinks, and intermediate symlinks
    under `base_dir`, and never reads more than `max_bytes` into RAM.
    """
    if not raw_path or not raw_path.strip() or max_bytes <= 0:
        return ""
    try:
        root_res = base_dir.resolve(strict=True)
        cand = Path(raw_path.strip())
        if not cand.is_absolute():
            cand = root_res / cand
        # Verify the lexical path stays under root_res with zero `..` segments
        if ".." in cand.parts:
            return ""
        rel = cand.relative_to(root_res)
        # Reject any symlink along every intermediate component AND the final file
        walk = root_res
        for part in rel.parts:
            walk = walk / part
            if walk.is_symlink():
                return ""
        resolved = walk.resolve(strict=True)
        resolved.relative_to(root_res)
        if not resolved.is_file():
            return ""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(resolved), flags)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes)
        return data.decode("utf-8-sig", errors="replace").strip()
    except (OSError, ValueError):
        return ""


def _extract_doc_fetch_result(stdout: str) -> Tuple[str, str]:
    """Extract `(markdown_body, title)` from `lark-cli docs +fetch --format json` (or raw text)."""
    text = (stdout or "").strip()
    if not text:
        return "", ""
    parsed = _parse_cli_json(text)
    if isinstance(parsed, dict):
        doc_data = _unwrap_data(parsed)
        if not isinstance(doc_data, dict):
            return "", ""
        doc_obj = doc_data.get("document") if isinstance(doc_data.get("document"), dict) else doc_data
        md_body = str(
            doc_obj.get("markdown") or doc_obj.get("content") or doc_data.get("markdown") or doc_data.get("content") or ""
        ).strip()
        title = _safe_str(doc_obj.get("title") or doc_data.get("title"), 240)
        return md_body, title
    return text, ""


def _normalize_participant(raw: Any) -> Optional[Dict[str, Any]]:
    """Normalize participant metadata without ever copying opaque `ou_*`/`on_*` IDs into `name`."""
    if isinstance(raw, str):
        val = raw.strip()[:120]
        if not val:
            return None
        if _is_opaque_platform_id(val):
            return {"id": val, "role": "participant"}
        return {"name": val, "role": "participant"}
    if not isinstance(raw, dict):
        return None
    raw_name = _safe_str(
        raw.get("localized_name")
        or raw.get("user_name")
        or raw.get("name")
        or raw.get("display_name")
        or raw.get("nickname")
        or raw.get("email"),
        120,
    )
    uid = _safe_str(
        raw.get("open_id") or raw.get("user_id") or raw.get("id") or raw.get("union_id"),
        128,
    )
    if raw_name and _is_opaque_platform_id(raw_name):
        if not uid:
            uid = raw_name
        raw_name = ""
    if not raw_name and not uid:
        return None
    role = _safe_str(raw.get("role") or raw.get("user_role") or "", 40).lower()
    if not role and (raw.get("is_host") is True or raw.get("is_organizer") is True):
        role = "host"
    elif not role and raw.get("is_cohost") is True:
        role = "cohost"
    elif not role:
        role = "participant"
    entry: Dict[str, Any] = {"role": role}
    if raw_name:
        entry["name"] = raw_name
    if uid:
        entry["id"] = uid
    join_ms = _time_field_ms(
        raw.get("first_join_time") or raw.get("join_time") or raw.get("join_time_ms"), 0
    )
    leave_ms = _time_field_ms(
        raw.get("final_leave_time") or raw.get("leave_time") or raw.get("leave_time_ms"), 0
    )
    if join_ms > 0:
        entry["join_time_ms"] = join_ms
    if leave_ms > 0:
        entry["leave_time_ms"] = leave_ms
    return entry


def _merge_participants(*groups: Any) -> List[Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for grp in groups:
        if not isinstance(grp, list):
            continue
        for item in grp:
            norm = _normalize_participant(item)
            if norm is None:
                continue
            key = (norm.get("id") or norm.get("name") or "").casefold()
            if not key:
                continue
            if key not in merged:
                merged[key] = norm
                order.append(key)
            else:
                existing = merged[key]
                if not existing.get("name") and norm.get("name"):
                    existing["name"] = norm["name"]
                if not existing.get("id") and norm.get("id"):
                    existing["id"] = norm["id"]
                if existing.get("role") != "host" and norm.get("role") == "host":
                    existing["role"] = "host"
                elif existing.get("role") == "participant" and norm.get("role") == "cohost":
                    existing["role"] = "cohost"
                for time_k in ("join_time_ms", "leave_time_ms"):
                    if time_k not in existing and time_k in norm:
                        existing[time_k] = norm[time_k]
    return [merged[k] for k in order][:64]


def _extract_transcript_speakers(transcript: str) -> List[str]:
    """Extract distinct speaker display labels from standard `Speaker HH:MM:SS` transcript lines."""
    speakers: List[str] = []
    seen = set()
    for line in (transcript or "").splitlines()[:4000]:
        m = _SPEAKER_LINE_RE.match(line.strip())
        if not m:
            continue
        who = m.group(1).strip()
        low = who.casefold()
        if who and low not in seen:
            seen.add(low)
            speakers.append(who[:80])
            if len(speakers) >= 32:
                break
    return speakers


def _normalize_todos(raw_todos: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(raw_todos, list):
        return out
    for item in raw_todos[:50]:
        if isinstance(item, str):
            text = item.strip()
            if text:
                out.append({"content": text[:400], "done": False})
            continue
        if not isinstance(item, dict):
            continue
        content = _safe_str(item.get("content") or item.get("text") or item.get("title"), 400)
        if not content:
            continue
        owner = _safe_str(
            item.get("owner")
            or item.get("assignee")
            or item.get("owner_name")
            or item.get("assignee_name"),
            120,
        )
        proposer = _safe_str(item.get("proposer") or item.get("creator_name"), 120)
        done = bool(item.get("is_done") or item.get("done") or item.get("completed"))
        entry: Dict[str, Any] = {"content": content, "done": done}
        if owner:
            entry["owner"] = owner
        if proposer:
            entry["proposer"] = proposer
        if item.get("due"):
            entry["due"] = _safe_str(item.get("due"), 64)
        out.append(entry)
    return out


def _normalize_chapters(raw_chapters: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(raw_chapters, list):
        return out
    for item in raw_chapters[:40]:
        if not isinstance(item, dict):
            continue
        title = _safe_str(item.get("title") or item.get("topic") or item.get("headline"), 200)
        summary = _safe_str(item.get("summary") or item.get("content") or item.get("description"), 600)
        if not title and not summary:
            continue
        entry: Dict[str, Any] = {"title": title or summary[:60]}
        if summary:
            entry["summary"] = summary
        start_raw = item.get("start_time") if item.get("start_time") is not None else item.get("start_ms")
        if isinstance(start_raw, (int, float)) and not isinstance(start_raw, bool) and start_raw >= 0:
            entry["start_ms"] = int(start_raw)
        out.append(entry)
    return out


def _normalize_doc_links(record: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, str]]]:
    """Collect deduplicated `doc_tokens` and structured `doc_links`."""
    tokens: List[str] = []
    seen_tokens = set()
    links: List[Dict[str, str]] = []
    seen_keys = set()

    def _add(token: str, kind: str, title: str = "", url: str = "") -> None:
        tok = token.strip()
        if tok and _DOC_TOKEN_RE.match(tok) and tok not in seen_tokens:
            seen_tokens.add(tok)
            tokens.append(tok)
        clean_url = url.strip() if _SAFE_URL_RE.match(url.strip()) else ""
        key = (tok or clean_url, kind)
        if (tok or clean_url) and key not in seen_keys:
            seen_keys.add(key)
            item: Dict[str, str] = {"kind": kind}
            if tok:
                item["token"] = tok
            if title.strip():
                item["title"] = title.strip()[:160]
            if clean_url:
                item["url"] = clean_url
            links.append(item)

    if record.get("note_doc_token"):
        _add(str(record["note_doc_token"]), "note_doc", str(record.get("note_doc_title") or "AI 会议纪要"), str(record.get("note_doc_url") or ""))
    if record.get("verbatim_doc_token"):
        _add(str(record["verbatim_doc_token"]), "verbatim_doc", "会议逐字稿", str(record.get("verbatim_doc_url") or ""))
    if record.get("meeting_note_token"):
        _add(str(record["meeting_note_token"]), "meeting_note", "日程会议纪要", str(record.get("meeting_note_url") or ""))
    for shared in record.get("shared_doc_tokens") or []:
        if isinstance(shared, str):
            _add(shared, "shared_doc")
        elif isinstance(shared, dict):
            _add(
                str(shared.get("token") or shared.get("doc_token") or ""),
                "shared_doc",
                str(shared.get("title") or ""),
                str(shared.get("url") or ""),
            )
    for extra_doc in record.get("doc_links") or []:
        if isinstance(extra_doc, dict):
            _add(
                str(extra_doc.get("token") or extra_doc.get("doc_token") or ""),
                str(extra_doc.get("kind") or "meeting_doc"),
                str(extra_doc.get("title") or ""),
                str(extra_doc.get("url") or ""),
            )
    for raw_tok in record.get("doc_tokens") or []:
        if isinstance(raw_tok, str):
            _add(raw_tok, "meeting_doc")

    return tokens[:24], links[:24]


def _render_meeting_markdown(
    *,
    topic: str,
    meeting_id: str,
    meeting_no: str,
    calendar_event_id: str,
    participants: List[Dict[str, Any]],
    doc_links: List[Dict[str, str]],
    summary: str,
    note_markdown: str,
    todos: List[Dict[str, Any]],
    chapters: List[Dict[str, Any]],
    keywords: List[str],
    transcript: str,
) -> str:
    sections: List[str] = [f"# {topic}"]

    meta_lines: List[str] = [f"- Meeting ID: `{meeting_id}`"]
    if meeting_no:
        meta_lines.append(f"- Meeting No: `{meeting_no}`")
    if calendar_event_id:
        meta_lines.append(f"- Calendar Event ID: `{calendar_event_id}`")
    if participants:
        named = [
            p["name"] + (" (Host)" if p.get("role") == "host" else "")
            for p in participants[:24]
            if p.get("name") and not _is_opaque_platform_id(p["name"])
        ]
        if named:
            meta_lines.append(f"- Participants ({len(participants)}): {', '.join(named)}")
        else:
            meta_lines.append(f"- Participants ({len(participants)}): unresolved IDs only")
    if keywords:
        meta_lines.append(f"- Keywords: {', '.join(keywords[:12])}")
    if doc_links:
        doc_strs = []
        for dl in doc_links[:10]:
            label = dl.get("title") or dl.get("kind") or "doc"
            ref = dl.get("url") or dl.get("token") or ""
            if ref:
                doc_strs.append(f"{label} (`{ref}`)")
        if doc_strs:
            meta_lines.append(f"- Materials: {'; '.join(doc_strs)}")
    sections.append("\n".join(meta_lines))

    if summary:
        sections.append(f"## Summary\n{summary}")
    if note_markdown and note_markdown.strip() != summary.strip():
        sections.append(f"## Meeting Notes\n{note_markdown[:MAX_DOC_MARKDOWN_CHARS].strip()}")
    if todos:
        todo_lines = []
        for td in todos:
            mark = "x" if td.get("done") else " "
            owner_part = f" [@{td['owner']}]" if td.get("owner") else ""
            due_part = f" (due: {td['due']})" if td.get("due") else ""
            todo_lines.append(f"- [{mark}] {td['content']}{owner_part}{due_part}")
        sections.append("## Action Items\n" + "\n".join(todo_lines))
    if chapters:
        chap_lines = []
        for idx, ch in enumerate(chapters, start=1):
            line = f"{idx}. **{ch['title']}**"
            if ch.get("summary"):
                line += f": {ch['summary']}"
            chap_lines.append(line)
        sections.append("## Chapters\n" + "\n".join(chap_lines))
    if transcript:
        tr_clean = transcript.strip()
        if len(tr_clean) > MAX_TRANSCRIPT_CHARS:
            tr_clean = tr_clean[:MAX_TRANSCRIPT_CHARS].rstrip() + "\n...[transcript truncated]"
        sections.append(f"## Transcript\n{tr_clean}")

    return "\n\n".join(s for s in sections if s.strip())


def build_meeting_events(
    rt: PluginRuntime,
    records: Sequence[Dict[str, Any]],
    *,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Transform normalized Lark VC + Note + Minutes records into Raw Event v2 payloads."""
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    seen_ids = set()

    for raw in records:
        if not isinstance(raw, dict):
            continue
        meeting_id = _safe_str(raw.get("meeting_id") or raw.get("id"), 128)
        topic = _safe_str(raw.get("topic") or raw.get("title") or raw.get("meeting_topic"), 240)
        if not meeting_id:
            if not topic:
                continue
            t_probe = _time_field_ms(raw.get("start_time") or raw.get("t_start"), 0)
            meeting_id = sha256_text(f"{topic}|{t_probe}")[:24]
        if meeting_id in seen_ids:
            continue
        seen_ids.add(meeting_id)

        source_id = f"lark:meeting:{meeting_id}"
        t_start = _time_field_ms(raw.get("start_time") or raw.get("t_start"), 0)
        if t_start <= 0:
            t_start = rt.first_seen_ms(source_id, now)
        t_end = _time_field_ms(raw.get("end_time") or raw.get("t_end"), 0)
        if t_end < t_start:
            t_end = t_start

        meeting_no = _safe_str(raw.get("meeting_no"), 64)
        calendar_event_id = _safe_str(
            raw.get("calendar_event_id") or raw.get("event_id") or raw.get("calendar_id_event"),
            160,
        )
        note_id = _safe_str(raw.get("note_id"), 128)
        note_display_type = _safe_str(raw.get("note_display_type"), 32).lower() or "unknown"
        minute_token = _safe_str(raw.get("minute_token"), 128)

        organizer = _normalize_participant(raw.get("organizer") or raw.get("host_user"))
        participants = _merge_participants(
            [organizer] if organizer else [],
            raw.get("participants") or [],
            raw.get("participant_list") or [],
        )
        participant_names = [
            p["name"]
            for p in participants
            if p.get("name") and not _is_opaque_platform_id(p["name"])
        ]
        participant_ids = [p["id"] for p in participants if p.get("id")]

        doc_tokens, doc_links = _normalize_doc_links(raw)
        summary = _safe_str(raw.get("summary"), 8000)
        note_markdown = _safe_str(raw.get("note_markdown"), MAX_DOC_MARKDOWN_CHARS)
        todos = _normalize_todos(raw.get("todos"))
        chapters = _normalize_chapters(raw.get("chapters"))
        keywords = [
            _safe_str(k, 80)
            for k in (raw.get("keywords") or [])
            if _safe_str(k, 80)
        ][:24]

        transcript_revoked = _is_item_revoked(raw)
        if transcript_revoked:
            transcript = ""
            transcript_source = "revoked"
        else:
            transcript = str(raw.get("transcript") or "").strip()
            transcript_source = _safe_str(raw.get("transcript_source"), 40)
            if not transcript_source:
                transcript_source = "minutes" if (transcript and minute_token) else ("note" if transcript else "none")

        display_topic = topic or f"视频会议 {meeting_no or meeting_id}"
        secret_redacted = False
        display_topic, red = _redact_inline_secrets(display_topic)
        secret_redacted = secret_redacted or red
        summary, red = _redact_inline_secrets(summary)
        secret_redacted = secret_redacted or red
        note_markdown, red = _redact_inline_secrets(note_markdown)
        secret_redacted = secret_redacted or red
        transcript, red = _redact_inline_secrets(transcript)
        secret_redacted = secret_redacted or red
        if todos:
            redacted_todos: List[Dict[str, Any]] = []
            for td in todos:
                td_copy = dict(td)
                td_copy["content"], red = _redact_inline_secrets(str(td_copy.get("content") or ""))
                secret_redacted = secret_redacted or red
                redacted_todos.append(td_copy)
            todos = redacted_todos
        if chapters:
            redacted_chapters: List[Dict[str, Any]] = []
            for ch in chapters:
                ch_copy = dict(ch)
                ch_copy["title"], red = _redact_inline_secrets(str(ch_copy.get("title") or ""))
                secret_redacted = secret_redacted or red
                if ch_copy.get("summary"):
                    ch_copy["summary"], red = _redact_inline_secrets(str(ch_copy["summary"]))
                    secret_redacted = secret_redacted or red
                redacted_chapters.append(ch_copy)
            chapters = redacted_chapters
        if keywords:
            redacted_kw: List[str] = []
            for kw in keywords:
                kw_clean, red = _redact_inline_secrets(kw)
                secret_redacted = secret_redacted or red
                if kw_clean:
                    redacted_kw.append(kw_clean)
            keywords = redacted_kw
        transcript_speakers = _extract_transcript_speakers(transcript)

        body = _render_meeting_markdown(
            topic=display_topic,
            meeting_id=meeting_id,
            meeting_no=meeting_no,
            calendar_event_id=calendar_event_id,
            participants=participants,
            doc_links=doc_links,
            summary=summary,
            note_markdown=note_markdown,
            todos=todos,
            chapters=chapters,
            keywords=keywords,
            transcript=transcript,
        )
        if not transcript_revoked and is_low_signal_empty(display_topic, body) and not participants and not doc_tokens:
            continue

        locator = _safe_str(raw.get("url") or raw.get("minute_url") or raw.get("note_doc_url"), 1000)
        if locator and not _SAFE_URL_RE.match(locator):
            locator = ""

        anchors: List[str] = [f"meeting:{meeting_id}"]
        if meeting_no:
            anchors.append(f"meeting_no:{meeting_no}")
        if calendar_event_id:
            anchors.append(f"calendar_event:{calendar_event_id}")
        if note_id:
            anchors.append(f"note:{note_id}")
        if minute_token:
            anchors.append(f"minute:{minute_token}")
        for tok in doc_tokens[:12]:
            anchors.append(f"doc:lark:{tok}")
        for dl in doc_links[:8]:
            if dl.get("url"):
                anchors.append(f"url:{dl['url']}")
        if locator:
            anchors.append(f"url:{locator}")

        has_rich_artifacts = bool(summary or note_markdown or todos or chapters or transcript)
        signal_hint = "high" if has_rich_artifacts else "normal"

        tags = ["meeting", "lark", "vc"]
        if minute_token:
            tags.append("minutes")
        if note_id:
            tags.append("note")
        if todos:
            tags.append("has_todos")
        if transcript:
            tags.append("has_transcript")
        if transcript_revoked:
            tags.append("transcript_revoked")

        ctx: Dict[str, Any] = {
            "surface": "vc_meeting",
            "meeting_id": meeting_id,
            "topic": display_topic,
            "participants": participants,
            "participant_names": participant_names,
            "participant_ids": participant_ids,
            "doc_tokens": doc_tokens,
            "doc_links": doc_links,
            "has_transcript": bool(transcript),
            "transcript_source": transcript_source,
            "transcript_speakers": transcript_speakers,
            "todo_count": len(todos),
            "chapter_count": len(chapters),
        }
        if transcript_revoked:
            ctx["transcript_revoked"] = True
        if meeting_no:
            ctx["meeting_no"] = meeting_no
        if calendar_event_id:
            ctx["calendar_event_id"] = calendar_event_id
        if organizer:
            ctx["organizer"] = organizer
        if note_id:
            ctx["note_id"] = note_id
            ctx["note_display_type"] = note_display_type
        if minute_token:
            ctx["minute_token"] = minute_token
        if summary:
            ctx["summary"] = summary[:2000]
        if todos:
            ctx["todos"] = todos
        if chapters:
            ctx["chapters"] = chapters
        if keywords:
            ctx["keywords"] = keywords

        content_hash_extra = {
            "meeting_id": meeting_id,
            "calendar_event_id": calendar_event_id,
            "participants": participants,
            "note_id": note_id,
            "minute_token": minute_token,
            "doc_tokens": doc_tokens,
            "todos": todos,
            "chapters": chapters,
            "keywords": keywords,
        }
        if transcript_revoked:
            content_hash_extra["transcript_revoked"] = True
        org_name = (organizer or {}).get("name") or ""
        if _is_opaque_platform_id(org_name):
            org_name = ""
        readable_speakers = [s for s in transcript_speakers if not _is_opaque_platform_id(s)]
        actor = (
            org_name
            or (participant_names[0] if participant_names else "")
            or (readable_speakers[0] if readable_speakers else "")
            or "participants"
        )

        ev = rt.make_event(
            kind="meeting_record",
            t_start=t_start,
            t_end=t_end if t_end > t_start else None,
            source_id=source_id,
            title=display_topic,
            text=body,
            actor=actor,
            tags=tags,
            context=ctx,
            anchors=anchors,
            locator=locator or None,
            privacy_tier="local_only",
            pii_tags=["secret_redacted"] if secret_redacted else [],
            signal_hint=signal_hint,
            content_hash_extra=content_hash_extra,
        )
        if secret_redacted:
            ev["privacy"]["tier"] = "local_only"
        out.append(ev)
    return out


def _date_chunks(days_back: int, *, now_local: Optional[datetime] = None) -> List[Tuple[str, str]]:
    """Split lookback window into <=30-day local-date chunks matching `vc +search` 1-month limit."""
    ref = now_local or datetime.now().astimezone()
    end_day = ref.date()
    start_day = end_day - timedelta(days=max(0, days_back - 1))
    chunks: List[Tuple[str, str]] = []
    cursor = start_day
    while cursor <= end_day:
        chunk_end = min(end_day, cursor + timedelta(days=29))
        chunks.append((cursor.isoformat(), chunk_end.isoformat()))
        cursor = chunk_end + timedelta(days=1)
    return chunks


def _resolve_open_id_names(records: Sequence[Dict[str, Any]], *, timeout_s: float = 10.0) -> None:
    """Best-effort read-only contact lookup for unresolved `ou_*` participant IDs (never blocks)."""
    unresolved: List[str] = []
    seen = set()

    def _collect(item: Any) -> None:
        if not isinstance(item, dict) or len(unresolved) >= 100:
            return
        if any(
            item.get(k) and not _is_opaque_platform_id(str(item.get(k)))
            for k in ("localized_name", "user_name", "name", "display_name", "nickname")
        ):
            return
        oid = _safe_str(item.get("open_id") or item.get("id"), 128)
        if oid.lower().startswith("ou_") and _is_safe_cli_id(oid) and oid not in seen:
            seen.add(oid)
            unresolved.append(oid)

    for rec in records:
        _collect(rec.get("host_user"))
        _collect(rec.get("organizer"))
        for p in rec.get("participants") or []:
            _collect(p)

    if not unresolved:
        return

    rc, out, _ = _run_lark_cli(
        ["contact", "+search-user", "--as", "user", "--user-ids", ",".join(unresolved), "--format", "json"],
        timeout_s=timeout_s,
    )
    if rc != 0:
        return
    users = _extract_list(_parse_cli_json(out), ["users", "items"])
    if not users:
        return
    resolved_map: Dict[str, str] = {}
    for u in users:
        oid = _safe_str(u.get("open_id") or u.get("id"), 128)
        display = _safe_str(u.get("localized_name") or u.get("name") or u.get("user_name"), 120)
        if oid and display and not _is_opaque_platform_id(display):
            resolved_map[oid] = display
    if not resolved_map:
        return

    def _apply(item: Any) -> None:
        if not isinstance(item, dict):
            return
        oid = _safe_str(item.get("open_id") or item.get("id"), 128)
        if oid in resolved_map and not item.get("user_name") and not item.get("name"):
            item["localized_name"] = resolved_map[oid]

    for rec in records:
        _apply(rec.get("host_user"))
        _apply(rec.get("organizer"))
        for p in rec.get("participants") or []:
            _apply(p)


def _fetch_live_meetings(
    *,
    days_back: int,
    max_meetings: int,
    include_participants: bool,
    include_notes: bool,
    include_minutes: bool,
    include_transcript: bool,
    notes: List[str],
    pending_retries: Optional[Dict[str, Dict[str, Any]]] = None,
    delivered_transcripts: Optional[Dict[str, Dict[str, Any]]] = None,
    wall_budget_s: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Read finished meetings & artifacts via official `lark-cli` (read-only, bounded)."""
    records_by_id: Dict[str, Dict[str, Any]] = {}
    ordered_ids: List[str] = []
    auth_required = False
    budget_total = SYNC_WALL_BUDGET_S if wall_budget_s is None else max(1.0, float(wall_budget_s))
    deadline = time.monotonic() + budget_total

    def _remaining_s() -> float:
        return deadline - time.monotonic()

    def _budget_exceeded(min_needed_s: float = 1.0) -> bool:
        return _remaining_s() <= min_needed_s

    def _capped_timeout(requested_s: float) -> float:
        return max(1.0, min(requested_s, _remaining_s()))

    def _record_budget_note(stage: str) -> None:
        tag = f"wall_budget_reached({stage})"
        if tag not in notes:
            notes.append(tag)

    # 1. Search finished meetings across <=30-day chunks (newest chunk first)
    search_budget_hit = False
    for start_str, end_str in reversed(_date_chunks(days_back)):
        if len(ordered_ids) >= max_meetings or search_budget_hit:
            break
        page_token = ""
        for _ in range(10):
            if len(ordered_ids) >= max_meetings:
                break
            if _budget_exceeded():
                _record_budget_note("vc_search")
                search_budget_hit = True
                break
            cmd = [
                "vc",
                "+search",
                "--as",
                "user",
                "--start",
                start_str,
                "--end",
                end_str,
                "--page-size",
                str(min(30, max_meetings - len(ordered_ids))),
                "--format",
                "json",
            ]
            if page_token:
                if not _is_safe_page_token(page_token):
                    notes.append("vc_search_skipped(invalid_page_token)")
                    break
                cmd.extend(["--page-token", page_token])
            rc, out, err = _run_lark_cli(cmd, timeout_s=_capped_timeout(20.0))
            parsed = _parse_cli_json(out)
            items = _extract_list(parsed, ["items", "meetings", "meeting_list"])
            if rc != 0 or items is None:
                reason = _classify_cli_error(rc, out, err)
                if reason == "auth_required":
                    auth_required = True
                    return [], True
                notes.append(f"vc_search_skipped({reason})")
                break
            for item in items:
                mid = _safe_str(item.get("meeting_id") or item.get("id"), 128)
                if not mid or mid in records_by_id:
                    continue
                records_by_id[mid] = dict(item, meeting_id=mid)
                ordered_ids.append(mid)
                if len(ordered_ids) >= max_meetings:
                    break
            data = _unwrap_data(parsed) if isinstance(parsed, dict) else {}
            has_more = bool(isinstance(data, dict) and data.get("has_more"))
            next_tok = _safe_str(data.get("page_token") if isinstance(data, dict) else "", 512)
            if not has_more or not next_tok or next_tok == page_token:
                break
            page_token = next_tok

    if include_minutes and isinstance(pending_retries, dict):
        for p_mid, p_meta in pending_retries.items():
            mid = _safe_str(p_mid, 128)
            if not mid or mid in records_by_id:
                continue
            if len(ordered_ids) >= max_meetings + 20:
                break
            seed: Dict[str, Any] = {"meeting_id": mid}
            if isinstance(p_meta, dict) and p_meta.get("minute_token"):
                seed["minute_token"] = _safe_str(p_meta.get("minute_token"), 128)
            records_by_id[mid] = seed
            ordered_ids.append(mid)

    if not ordered_ids:
        return [], auth_required

    # 2. Batch fetch meeting details (`note_id`, `minute_token`, `meeting_no`, `topic`, times)
    for i in range(0, len(ordered_ids), 50):
        batch_ids = [mid for mid in ordered_ids[i : i + 50] if _is_safe_cli_id(mid)]
        if not batch_ids:
            continue
        if _budget_exceeded():
            _record_budget_note("vc_detail")
            for rem_mid in ordered_ids[i:]:
                records_by_id[rem_mid]["_partial_error"] = "wall_budget_reached"
            break
        rc, out, err = _run_lark_cli(
            ["vc", "+detail", "--as", "user", "--meeting-ids", ",".join(batch_ids), "--format", "json"],
            timeout_s=_capped_timeout(20.0),
        )
        details = _extract_list(_parse_cli_json(out), ["items", "meetings", "meeting_list", "details"])
        if rc == 0 and details is not None:
            for d in details:
                mid = _safe_str(d.get("meeting_id") or d.get("id"), 128)
                if mid in records_by_id:
                    for k, v in d.items():
                        if v not in (None, "", []):
                            records_by_id[mid][k] = v
        else:
            reason = _classify_cli_error(rc, out, err)
            if reason == "auth_required":
                return [], True
            if f"vc_detail_skipped({reason})" not in notes:
                notes.append(f"vc_detail_skipped({reason})")
            for failed_mid in batch_ids:
                records_by_id[failed_mid]["_partial_error"] = f"vc_detail:{reason}"

    # 3. Participant snapshots & meeting metadata (`vc meeting get --with-participants`)
    if include_participants:
        for mid in ordered_ids:
            if _budget_exceeded():
                _record_budget_note("participants")
                break
            params_json = json.dumps({"meeting_id": mid, "with_participants": True}, separators=(",", ":"))
            rc, out, err = _run_lark_cli(
                ["vc", "meeting", "get", "--as", "user", "--params", params_json, "--format", "json"],
                timeout_s=_capped_timeout(15.0),
            )
            data = _unwrap_data(_parse_cli_json(out))
            if rc == 0 and isinstance(data, dict):
                meeting_obj = data.get("meeting") if isinstance(data.get("meeting"), dict) else data
                rec = records_by_id[mid]
                if isinstance(meeting_obj.get("participants"), list):
                    rec["participants"] = meeting_obj["participants"]
                elif isinstance(meeting_obj.get("participant_list"), list):
                    rec["participants"] = meeting_obj["participant_list"]
                for fld in (
                    "topic",
                    "meeting_no",
                    "start_time",
                    "end_time",
                    "url",
                    "calendar_event_id",
                    "host_user",
                    "note_id",
                ):
                    if meeting_obj.get(fld) not in (None, "") and not rec.get(fld):
                        rec[fld] = meeting_obj[fld]
            else:
                reason = _classify_cli_error(rc, out, err)
                if reason == "auth_required":
                    return [], True
                if f"participants_skipped({reason})" not in notes:
                    notes.append(f"participants_skipped({reason})")
                if reason == "permission_denied":
                    break
        if not _budget_exceeded(2.0):
            _resolve_open_id_names([records_by_id[mid] for mid in ordered_ids], timeout_s=_capped_timeout(10.0))

    # 4. Bridge any missing `minute_token` via `vc +recording` when minutes are requested
    if include_minutes:
        missing_min_ids = [
            mid for mid in ordered_ids if not records_by_id[mid].get("minute_token") and _is_safe_cli_id(mid)
        ]
        if missing_min_ids:
            for i in range(0, len(missing_min_ids), 30):
                if _budget_exceeded():
                    _record_budget_note("vc_recording")
                    break
                batch_ids = missing_min_ids[i : i + 30]
                rc, out, err = _run_lark_cli(
                    ["vc", "+recording", "--as", "user", "--meeting-ids", ",".join(batch_ids), "--format", "json"],
                    timeout_s=_capped_timeout(15.0),
                )
                recs = _extract_list(_parse_cli_json(out), ["items", "recordings", "meetings"])
                if rc == 0 and recs is not None:
                    for item in recs:
                        mid = _safe_str(item.get("meeting_id"), 128)
                        mtok = _safe_str(item.get("minute_token"), 128)
                        if mid in records_by_id and mtok and not records_by_id[mid].get("minute_token"):
                            records_by_id[mid]["minute_token"] = mtok
                            rec_url = item.get("recording_url") or item.get("url")
                            if rec_url and not records_by_id[mid].get("minute_url"):
                                records_by_id[mid]["minute_url"] = rec_url
                else:
                    reason = _classify_cli_error(rc, out, err)
                    if reason == "auth_required":
                        return [], True
                    if reason != "permission_denied":
                        continue

    # Use an isolated temp dir as `cwd` so lark-cli relative-path flags (`--output-dir`, `--output`)
    # obey lark-cli's relative path guard and leave zero stray files in the plugin directory.
    with tempfile.TemporaryDirectory(prefix="rm_lark_meetings_") as tmp_str:
        tmp_dir = Path(tmp_str)

        # 5. Fetch Minutes artifacts (`minutes +detail --summary --todo --chapter --keyword [--transcript]`)
        if include_minutes:
            token_to_mids: Dict[str, List[str]] = {}
            for mid in ordered_ids:
                rec = records_by_id[mid]
                mtok = _safe_str(rec.get("minute_token"), 128)
                if not mtok and isinstance(delivered_transcripts, dict):
                    prev_del = delivered_transcripts.get(mid)
                    if isinstance(prev_del, dict):
                        mtok = _safe_str(prev_del.get("minute_token"), 128)
                        if mtok:
                            rec["minute_token"] = mtok
                if mtok and _is_safe_cli_id(mtok):
                    token_to_mids.setdefault(mtok, []).append(mid)

            def _build_minutes_cmd(toks: Sequence[str]) -> List[str]:
                c = [
                    "minutes",
                    "+detail",
                    "--as",
                    "user",
                    "--minute-tokens",
                    ",".join(toks),
                    "--summary",
                    "--todo",
                    "--chapter",
                    "--keyword",
                    "--format",
                    "json",
                ]
                if include_transcript:
                    c.extend(["--transcript", "--output-dir", "minutes_out", "--overwrite"])
                return c

            def _apply_minutes_items(items: List[Dict[str, Any]], requested_toks: Sequence[str]) -> None:
                seen_toks = set()
                for m_item in items:
                    mtok = _safe_str(m_item.get("minute_token"), 128)
                    if mtok not in requested_toks:
                        continue
                    seen_toks.add(mtok)
                    if _is_item_revoked(m_item):
                        for mid in token_to_mids.get(mtok, []):
                            rec = records_by_id[mid]
                            rec["transcript_revoked"] = True
                            rec["transcript"] = ""
                            rec["transcript_source"] = "revoked"
                            rec["_minutes_state"] = "revoked"
                        continue
                    arts = m_item.get("artifacts") if isinstance(m_item.get("artifacts"), dict) else {}
                    for mid in token_to_mids.get(mtok, []):
                        rec = records_by_id[mid]
                        if m_item.get("title") and not rec.get("topic"):
                            rec["topic"] = m_item["title"]
                        if m_item.get("note_id") and not rec.get("note_id"):
                            rec["note_id"] = m_item["note_id"]
                        if arts.get("summary") and not rec.get("summary"):
                            rec["summary"] = arts["summary"]
                        if isinstance(arts.get("todos"), list) and arts["todos"]:
                            rec["todos"] = arts["todos"]
                        if isinstance(arts.get("chapters"), list) and arts["chapters"]:
                            rec["chapters"] = arts["chapters"]
                        if isinstance(arts.get("keywords"), list) and arts["keywords"]:
                            rec["keywords"] = arts["keywords"]
                        if include_transcript:
                            tr_text = _safe_str(arts.get("transcript"), MAX_TRANSCRIPT_CHARS)
                            if not tr_text and arts.get("transcript_file"):
                                tr_text = _read_contained_text(tmp_dir, str(arts["transcript_file"]))
                            if tr_text and not rec.get("transcript"):
                                rec["transcript"] = tr_text
                                rec["transcript_source"] = "minutes"
                        if include_transcript and not rec.get("transcript") and arts.get("transcript_file"):
                            rec["_minutes_state"] = "transient_error"
                            rec["_minutes_error"] = "unreadable_artifact"
                        else:
                            rec["_minutes_state"] = "ok"
                for mtok in requested_toks:
                    if mtok not in seen_toks:
                        for mid in token_to_mids.get(mtok, []):
                            rec = records_by_id[mid]
                            rec["_minutes_state"] = "transient_error"
                            rec["_minutes_error"] = "missing_in_response"

            all_tokens = list(token_to_mids.keys())
            for i in range(0, len(all_tokens), 20):
                if _budget_exceeded():
                    _record_budget_note("minutes_detail")
                    for rem_tok in all_tokens[i:]:
                        for mid in token_to_mids.get(rem_tok, []):
                            rec = records_by_id[mid]
                            rec["_minutes_state"] = "transient_error"
                            rec["_minutes_error"] = "wall_budget_reached"
                    break
                batch_toks = all_tokens[i : i + 20]
                rc, out, err = _run_lark_cli(
                    _build_minutes_cmd(batch_toks),
                    timeout_s=_capped_timeout(25.0),
                    cwd=tmp_dir,
                )
                min_items = _extract_list(_parse_cli_json(out), ["minutes", "items"])
                if rc == 0 and min_items is not None:
                    _apply_minutes_items(min_items, batch_toks)
                else:
                    reason = _classify_cli_error(rc, out, err)
                    if reason == "auth_required":
                        return [], True
                    if _is_revocation_reason(reason) and len(batch_toks) > 1:
                        for idx_t, single_tok in enumerate(batch_toks):
                            if _budget_exceeded():
                                _record_budget_note("minutes_detail")
                                for rem_tok in batch_toks[idx_t:]:
                                    for mid in token_to_mids.get(rem_tok, []):
                                        rec = records_by_id[mid]
                                        rec["_minutes_state"] = "transient_error"
                                        rec["_minutes_error"] = "wall_budget_reached"
                                break
                            s_rc, s_out, s_err = _run_lark_cli(
                                _build_minutes_cmd([single_tok]),
                                timeout_s=_capped_timeout(25.0),
                                cwd=tmp_dir,
                            )
                            s_items = _extract_list(_parse_cli_json(s_out), ["minutes", "items"])
                            if s_rc == 0 and s_items is not None:
                                _apply_minutes_items(s_items, [single_tok])
                            else:
                                s_reason = _classify_cli_error(s_rc, s_out, s_err)
                                if s_reason == "auth_required":
                                    return [], True
                                if _is_revocation_reason(s_reason):
                                    for mid in token_to_mids.get(single_tok, []):
                                        rec = records_by_id[mid]
                                        rec["transcript_revoked"] = True
                                        rec["transcript"] = ""
                                        rec["transcript_source"] = "revoked"
                                        rec["_minutes_state"] = "revoked"
                                        rec["_minutes_error"] = s_reason
                                else:
                                    if f"minutes_detail_skipped({s_reason})" not in notes:
                                        notes.append(f"minutes_detail_skipped({s_reason})")
                                    for mid in token_to_mids.get(single_tok, []):
                                        rec = records_by_id[mid]
                                        rec["_minutes_state"] = "transient_error"
                                        rec["_minutes_error"] = s_reason
                    elif _is_revocation_reason(reason):
                        for mtok in batch_toks:
                            for mid in token_to_mids.get(mtok, []):
                                rec = records_by_id[mid]
                                rec["transcript_revoked"] = True
                                rec["transcript"] = ""
                                rec["transcript_source"] = "revoked"
                                rec["_minutes_state"] = "revoked"
                                rec["_minutes_error"] = reason
                    else:
                        if f"minutes_detail_skipped({reason})" not in notes:
                            notes.append(f"minutes_detail_skipped({reason})")
                        for mtok in batch_toks:
                            for mid in token_to_mids.get(mtok, []):
                                rec = records_by_id[mid]
                                rec["_minutes_state"] = "transient_error"
                                rec["_minutes_error"] = reason

        # 6. Fetch Note details (`note +detail`), doc tokens, note body & unified/normal verbatim transcript
        if include_notes:
            for idx_m, mid in enumerate(ordered_ids):
                rec = records_by_id[mid]
                note_id = _safe_str(rec.get("note_id"), 128)
                if not note_id:
                    continue
                if not _is_safe_cli_id(note_id):
                    if "note_detail_skipped(invalid_id)" not in notes:
                        notes.append("note_detail_skipped(invalid_id)")
                    rec["_partial_error"] = "note_detail:invalid_id"
                    continue
                if _budget_exceeded():
                    _record_budget_note("notes")
                    for rem_mid in ordered_ids[idx_m:]:
                        rem_rec = records_by_id[rem_mid]
                        if _safe_str(rem_rec.get("note_id"), 128) and not rem_rec.get("transcript"):
                            rem_rec["_partial_error"] = "wall_budget_reached"
                    break
                rc, out, err = _run_lark_cli(
                    ["note", "+detail", "--as", "user", "--note-id", note_id, "--format", "json"],
                    timeout_s=_capped_timeout(15.0),
                )
                data = _unwrap_data(_parse_cli_json(out))
                if rc != 0 or not isinstance(data, dict):
                    reason = _classify_cli_error(rc, out, err)
                    if reason == "auth_required":
                        return [], True
                    if f"note_detail_skipped({reason})" not in notes:
                        notes.append(f"note_detail_skipped({reason})")
                    rec["_partial_error"] = f"note_detail:{reason}"
                    continue

                display_type = _safe_str(data.get("note_display_type"), 32).lower() or "unknown"
                rec["note_display_type"] = display_type
                for key in ("note_doc_token", "verbatim_doc_token", "note_doc_url", "verbatim_doc_url"):
                    if data.get(key):
                        rec[key] = data[key]
                if isinstance(data.get("shared_doc_tokens"), list):
                    rec["shared_doc_tokens"] = data["shared_doc_tokens"]

                # Fetch AI Note main markdown document if available
                note_doc_tok = _safe_str(rec.get("note_doc_token"), 128)
                if note_doc_tok and _DOC_TOKEN_RE.match(note_doc_tok):
                    if _budget_exceeded():
                        _record_budget_note("notes")
                        if not rec.get("transcript"):
                            rec["_partial_error"] = "wall_budget_reached"
                        for rem_mid in ordered_ids[idx_m + 1 :]:
                            rem_rec = records_by_id[rem_mid]
                            if _safe_str(rem_rec.get("note_id"), 128) and not rem_rec.get("transcript"):
                                rem_rec["_partial_error"] = "wall_budget_reached"
                        break
                    d_rc, d_out, d_err = _run_lark_cli(
                        [
                            "docs",
                            "+fetch",
                            "--as",
                            "user",
                            "--doc",
                            note_doc_tok,
                            "--doc-format",
                            "markdown",
                            "--format",
                            "json",
                        ],
                        timeout_s=_capped_timeout(20.0),
                    )
                    if d_rc == 0 and d_out.strip():
                        md_body, doc_title = _extract_doc_fetch_result(d_out)
                        if md_body:
                            rec["note_markdown"] = md_body
                        if doc_title:
                            rec["note_doc_title"] = doc_title
                    elif d_rc != 0:
                        reason = _classify_cli_error(d_rc, d_out, d_err)
                        if f"docs_fetch_skipped({reason})" not in notes:
                            notes.append(f"docs_fetch_skipped({reason})")

                # Route transcript strictly by `note_display_type` (never infer unified from empty token)
                if include_transcript and not rec.get("transcript") and not rec.get("transcript_revoked"):
                    if _budget_exceeded():
                        _record_budget_note("notes")
                        rec["_partial_error"] = "wall_budget_reached"
                        for rem_mid in ordered_ids[idx_m + 1 :]:
                            rem_rec = records_by_id[rem_mid]
                            if _safe_str(rem_rec.get("note_id"), 128) and not rem_rec.get("transcript"):
                                rem_rec["_partial_error"] = "wall_budget_reached"
                        break
                    if display_type == "unified":
                        (tmp_dir / "notes_out").mkdir(exist_ok=True)
                        rel_out = f"notes_out/{sha256_text(note_id)[:12]}.txt"
                        t_rc, t_out, t_err = _run_lark_cli(
                            [
                                "note",
                                "+transcript",
                                "--as",
                                "user",
                                "--note-id",
                                note_id,
                                "--transcript-format",
                                "plain_text",
                                "--output",
                                rel_out,
                                "--overwrite",
                            ],
                            timeout_s=_capped_timeout(25.0),
                            cwd=tmp_dir,
                        )
                        if t_rc == 0:
                            tr_text = _read_contained_text(tmp_dir, rel_out)
                            if not tr_text:
                                parsed_t = _parse_cli_json(t_out)
                                if isinstance(parsed_t, dict):
                                    td = _unwrap_data(parsed_t)
                                    if isinstance(td, dict) and td.get("output"):
                                        tr_text = _read_contained_text(tmp_dir, str(td["output"]))
                            if tr_text:
                                rec["transcript"] = tr_text
                                rec["transcript_source"] = "note_unified"
                        else:
                            reason = _classify_cli_error(t_rc, t_out, t_err)
                            if f"note_transcript_skipped({reason})" not in notes:
                                notes.append(f"note_transcript_skipped({reason})")
                            rec["_partial_error"] = f"note_transcript:{reason}"
                    else:
                        verb_tok = _safe_str(rec.get("verbatim_doc_token"), 128)
                        if verb_tok and _DOC_TOKEN_RE.match(verb_tok):
                            v_rc, v_out, v_err = _run_lark_cli(
                                [
                                    "docs",
                                    "+fetch",
                                    "--as",
                                    "user",
                                    "--doc",
                                    verb_tok,
                                    "--doc-format",
                                    "markdown",
                                    "--format",
                                    "json",
                                ],
                                timeout_s=_capped_timeout(20.0),
                            )
                            if v_rc == 0 and v_out.strip():
                                vb, _ = _extract_doc_fetch_result(v_out)
                                if vb:
                                    rec["transcript"] = vb
                                    rec["transcript_source"] = "note_verbatim"
                            elif v_rc != 0:
                                reason = _classify_cli_error(v_rc, v_out, v_err)
                                if f"verbatim_fetch_skipped({reason})" not in notes:
                                    notes.append(f"verbatim_fetch_skipped({reason})")
                                rec["_partial_error"] = f"verbatim_fetch:{reason}"

    return [records_by_id[mid] for mid in ordered_ids], auth_required


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "days_back": "14",
            "max_meetings": "30",
            "include_participants": True,
            "include_notes": True,
            "include_minutes": True,
            "include_transcript": True,
        }
    )

    if rt.is_fixture_mode:
        sample_path = rt.fixture_dir / "lark_meetings_sample.json"
        sample = json.loads(sample_path.read_text(encoding="utf-8"))
        raw_meetings = sample.get("meetings") if isinstance(sample, dict) else sample
        events = build_meeting_events(rt, raw_meetings or [])
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest, extra={"meetings": len(events)})
        return 0

    auth_ok, auth_reason = _check_lark_user_auth(timeout_s=10.0)
    if not auth_ok:
        if auth_reason == "cli_missing":
            hint = "未找到官方 lark-cli；请安装 lark-cli 并执行 `" + AUTH_LOGIN_HINT + "` 后重试。"
        elif auth_reason == "user_auth_missing":
            hint = "lark-cli 当前缺少用户态登录授权（仅 bot 或未登录），请在终端执行 `" + AUTH_LOGIN_HINT + "` 完成授权后重试。"
        else:
            hint = f"lark-cli 认证检查未就绪（{auth_reason}），请确认登录状态后重试：`lark-cli auth status --json`。"
        rt.emit_summary(
            status="not_configured",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=[hint],
            extra={"auth_state": auth_reason},
        )
        return 0

    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
    except ValueError:
        days_back = 14
    try:
        max_meetings = max(1, min(100, int(str(cfg.get("max_meetings") or "30").strip())))
    except ValueError:
        max_meetings = 30

    notes: List[str] = []
    checkpoint = rt.load_checkpoint()
    raw_delivered = checkpoint.get("delivered_transcripts")
    delivered_transcripts: Dict[str, Dict[str, Any]] = (
        {
            k: dict(v)
            for k, v in raw_delivered.items()
            if isinstance(k, str) and k and isinstance(v, dict)
        }
        if isinstance(raw_delivered, dict)
        else {}
    )
    raw_pending = checkpoint.get("pending_minutes_retry")
    pending_minutes_retry: Dict[str, Dict[str, Any]] = (
        {
            k: dict(v)
            for k, v in raw_pending.items()
            if isinstance(k, str) and k and isinstance(v, dict)
        }
        if isinstance(raw_pending, dict)
        else {}
    )
    records, auth_required = _fetch_live_meetings(
        days_back=days_back,
        max_meetings=max_meetings,
        include_participants=bool(cfg.get("include_participants", True)),
        include_notes=bool(cfg.get("include_notes", True)),
        include_minutes=bool(cfg.get("include_minutes", True)),
        include_transcript=bool(cfg.get("include_transcript", True)),
        notes=notes,
        pending_retries=pending_minutes_retry,
        delivered_transcripts=delivered_transcripts,
    )
    if auth_required and not records:
        rt.emit_summary(
            status="not_configured",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=[f"飞书用户态会议/妙记权限未授权或已过期，请执行 `{AUTH_LOGIN_HINT}` 后重试。"],
            extra={"auth_state": "auth_required"},
        )
        return 0

    now = now_ms()
    emit_records: List[Dict[str, Any]] = []
    preserved_count = 0
    revoked_count = 0
    for rec in records:
        mid = _safe_str(rec.get("meeting_id") or rec.get("id"), 128)
        mtok = _safe_str(rec.get("minute_token"), 128)
        m_state = str(rec.get("_minutes_state") or "")
        m_err = str(rec.get("_minutes_error") or "unknown")
        has_tr = bool(str(rec.get("transcript") or "").strip())
        is_revoked = _is_item_revoked(rec) or m_state == "revoked"

        if is_revoked:
            rec["transcript_revoked"] = True
            rec["transcript"] = ""
            rec["transcript_source"] = "revoked"
            emit_records.append(rec)
            if mid:
                delivered_transcripts.pop(mid, None)
                pending_minutes_retry.pop(mid, None)
            revoked_count += 1
            continue

        # Scope partial-failure preservation strictly to the failing meeting so one
        # meeting's note/detail error never drops unrelated transcriptless meetings.
        rec_partial_err = str(rec.get("_partial_error") or "")
        partial = m_state == "transient_error" or bool(rec_partial_err)
        if not has_tr and (partial or mid in delivered_transcripts):
            if mid:
                prev_retry = pending_minutes_retry.get(mid) or {}
                retry_reason = m_err if m_state == "transient_error" else (rec_partial_err or "transcript_missing")
                pending_minutes_retry[mid] = {
                    "minute_token": mtok or _safe_str(prev_retry.get("minute_token"), 128),
                    "reason": retry_reason,
                    "attempts": int(prev_retry.get("attempts") or 0) + 1,
                    "last_attempt_ms": now,
                }
            preserved_count += 1
            continue

        emit_records.append(rec)
        if mid and m_state == "ok":
            pending_minutes_retry.pop(mid, None)

    if preserved_count:
        notes.append(f"minutes_transcript_preserved({preserved_count})")

    events = build_meeting_events(rt, emit_records)
    ingest = rt.post_events(events)
    counts = [ingest.get(k, 0) for k in ("created", "updated", "existing", "deleted_skipped")]
    if (not all(type(n) is int and n >= 0 for n in counts) or sum(counts) != len(events)
            or ingest.get("failed") or ingest.get("error")):
        rt.emit_summary(status="degraded", notes=["incomplete_delivery"])
        return 0
    for ev in events:
        ctx = ev.get("context") if isinstance(ev.get("context"), dict) else {}
        mid = _safe_str(ctx.get("meeting_id"), 128)
        if not mid:
            continue
        if ctx.get("transcript_revoked") is True:
            delivered_transcripts.pop(mid, None)
            pending_minutes_retry.pop(mid, None)
        elif ctx.get("has_transcript") is True:
            delivered_transcripts[mid] = {
                "minute_token": _safe_str(ctx.get("minute_token"), 128),
                "transcript_source": _safe_str(ctx.get("transcript_source"), 40) or "minutes",
                "content_hash": _safe_str((ev.get("provenance") or {}).get("content_hash"), 32),
                "delivered_at_ms": now,
            }
            pending_minutes_retry.pop(mid, None)

    if len(delivered_transcripts) > 500:
        keep_keys = sorted(
            delivered_transcripts.keys(),
            key=lambda k: int(delivered_transcripts[k].get("delivered_at_ms") or 0),
            reverse=True,
        )[:500]
        delivered_transcripts = {k: delivered_transcripts[k] for k in keep_keys}
    if len(pending_minutes_retry) > 100:
        keep_keys = sorted(
            pending_minutes_retry.keys(),
            key=lambda k: int(pending_minutes_retry[k].get("last_attempt_ms") or 0),
            reverse=True,
        )[:100]
        pending_minutes_retry = {k: pending_minutes_retry[k] for k in keep_keys}

    rt.save_checkpoint(
        {
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
            "synced_meetings": len(events),
            "days_back": days_back,
            "delivered_transcripts": delivered_transcripts,
            "pending_minutes_retry": pending_minutes_retry,
        }
    )
    rt.emit_summary(
        status="degraded" if notes else "ok",
        ingest=ingest,
        notes=notes,
        extra={
            "meetings": len(events),
            "preserved_transcripts": preserved_count,
            "revoked_transcripts": revoked_count,
            "pending_minutes_retry": len(pending_minutes_retry),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
