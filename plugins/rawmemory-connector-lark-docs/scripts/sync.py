#!/usr/bin/env python3
"""Lark / Feishu Cloud Docs & Wiki read-only v2 connector (`docs.lark`).

Uses the official local `lark-cli` in strictly read-only `--as user` mode:
  - Discovers recently edited, commented/annotated, and opened docs via `lark-cli drive +search`
  - Discovers Wiki spaces & nodes via `lark-cli wiki +space-list` and `lark-cli wiki +node-list`
  - Incrementally fetches Markdown body via `lark-cli docs +fetch --doc-format markdown --detail simple`
    only for new or upstream-edited Docx/Doc records (bounded per sync)
  - Strictly distinguishes signal strength (`passive` vs `reference` vs `annotated` vs `authored` vs `published`)
    and `artifact_stage` (`viewed` / `draft` / `annotated` / `edited` / `published`)
  - Emits cross-source anchors (`doc:lark:<tok>`, `wiki_node:<tok>`, `wiki_space:<id>`, canonical URL,
    referenced Lark doc tokens) and deterministic 16-hex `provenance.content_hash` for 3-pass updates
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    publication_declared,
    PluginRuntime,
    is_low_signal_empty,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-lark-docs"
SOURCE_NS = "docs.lark"
DEFAULT_PRIVACY = "local_only"
PARSER_VERSION = 1
MAX_CHECKPOINT_DOCS = 15000
MAX_WIKI_SPACES = 10

FETCHABLE_DOC_TYPES = frozenset({"doc", "docx"})
HIGH_SIGNAL_TITLE_TOKENS = frozenset(
    {
        "rfc",
        "adr",
        "spec",
        "architecture",
        "proposal",
        "design",
        "roadmap",
        "decision",
        "postmortem",
        "review",
        "summary",
        "plan",
        "playbook",
        "handbook",
        "strategy",
        "okrs",
        "okr",
        "方案",
        "架构",
        "决策",
        "复盘",
        "总结",
        "规划",
        "设计",
        "评审",
        "手册",
        "规范",
    }
)
DRAFT_TITLE_TOKENS = frozenset({"draft", "wip", "scratch", "tmp", "temp", "草稿", "初稿", "暂存", "待整理"})

LARK_DOC_URL_TOKEN_RE = re.compile(
    r"https?://[^\s)\]>\"']+/(?:docx|docs|wiki|sheets|base|bitable|slides|mindnotes)/([A-Za-z0-9_-]{8,48})"
)
INLINE_TAG_RE = re.compile(r"(?:^|[\s(])#([A-Za-z0-9_\-/\u4e00-\u9fff]{1,48})")
WIKILINK_RE = re.compile(r"\[\[([^\[\]|#\n]+)(?:#[^\[\]|\n]*)?(?:\|[^\[\]\n]*)?\]\]")
XML_TAG_RE = re.compile(r"<[^>]+>")
HIGHLIGHT_TAG_RE = re.compile(r"</?hb?>", re.I)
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


def _parse_cli_json(stdout: str) -> Any:
    """Parse JSON from `lark-cli` stdout while skipping diagnostic prefix lines like `[lark-cli] [WARN]`."""
    text = (stdout or "").lstrip("\ufeff").strip()
    if not text:
        return None
    start = re.search(r"(?m)^[ \t]*(?:\{|\[(?![A-Za-z_ -]+\]))", text)
    if not start:
        return None
    try:
        return json.loads(text[start.start() :])
    except ValueError:
        return None


def _extract_list(payload: Any, keys: Sequence[str]) -> Optional[List[Dict[str, Any]]]:
    """Keep a valid empty page distinct from a malformed or error CLI payload."""
    if isinstance(payload, dict):
        if payload.get("error") or payload.get("code") not in (None, 0, "0") or payload.get("ok") is False:
            return None
        inner = payload.get("data", payload)
        if isinstance(inner, dict):
            for k in keys:
                if isinstance(inner.get(k), list):
                    inner = inner[k]
                    break
            else:
                return None
        payload = inner
    if isinstance(payload, list) and all(isinstance(r, dict) for r in payload):
        return payload
    return None


def _classify_cli_error(rc: int, stdout: str, stderr: str) -> str:
    """Return a clean, PII-free error classification from `lark-cli` output."""
    for parsed in (_parse_cli_json(stderr), _parse_cli_json(stdout)):
        if not isinstance(parsed, dict):
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            etype = str(err.get("type") or "").strip().lower()
            emsg = str(err.get("message") or "").strip().lower()
            if etype == "authentication" or "need_user_authorization" in emsg or "unauthorized" in emsg or "no token" in emsg:
                return "auth_required"
            if etype in {"permission", "validation", "network", "rate_limit"}:
                return f"error:{etype}(rc={rc})"
        msg = str(parsed.get("msg") or parsed.get("message") or "").strip().lower()
        if "unauthorized" in msg or "need_user_authorization" in msg or "token" in msg and "invalid" in msg:
            return "auth_required"
    combined_low = (stderr or "").lower()
    if "auth login" in combined_low or "user identity: missing" in combined_low or "no token in keychain" in combined_low:
        return "auth_required"
    if rc == 124:
        return "timeout"
    return f"rc={rc}" if rc else "invalid_response"


def _time_field_ms(raw: Any, fallback_ms: int = 0) -> int:
    if isinstance(raw, dict):
        for k in ("timestamp", "edit_time", "update_time", "time", "date", "iso"):
            if raw.get(k):
                return parse_iso_to_ms(raw[k], fallback_ms)
    return parse_iso_to_ms(raw, fallback_ms)


def _canonical_doc_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        return ""
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return ""
        return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), "", ""))
    except ValueError:
        return ""


def _tokenize_title(title: str, space_name: str = "") -> set:
    tokens = set()
    for text in (title, space_name):
        for tok in re.split(r"[^a-zA-Z0-9\u4e00-\u9fff]+", (text or "").lower()):
            if tok:
                tokens.add(tok)
    return tokens


def _redact_inline_secrets(text: str) -> Tuple[str, bool]:
    found = False
    out = text
    for pat in INLINE_SECRET_PATTERNS:
        if pat.search(out):
            found = True
            out = pat.sub("[REDACTED_SECRET]", out)
    return out, found


def _extract_fetch_body(payload: Any) -> Tuple[str, Optional[int]]:
    """Extract Markdown/plain text and optional revision_id from `lark-cli docs +fetch` JSON.

    Supports both `{"ok": true, "data": {"document": {"content": "...", "revision_id": 12}}}`
    (current `lark-cli` schema) and flat `{"data": {"markdown": "..."}}` shapes.
    """
    if not isinstance(payload, dict):
        return "", None
    if payload.get("error") or payload.get("code") not in (None, 0, "0") or payload.get("ok") is False:
        return "", None
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    doc_obj = data.get("document") if isinstance(data.get("document"), dict) else data
    raw_text = ""
    for container in (doc_obj, data):
        for key in ("markdown", "content", "text", "body"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                raw_text = val.strip()
                break
        if raw_text:
            break
    if not raw_text:
        return "", None
    # If CLI returned XML fallback, strip tags conservatively while keeping readable text
    if raw_text.startswith("<") and ("</p>" in raw_text or "</title>" in raw_text or "</fragment>" in raw_text):
        raw_text = re.sub(r"\n{3,}", "\n\n", XML_TAG_RE.sub("\n", raw_text)).strip()
    rev_raw = doc_obj.get("revision_id")
    if rev_raw is None:
        rev_raw = doc_obj.get("revision") if doc_obj.get("revision") is not None else data.get("revision_id")
    rev_id: Optional[int] = None
    if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 0:
        rev_id = rev_raw
    elif isinstance(rev_raw, str) and rev_raw.isdigit():
        rev_id = int(rev_raw)
    return raw_text, rev_id


def _clean_highlighted(raw: Any) -> str:
    s = str(raw or "").strip()
    return HIGHLIGHT_TAG_RE.sub("", s).strip() if s else ""


def normalize_doc_item(
    item: Dict[str, Any],
    *,
    channel: str,
    space_name: str = "",
) -> Optional[Dict[str, Any]]:
    """Normalize search result (`drive +search` / Search v2) or wiki node into a unified record."""
    rmeta = item.get("result_meta") if isinstance(item.get("result_meta"), dict) else {}
    obj_token = str(
        item.get("obj_token")
        or item.get("docs_token")
        or item.get("doc_token")
        or item.get("entity_token")
        or item.get("file_token")
        or item.get("token")
        or item.get("document_id")
        or rmeta.get("obj_token")
        or rmeta.get("docs_token")
        or rmeta.get("token")
        or ""
    ).strip()
    node_token = str(item.get("node_token") or rmeta.get("node_token") or "").strip()
    raw_title = (
        _clean_highlighted(item.get("title"))
        or _clean_highlighted(item.get("name"))
        or _clean_highlighted(item.get("title_highlighted"))
        or _clean_highlighted(rmeta.get("title"))
    )
    if not obj_token and not node_token:
        if not raw_title:
            return None
        obj_token = sha256_text(f"{channel}:{raw_title}")[:24]

    canonical_key = obj_token or f"wiki:{node_token}"
    meta_doc_type = rmeta.get("doc_types") or rmeta.get("doc_type") or rmeta.get("obj_type")
    if isinstance(meta_doc_type, list):
        meta_doc_type = next((str(x).strip() for x in meta_doc_type if str(x).strip()), "")
    doc_type = str(
        item.get("obj_type")
        or item.get("docs_type")
        or item.get("doc_type")
        or meta_doc_type
        or item.get("type")
        or ("wiki" if node_token else "docx")
    ).strip().lower()
    title = raw_title
    url = _canonical_doc_url(
        str(item.get("url") or item.get("doc_url") or item.get("link") or rmeta.get("url") or "")
    )
    space_id = str(item.get("space_id") or rmeta.get("space_id") or "").strip()
    parent_node_token = str(item.get("parent_node_token") or rmeta.get("parent_node_token") or "").strip()
    snippet = (
        _clean_highlighted(item.get("snippet"))
        or _clean_highlighted(item.get("summary"))
        or _clean_highlighted(item.get("summary_highlighted"))
        or _clean_highlighted(item.get("abstract"))
    )

    edit_ms = _time_field_ms(
        item.get("obj_edit_time")
        or item.get("edit_time")
        or item.get("edit_time_iso")
        or item.get("update_time")
        or item.get("update_time_iso")
        or item.get("updated_at")
        or item.get("my_edit_time")
        or rmeta.get("update_time")
        or rmeta.get("update_time_iso")
        or rmeta.get("edit_time")
        or rmeta.get("edit_time_iso"),
        0,
    )
    open_ms = _time_field_ms(
        item.get("open_time")
        or item.get("open_time_iso")
        or item.get("my_open_time")
        or rmeta.get("open_time")
        or rmeta.get("open_time_iso"),
        0,
    )
    create_ms = _time_field_ms(
        item.get("node_create_time")
        or item.get("obj_create_time")
        or item.get("create_time")
        or item.get("create_time_iso")
        or item.get("created_at")
        or rmeta.get("create_time")
        or rmeta.get("create_time_iso"),
        0,
    )
    comment_ms = _time_field_ms(
        item.get("comment_time")
        or item.get("comment_time_iso")
        or item.get("my_comment_time")
        or rmeta.get("comment_time"),
        0,
    )
    best_ts = max(edit_ms, comment_ms, open_ms, create_ms)

    return {
        "canonical_key": canonical_key,
        "obj_token": obj_token,
        "node_token": node_token,
        "parent_node_token": parent_node_token,
        "space_id": space_id,
        "space_name": str(item.get("space_name") or space_name or "").strip(),
        "doc_type": doc_type,
        "title": title,
        "url": url,
        "snippet": snippet,
        "edit_ms": edit_ms,
        "comment_ms": comment_ms,
        "open_ms": open_ms,
        "create_ms": create_ms,
        "best_ts": best_ts,
        "channels": {channel},
        "owner_id": str(item.get("owner_id") or item.get("creator_id") or "").strip(),
        "project_hint": str(item.get("project") or item.get("project_hint") or "").strip(),
        "body_markdown": str(item.get("markdown") or item.get("body") or "").strip(),
        "revision_id": item.get("revision_id"),
    }


def merge_doc_records(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge duplicate doc/wiki discoveries by canonical token, preserving highest-signal provenance."""
    merged: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        key = rec["canonical_key"]
        existing = merged.get(key)
        if existing is None:
            merged[key] = {**rec, "channels": set(rec["channels"])}
            continue
        existing["channels"].update(rec["channels"])
        for field in ("obj_token", "node_token", "parent_node_token", "space_id", "space_name", "title", "url", "owner_id", "project_hint"):
            if not existing.get(field) and rec.get(field):
                existing[field] = rec[field]
        if existing.get("doc_type") in {"", "wiki"} and rec.get("doc_type") not in {"", "wiki"}:
            existing["doc_type"] = rec["doc_type"]
        if len(rec.get("snippet") or "") > len(existing.get("snippet") or ""):
            existing["snippet"] = rec["snippet"]
        if len(rec.get("body_markdown") or "") > len(existing.get("body_markdown") or ""):
            existing["body_markdown"] = rec["body_markdown"]
        if rec.get("revision_id") is not None:
            existing["revision_id"] = rec["revision_id"]
        for ts_field in ("edit_ms", "comment_ms", "open_ms", "create_ms", "best_ts"):
            existing[ts_field] = max(int(existing.get(ts_field) or 0), int(rec.get(ts_field) or 0))
    out = list(merged.values())
    out.sort(key=lambda r: (-int(r.get("best_ts") or 0), str(r["canonical_key"])))
    return out


def classify_lark_doc_signal(rec: Dict[str, Any], body_text: str) -> Tuple[str, str, str]:
    """Classify a merged Lark doc/wiki record into `(signal_hint, signal_strength, artifact_stage)`."""
    channels = set(rec.get("channels") or ())
    tokens = _tokenize_title(str(rec.get("title") or ""), str(rec.get("space_name") or ""))
    in_wiki = "wiki_node" in channels or bool(rec.get("node_token") or rec.get("space_id"))
    is_edited = "edited" in channels
    is_commented = "commented" in channels
    is_draft = bool(tokens & DRAFT_TITLE_TOKENS)
    is_high_title = bool(tokens & HIGH_SIGNAL_TITLE_TOKENS)

    # A wiki can hold drafts. Edits, comments and views prove only those actions.
    if publication_declared(rec):
        stage = "published"
        strength = "published"
        hint = "high"
    elif is_edited:
        stage = "draft" if is_draft else "edited"
        strength = "authored"
        hint = "high" if (is_high_title or len(body_text) >= 600) else "normal"
    elif is_commented:
        stage = "annotated"
        strength = "annotated"
        hint = "high"
    elif in_wiki:
        stage = "viewed"
        strength = "reference"
        hint = "high" if is_high_title else "normal"
    else:
        # Opened-only passive reading signal
        stage = "viewed"
        strength = "passive"
        hint = "low"
    return hint, strength, stage


def build_lark_doc_event(
    rt: PluginRuntime,
    rec: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Build a schema-valid v2 `docs.lark` event with cross-source anchors and signal grading."""
    now = now_override if now_override is not None else now_ms()
    canonical_key = str(rec["canonical_key"])
    obj_token = str(rec.get("obj_token") or "")
    node_token = str(rec.get("node_token") or "")
    space_id = str(rec.get("space_id") or "")
    space_name = str(rec.get("space_name") or "")
    doc_type = str(rec.get("doc_type") or "docx")
    title = str(rec.get("title") or "").strip() or f"Lark {doc_type} ({canonical_key[:12]})"
    source_id = f"lark_doc:{canonical_key}"

    t_start = int(rec.get("best_ts") or 0) or rt.first_seen_ms(source_id, now)
    body_md = str(rec.get("body_markdown") or "").strip()
    snippet = str(rec.get("snippet") or "").strip()
    has_full_body = bool(body_md)

    header_bits = [f"[{doc_type}]"]
    if space_name:
        header_bits.append(f"[Wiki: {space_name}]")
    header_line = " ".join(header_bits) + f" {title}"
    if body_md:
        raw_text = body_md
    elif snippet:
        raw_text = f"{header_line}\n\n{snippet}"
    else:
        raw_text = header_line

    title, sec_title = _redact_inline_secrets(title)
    raw_text, sec_body = _redact_inline_secrets(raw_text)
    secret_redacted = sec_title or sec_body
    if is_low_signal_empty(title, raw_text):
        return None

    signal_hint, signal_strength, artifact_stage = classify_lark_doc_signal(rec, raw_text)
    channels_sorted = sorted(str(c) for c in (rec.get("channels") or ()))

    # Extract cross-source anchors (canonical doc token, wiki node/space, canonical URL, referenced docs, tags)
    anchors: List[str] = [
        f"doc:lark:{obj_token or canonical_key}",
        f"doc_type:{doc_type}",
        f"stage:{artifact_stage}",
        f"signal:{signal_strength}",
    ]
    if node_token:
        anchors.append(f"wiki_node:{node_token}")
    if space_id:
        anchors.append(f"wiki_space:{space_id}")
    if rec.get("url"):
        anchors.append(f"url:{rec['url']}")

    ref_tokens = sorted(
        {
            m.group(1)
            for m in LARK_DOC_URL_TOKEN_RE.finditer(raw_text)
            if m.group(1) and m.group(1) not in {obj_token, node_token}
        }
    )[:15]
    anchors.extend(f"ref_doc:lark:{tok}" for tok in ref_tokens)

    inline_tags = sorted({m.group(1).strip() for m in INLINE_TAG_RE.finditer(raw_text) if m.group(1).strip()})[:15]
    wikilinks = sorted({m.group(1).strip() for m in WIKILINK_RE.finditer(raw_text) if m.group(1).strip()})[:15]
    anchors.extend(f"link:{w}" for w in wikilinks[:10])

    tags = sorted(
        {
            "lark",
            doc_type,
            artifact_stage,
            *(["wiki"] if (node_token or space_id or "wiki_node" in channels_sorted) else []),
            *inline_tags,
        }
    )

    project_hint = str(rec.get("project_hint") or "").strip() or (space_name if space_name and space_name.lower() != "my_library" else None)
    kind = "wiki_node" if (node_token or "wiki_node" in channels_sorted) else "cloud_doc"

    canonical_doc_id = obj_token or canonical_key
    ev_context: Dict[str, Any] = {
        "surface": "wiki" if kind == "wiki_node" else "docs",
        "doc_type": doc_type,
        "doc_id": canonical_doc_id,
        "obj_token": canonical_doc_id,
        "interaction_signals": channels_sorted,
        "signal_strength": signal_strength,
        "artifact_stage": artifact_stage,
        "has_full_body": has_full_body,
    }
    if node_token:
        ev_context["node_token"] = node_token
    if rec.get("parent_node_token"):
        ev_context["parent_node_token"] = rec["parent_node_token"]
    if space_id:
        ev_context["space_id"] = space_id
    if space_name:
        ev_context["space_name"] = space_name
    if rec.get("edit_ms"):
        ev_context["edit_time_ms"] = int(rec["edit_ms"])
    if rec.get("open_ms"):
        ev_context["open_time_ms"] = int(rec["open_ms"])
    if rec.get("comment_ms"):
        ev_context["comment_time_ms"] = int(rec["comment_ms"])
    if rec.get("revision_id") is not None:
        ev_context["revision_id"] = rec["revision_id"]
    if ref_tokens:
        ev_context["referenced_doc_tokens"] = ref_tokens

    extra_content: Dict[str, Any] = {
        "doc_type": doc_type,
        "obj_token": obj_token or canonical_key,
    }
    if rec.get("url"):
        extra_content["url"] = rec["url"]
    if ref_tokens:
        extra_content["referenced_doc_tokens"] = ref_tokens
    if wikilinks:
        extra_content["wikilinks"] = wikilinks

    ev = rt.make_event(
        kind=kind,
        t_start=t_start,
        source_id=source_id,
        title=title,
        text=raw_text,
        actor="owner" if ("edited" in channels_sorted or "commented" in channels_sorted) else "lark_workspace",
        project=project_hint,
        project_hint=project_hint,
        signal_hint=signal_hint,
        tags=tags,
        extra_content=extra_content,
        context=ev_context,
        anchors=anchors,
        locator=rec.get("url") or f"lark://docs/{obj_token or canonical_key}",
        privacy_tier="local_only",
        pii_tags=["secret_redacted"] if secret_redacted else [],
        content_hash_extra={
            "doc_type": doc_type,
            "node_token": node_token,
            "space_id": space_id,
            "channels": channels_sorted,
            "signal_strength": signal_strength,
            "artifact_stage": artifact_stage,
            "revision_id": rec.get("revision_id"),
            "has_full_body": has_full_body,
            "open_time_ms": int(rec.get("open_ms") or 0),
        },
    )
    if secret_redacted:
        ev["privacy"]["tier"] = "local_only"
    return ev


_SAFE_LARK_CLI_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _ensure_lark_cli_env() -> None:
    os.environ.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    os.environ.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    os.environ.setdefault("LARK_CLI_NO_PROXY_WARN", "1")


def _check_user_auth_status() -> Tuple[bool, Optional[str]]:
    """Fast non-blocking check whether `lark-cli` has an active user OAuth token."""
    _ensure_lark_cli_env()
    rc, out, err = run_cmd_safe(["lark-cli", "auth", "status", "--json"], timeout_s=6.0)
    parsed = _parse_cli_json(out)
    if isinstance(parsed, dict):
        identities = parsed.get("identities")
        if isinstance(identities, dict):
            user_id = identities.get("user")
            if isinstance(user_id, dict):
                if user_id.get("available") is True or str(user_id.get("status") or "").lower() == "ready":
                    return True, None
                return False, "auth_required"
    if rc != 0:
        reason = _classify_cli_error(rc, out, err)
        if reason == "auth_required":
            return False, "auth_required"
    # Fall through to actual user call if older lark-cli omits `auth status` schema
    return True, None


def _run_drive_search(flag: str, since_arg: str, sort: str, page_size: int) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    _ensure_lark_cli_env()
    rc, out, err = run_cmd_safe(
        [
            "lark-cli",
            "drive",
            "+search",
            "--as",
            "user",
            "--query",
            "",
            flag,
            since_arg,
            "--sort",
            sort,
            "--page-size",
            str(max(1, min(20, page_size))),
            "--format",
            "json",
        ],
        timeout_s=15.0,
    )
    items = _extract_list(_parse_cli_json(out), ["results", "items", "docs_entities", "files", "entities"])
    if rc == 0 and items is not None:
        return items, None
    return None, _classify_cli_error(rc, out, err)


def _fetch_wiki_spaces() -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    _ensure_lark_cli_env()
    rc, out, err = run_cmd_safe(
        ["lark-cli", "wiki", "+space-list", "--as", "user", "--page-size", "50", "--format", "json"],
        timeout_s=15.0,
    )
    items = _extract_list(_parse_cli_json(out), ["items", "spaces"])
    if rc == 0 and items is not None:
        return items, None
    return None, _classify_cli_error(rc, out, err)


def _fetch_wiki_nodes(space_id: str) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    _ensure_lark_cli_env()
    clean_sid = str(space_id or "").strip()
    if not _SAFE_LARK_CLI_ID_RE.match(clean_sid):
        return None, "invalid_id"
    rc, out, err = run_cmd_safe(
        [
            "lark-cli",
            "wiki",
            "+node-list",
            "--as",
            "user",
            "--space-id",
            clean_sid,
            "--page-size",
            "50",
            "--format",
            "json",
        ],
        timeout_s=15.0,
    )
    items = _extract_list(_parse_cli_json(out), ["items", "nodes"])
    if rc == 0 and items is not None:
        return items, None
    return None, _classify_cli_error(rc, out, err)


def _fetch_doc_markdown(token: str) -> Tuple[str, Optional[int], Optional[str]]:
    _ensure_lark_cli_env()
    clean_tok = str(token or "").strip()
    if not _SAFE_LARK_CLI_ID_RE.match(clean_tok):
        return "", None, "invalid_id"
    rc, out, err = run_cmd_safe(
        [
            "lark-cli",
            "docs",
            "+fetch",
            "--as",
            "user",
            "--doc",
            clean_tok,
            "--doc-format",
            "markdown",
            "--detail",
            "simple",
            "--format",
            "json",
        ],
        timeout_s=15.0,
    )
    parsed = _parse_cli_json(out)
    if rc == 0 and parsed is not None:
        text, rev_id = _extract_fetch_body(parsed)
        if text:
            return text, rev_id, None
        return "", rev_id, None
    return "", None, _classify_cli_error(rc, out, err)


def _parse_bool(val: Any, default: bool = True) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() not in {"false", "0", "no", "off"}


def main() -> int:
    t0 = time.monotonic()
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "days_back": "14",
            "sync_edited_docs": True,
            "sync_commented_docs": True,
            "sync_opened_docs": True,
            "sync_wiki_spaces": True,
            "wiki_space_ids": [],
            "include_my_library": True,
            "fetch_doc_body": True,
            "max_docs_per_sync": "40",
            "max_body_fetches_per_sync": "15",
        }
    )

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "lark_docs_sample.json").read_text(encoding="utf-8"))
        raw_records: List[Dict[str, Any]] = []
        space_names = {
            str(sp.get("space_id") or ""): str(sp.get("name") or "")
            for sp in (sample.get("wiki_spaces") or [])
            if isinstance(sp, dict)
        }
        doc_bodies = sample.get("doc_bodies") if isinstance(sample.get("doc_bodies"), dict) else {}
        for channel, key in (
            ("edited", "edited_docs"),
            ("commented", "commented_docs"),
            ("opened", "opened_docs"),
            ("wiki_node", "wiki_nodes"),
        ):
            for item in sample.get(key) or []:
                if not isinstance(item, dict):
                    continue
                sid = str(item.get("space_id") or "")
                rec = normalize_doc_item(item, channel=channel, space_name=space_names.get(sid, ""))
                if rec is not None:
                    tok = rec.get("obj_token") or rec["canonical_key"]
                    if tok in doc_bodies and not rec.get("body_markdown"):
                        body_entry = doc_bodies[tok]
                        if isinstance(body_entry, dict):
                            rec["body_markdown"] = str(body_entry.get("markdown") or body_entry.get("content") or "")
                            if body_entry.get("revision_id") is not None:
                                rec["revision_id"] = body_entry["revision_id"]
                        elif isinstance(body_entry, str):
                            rec["body_markdown"] = body_entry
                    raw_records.append(rec)
        merged = merge_doc_records(raw_records)
        events = [ev for rec in merged if (ev := build_lark_doc_event(rt, rec)) is not None]
        ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("lark-cli"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未找到 lark-cli；请安装官方 lark-cli 并运行 `lark-cli auth login` 后重试。"],
        )
        return 0

    auth_ok, auth_reason = _check_user_auth_status()
    if not auth_ok and auth_reason == "auth_required":
        rt.emit_summary(
            status="auth_required",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["飞书用户态未授权或已过期，请在终端执行 `lark-cli auth login` 完成授权后重试。"],
        )
        return 0

    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
    except ValueError:
        days_back = 14
    try:
        max_docs = max(1, min(200, int(str(cfg.get("max_docs_per_sync") or "40").strip())))
    except ValueError:
        max_docs = 40
    try:
        max_fetches = max(0, min(50, int(str(cfg.get("max_body_fetches_per_sync") or "15").strip())))
    except ValueError:
        max_fetches = 15

    ckpt = rt.load_checkpoint()
    seen_docs: Dict[str, Dict[str, Any]] = (
        dict(ckpt.get("seen_docs") or {}) if isinstance(ckpt.get("seen_docs"), dict) else {}
    )
    if ckpt.get("parser_version") != PARSER_VERSION:
        seen_docs.clear()

    raw_records = []
    notes: List[str] = []
    counts = {"edited": 0, "commented": 0, "opened": 0, "wiki_nodes": 0, "body_fetched": 0}
    auth_needed = False
    degraded = False

    if _parse_bool(cfg.get("sync_edited_docs"), True):
        items, err = _run_drive_search("--edited-since", f"{days_back}d", "edit_time", min(20, max_docs))
        if err == "auth_required":
            auth_needed = True
        elif err:
            degraded = True
            notes.append(f"edited_docs_skipped({err})")
        elif items is not None:
            for item in items:
                rec = normalize_doc_item(item, channel="edited")
                if rec is not None:
                    raw_records.append(rec)
                    counts["edited"] += 1

    if _parse_bool(cfg.get("sync_commented_docs"), True) and not auth_needed:
        items, err = _run_drive_search("--commented-since", f"{days_back}d", "edit_time", min(20, max_docs))
        if err == "auth_required":
            auth_needed = True
        elif err:
            degraded = True
            notes.append(f"commented_docs_skipped({err})")
        elif items is not None:
            for item in items:
                rec = normalize_doc_item(item, channel="commented")
                if rec is not None:
                    raw_records.append(rec)
                    counts["commented"] += 1

    if _parse_bool(cfg.get("sync_opened_docs"), True) and not auth_needed:
        items, err = _run_drive_search("--opened-since", f"{days_back}d", "open_time", min(15, max_docs))
        if err == "auth_required":
            auth_needed = True
        elif err:
            degraded = True
            notes.append(f"opened_docs_skipped({err})")
        elif items is not None:
            for item in items:
                rec = normalize_doc_item(item, channel="opened")
                if rec is not None:
                    raw_records.append(rec)
                    counts["opened"] += 1

    if _parse_bool(cfg.get("sync_wiki_spaces"), True) and not auth_needed:
        explicit_spaces = parse_csv_list(cfg.get("wiki_space_ids"))
        spaces_to_scan: List[Tuple[str, str]] = []
        if explicit_spaces:
            spaces_to_scan = [(sid, "") for sid in explicit_spaces[:MAX_WIKI_SPACES]]
        else:
            sp_items, err = _fetch_wiki_spaces()
            if err == "auth_required":
                auth_needed = True
            elif err:
                degraded = True
                notes.append(f"wiki_spaces_skipped({err})")
            elif sp_items is not None:
                for sp in sp_items[:MAX_WIKI_SPACES]:
                    sid = str(sp.get("space_id") or "").strip()
                    if sid:
                        spaces_to_scan.append((sid, str(sp.get("name") or "").strip()))
            if not auth_needed and _parse_bool(cfg.get("include_my_library"), True):
                if all(sid != "my_library" for sid, _ in spaces_to_scan):
                    spaces_to_scan.append(("my_library", "my_library"))

        for sid, sname in spaces_to_scan:
            if time.monotonic() - t0 > 14.0:
                degraded = True
                notes.append("wiki_scan_time_budget_reached")
                break
            nodes, err = _fetch_wiki_nodes(sid)
            if err == "auth_required":
                auth_needed = True
                break
            if err:
                # Personal library may not exist for every workspace; treat missing my_library softly
                if sid != "my_library":
                    degraded = True
                    notes.append(f"wiki_nodes_skipped({err})")
                continue
            for node in nodes or []:
                rec = normalize_doc_item(node, channel="wiki_node", space_name=sname)
                if rec is not None:
                    raw_records.append(rec)
                    counts["wiki_nodes"] += 1

    if auth_needed and not raw_records:
        rt.emit_summary(
            status="auth_required",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["飞书用户态未授权或已过期，请在终端执行 `lark-cli auth login` 完成授权后重试。"],
        )
        return 0

    merged = merge_doc_records(raw_records)[:max_docs]
    fetch_body_enabled = _parse_bool(cfg.get("fetch_doc_body"), True)
    events: List[Dict[str, Any]] = []
    skipped_unchanged = 0
    fetches_done = 0

    for rec in merged:
        source_id = f"lark_doc:{rec['canonical_key']}"
        prev = seen_docs.get(source_id) if isinstance(seen_docs.get(source_id), dict) else None
        channels_sorted = sorted(str(c) for c in rec.get("channels") or ())
        edit_ms = int(rec.get("edit_ms") or 0)
        open_ms = int(rec.get("open_ms") or 0)
        comment_ms = int(rec.get("comment_ms") or 0)
        best_ts = int(rec.get("best_ts") or 0)

        # Skip unchanged docs that already synced with matching timestamps & channels
        # (track edit_ms, open_ms, comment_ms, and best_ts so re-opens advance even if edit_ms is unchanged).
        same_ts = (
            prev is not None
            and best_ts > 0
            and int(prev.get("edit_ms") or 0) == edit_ms
            and int(prev.get("open_ms") or 0) == open_ms
            and int(prev.get("comment_ms") or 0) == comment_ms
            and int(prev.get("best_ts") or 0) == best_ts
        )
        if (
            prev is not None
            and same_ts
            and list(prev.get("channels") or []) == channels_sorted
            and prev.get("content_hash")
            and (not fetch_body_enabled or rec["doc_type"] not in FETCHABLE_DOC_TYPES or bool(prev.get("has_body")))
        ):
            skipped_unchanged += 1
            continue

        # Incrementally fetch Markdown body for Docx/Doc when enabled and within budget
        fetch_token = str(rec.get("obj_token") or "")
        if (
            not auth_needed
            and fetch_body_enabled
            and fetch_token
            and rec["doc_type"] in FETCHABLE_DOC_TYPES
            and fetches_done < max_fetches
            and time.monotonic() - t0 < 20.0
        ):
            md_text, rev_id, f_err = _fetch_doc_markdown(fetch_token)
            fetches_done += 1
            if f_err == "auth_required":
                auth_needed = True
                degraded = True
            elif f_err:
                degraded = True
                notes.append(f"doc_fetch_skipped({f_err})")
            elif md_text:
                rec["body_markdown"] = md_text
                if rev_id is not None:
                    rec["revision_id"] = rev_id
                counts["body_fetched"] += 1

        ev = build_lark_doc_event(rt, rec)
        if ev is None:
            continue
        ev_hash = str((ev.get("provenance") or {}).get("content_hash") or "")
        if prev is not None and ev_hash and prev.get("content_hash") == ev_hash:
            seen_docs[source_id] = {
                "edit_ms": edit_ms,
                "open_ms": open_ms,
                "comment_ms": comment_ms,
                "best_ts": best_ts,
                "channels": channels_sorted,
                "content_hash": ev_hash,
                "has_body": bool(rec.get("body_markdown")),
                "seen_at_ms": now_ms(),
            }
            skipped_unchanged += 1
            continue

        events.append(ev)
        seen_docs[source_id] = {
            "edit_ms": edit_ms,
            "open_ms": open_ms,
            "comment_ms": comment_ms,
            "best_ts": best_ts,
            "channels": channels_sorted,
            "content_hash": ev_hash,
            "has_body": bool(rec.get("body_markdown")),
            "seen_at_ms": now_ms(),
        }

    ingest = rt.post_events(events, chunk_size=40, timeout_s=15.0)
    if len(seen_docs) > MAX_CHECKPOINT_DOCS:
        newest = sorted(
            seen_docs.items(),
            key=lambda kv: int((kv[1] or {}).get("seen_at_ms") or 0),
            reverse=True,
        )[:MAX_CHECKPOINT_DOCS]
        seen_docs = dict(newest)

    rt.save_checkpoint(
        {
            "last_sync_ms": ckpt.get("last_sync_ms", 0) if (degraded or auth_needed) else now_ms(),
            "parser_version": PARSER_VERSION,
            "seen_docs": seen_docs,
            "counts": counts,
        }
    )
    if auth_needed:
        degraded = True
        notes.insert(0, "飞书用户态未授权或已过期，请在终端执行 `lark-cli auth login` 完成授权后重试。")

    rt.emit_summary(
        status="auth_required" if (auth_needed and not events) else ("degraded" if degraded else "ok"),
        ingest=ingest,
        notes=notes,
        extra={
            "counts": counts,
            "skipped_unchanged": skipped_unchanged,
            "elapsed_s": round(time.monotonic() - t0, 2),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
