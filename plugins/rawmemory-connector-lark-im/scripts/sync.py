#!/usr/bin/env python3
"""Standalone v2 Lark / Feishu IM Connector via official local `lark-cli im` (`im.lark`).

Design & Safety Guarantees:
  - 100% pure Python 3.9+ stdlib (zero pip dependencies)
  - Strictly read-only official `lark-cli im` shortcuts (`+chat-list`, `+chat-messages-list`, `+threads-messages-list`)
  - Strict fail-closed `default_privacy: "local_only"` (never upgrades privacy without explicit user override)
  - Zero binary attachment downloads (`--download-resources` is never used); emits safe metadata only
  - Preserves commitment-lifecycle thread anchors: `thread_id`, `reply_to_id`, `root_id`, `recalled`, `edited`,
    `direction`, `reply_state`, `commitment_stage`, and `deadline_hints`
  - Deterministic 3-pass `content_hash` in-place updates for edited, recalled, or replied messages
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    _read_regular,
    now_ms,
    backup_invalid as _backup_invalid_config,
    fully_acknowledged as _is_ingest_acked,
    read_state,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-lark-im"
SOURCE_NS = "im.lark"
DEFAULT_PRIVACY = "local_only"
MAX_ALLOWLIST_BYTES = 2 * 1024 * 1024  # 2 MiB
TTL_14D_MS = 14 * 24 * 3600 * 1000
OVERLAP_MS = 5 * 60 * 1000  # 5-minute cursor overlap to catch recent edits/recalls
RESUME_CURSOR_TTL_MS = 24 * 3600 * 1000  # expire stale pagination tokens after 24h

_INLINE_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((img_[A-Za-z0-9_-]+)\)")
_INLINE_TAG_RE = re.compile(r"<(file|audio|video|media)\b([^>]*)/>", re.IGNORECASE)
_ATTR_RE = re.compile(r'([a-zA-Z0-9_-]+)="([^"]*)"')
_RECALLED_SENTINELS = (
    "this message was recalled",
    "message has been recalled",
    "撤回了一条消息",
    "该消息已撤回",
)
_DEADLINE_PATTERNS = (
    re.compile(r"\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}\b"),
    re.compile(r"\d{1,2}月\d{1,2}[日号](?:前|之前)?"),
    re.compile(r"(?:今天|明天|后天|本周[一二三四五六日天]|下周[一二三四五六日天]|周[一二三四五六日天]|月底)(?:下班前|前|之前|晚上|上午|下午)?"),
    re.compile(r"\b(?:by\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow|eod|eow)|deadline[:\s]+\S+|ddl[:\s]+\S+)\b", re.IGNORECASE),
)
_RESCHEDULE_CUES = (
    "推迟", "改期", "延期", "取消", "先缓一缓", "往后挪", "重新安排",
    "reschedule", "postpone", "cancel", "cancelled", "canceled", "delay", "push back",
)
_CHANGE_CUES = (
    "改一下", "调整一下", "变更", "需求变了", "改成", "修改范围", "换一下",
    "change the scope", "scope change", "updated requirements", "revised", "instead of",
)
_PROMISE_CUES = (
    "我来", "我负责", "好的，我", "没问题，我", "我发你", "我整理", "我确认", "答应", "收到，我",
    "i will", "i'll", "will send", "will deliver", "on it", "got it, i",
)
_REQUEST_CUES = (
    "麻烦", "请帮", "能不能", "帮我", "需要你", "请确认", "发我一下", "请提供", "看下",
    "please ", "could you", "can you", "need you to", "please review", "please confirm",
)


def _parse_cli_json(stdout: str) -> Any:
    text = (stdout or "").lstrip("\ufeff").strip()
    start = re.search(r"(?m)^[ \t]*(?:\{|\[(?![A-Za-z]+\]))", text)
    if not start:
        return None
    try:
        return json.loads(text[start.start() :])
    except ValueError:
        return None


def _classify_cli_error(rc: int, stdout: str, stderr: str) -> str:
    combined = f"{stdout}\n{stderr}".lower()
    for parsed in (_parse_cli_json(stderr), _parse_cli_json(stdout)):
        if not isinstance(parsed, dict):
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            etype = str(err.get("type") or "").strip().lower()
            emsg = str(err.get("message") or "").strip().lower()
            if etype == "authentication" or "need_user_authorization" in emsg or "unauthorized" in emsg:
                return "auth_required"
            if etype == "permission" or "missing_scope" in emsg or "scope" in emsg:
                return "missing_scope"
            if etype in {"validation", "network", "rate_limit"}:
                return f"error:{etype}(rc={rc})"
    if "need_user_authorization" in combined or "user identity is missing" in combined or "auth login" in combined:
        return "auth_required"
    if "missing_scope" in combined:
        return "missing_scope"
    if rc == 124:
        return "timeout"
    return f"rc={rc}" if rc else "invalid_response"


def _extract_pagination(payload: Any) -> Tuple[bool, str]:
    """Extract `(has_more, page_token)` from either top-level or `data` wrapper."""
    if not isinstance(payload, dict):
        return False, ""
    inner = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    has_more = bool(inner.get("has_more") or payload.get("has_more"))
    token = str(inner.get("page_token") or payload.get("page_token") or "").strip()
    return has_more, token


def _extract_list(payload: Any, keys: Sequence[str]) -> Optional[List[Dict[str, Any]]]:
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


def _sanitize_filename(raw: Optional[str]) -> str:
    if not raw:
        return ""
    base = re.split(r"[/\\]", str(raw))[-1].strip()
    base = re.sub(r"[\x00-\x1f\x7f]", "", base)
    return base[:160]


def _extract_post_text_and_attachments(obj: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]]]:
    attachments: List[Dict[str, Any]] = []
    block = obj
    for locale in ("zh_cn", "en_us", "ja_jp"):
        if isinstance(obj.get(locale), dict):
            block = obj[locale]
            break
    lines: List[str] = []
    title = str(block.get("title") or "").strip()
    if title:
        lines.append(title)
    content = block.get("content")
    if isinstance(content, list):
        for para in content:
            if not isinstance(para, list):
                continue
            row_parts: List[str] = []
            for elem in para:
                if not isinstance(elem, dict):
                    continue
                tag = str(elem.get("tag") or "").lower()
                if tag in {"text", "a", "at", "md"}:
                    t = str(elem.get("text") or elem.get("user_name") or "").strip()
                    if tag == "at" and t and not t.startswith("@"):
                        t = f"@{t}"
                    if t:
                        row_parts.append(t)
                    href = str(elem.get("href") or "").strip()
                    if tag == "a" and href and href not in t:
                        row_parts.append(f"({href})")
                elif tag in {"img", "media"}:
                    key = str(elem.get("image_key") or elem.get("file_key") or "").strip()
                    attachments.append(
                        {
                            "type": "image" if tag == "img" else "media",
                            "filename": _sanitize_filename(elem.get("file_name") or key or f"[{tag}]"),
                            "resource_key": key[:120],
                        }
                    )
            if row_parts:
                lines.append(" ".join(row_parts))
    return "\n".join(lines).strip(), attachments


def _extract_card_text(obj: Dict[str, Any]) -> str:
    parts: List[str] = []
    header = obj.get("header")
    if isinstance(header, dict):
        ht = header.get("title")
        if isinstance(ht, dict) and ht.get("content"):
            parts.append(str(ht["content"]).strip())
        elif isinstance(ht, str) and ht.strip():
            parts.append(ht.strip())
    elif obj.get("title"):
        parts.append(str(obj["title"]).strip())

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            tag = str(node.get("tag") or "").lower()
            if tag in {"markdown", "lark_md", "plain_text", "div"}:
                if isinstance(node.get("content"), str) and node["content"].strip():
                    parts.append(node["content"].strip())
                if isinstance(node.get("text"), dict) and isinstance(node["text"].get("content"), str):
                    parts.append(node["text"]["content"].strip())
            for k in ("elements", "fields", "columns", "body"):
                if k in node:
                    walk(node[k])
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(obj)
    dedup: List[str] = []
    for p in parts:
        if p and p not in dedup:
            dedup.append(p)
    return "\n".join(dedup).strip()


def _parse_inline_resource_markers(text: str) -> List[Dict[str, Any]]:
    atts: List[Dict[str, Any]] = []
    for m in _INLINE_IMAGE_RE.finditer(text):
        key = m.group(1).strip()
        atts.append({"type": "image", "filename": f"{key}.img", "resource_key": key[:120]})
    for m in _INLINE_TAG_RE.finditer(text):
        mtype = m.group(1).lower()
        attrs = dict(_ATTR_RE.findall(m.group(2) or ""))
        key = str(attrs.get("key") or attrs.get("file_key") or "").strip()
        fname = _sanitize_filename(attrs.get("name") or attrs.get("filename") or key or f"[{mtype}]")
        entry: Dict[str, Any] = {"type": mtype, "filename": fname}
        if key:
            entry["resource_key"] = key[:120]
        if attrs.get("duration"):
            entry["duration"] = str(attrs["duration"])[:24]
        if attrs.get("size") and str(attrs["size"]).isdigit():
            entry["byte_size"] = int(attrs["size"])
        atts.append(entry)
    return atts


def parse_lark_message_content(msg: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Return `(plain_text, attachments_meta, is_recalled)` safely with zero binary blobs."""
    msg_type = str(msg.get("msg_type") or msg.get("type") or "text").strip().lower()
    is_recalled = bool(msg.get("deleted") is True or msg.get("recalled") is True or msg_type == "recalled")

    raw_body = msg.get("content")
    if raw_body is None:
        raw_body = msg.get("body")
    if isinstance(raw_body, dict) and "content" in raw_body and len(raw_body) <= 3:
        raw_body = raw_body.get("content")

    parsed_obj: Optional[Dict[str, Any]] = None
    raw_text = ""
    if isinstance(raw_body, dict):
        parsed_obj = raw_body
    elif isinstance(raw_body, str):
        raw_text = raw_body.strip()
        if raw_text.startswith("{") and raw_text.endswith("}"):
            try:
                loaded = json.loads(raw_text)
                if isinstance(loaded, dict):
                    parsed_obj = loaded
            except ValueError:
                parsed_obj = None
    elif raw_body is not None:
        raw_text = str(raw_body).strip()

    attachments: List[Dict[str, Any]] = []
    text = ""

    if is_recalled:
        text = "[已撤回消息]"
    elif parsed_obj is not None:
        if msg_type == "text" or ("text" in parsed_obj and msg_type not in {"file", "image", "audio", "video", "media", "post", "interactive"}):
            text = str(parsed_obj.get("text") or "").strip()
        elif msg_type == "post":
            text, post_atts = _extract_post_text_and_attachments(parsed_obj)
            attachments.extend(post_atts)
        elif msg_type == "interactive":
            text = _extract_card_text(parsed_obj)
        elif msg_type in {"file", "image", "audio", "video", "media"}:
            fname = _sanitize_filename(
                parsed_obj.get("file_name") or parsed_obj.get("name") or parsed_obj.get("title") or ""
            )
            rkey = str(parsed_obj.get("file_key") or parsed_obj.get("image_key") or "").strip()
            att: Dict[str, Any] = {
                "type": msg_type,
                "filename": fname or f"[{msg_type}]",
            }
            if rkey:
                att["resource_key"] = rkey[:120]
            if isinstance(parsed_obj.get("duration"), (int, float)):
                att["duration_ms"] = int(parsed_obj["duration"])
            if isinstance(parsed_obj.get("file_size"), int):
                att["byte_size"] = parsed_obj["file_size"]
            attachments.append(att)
            label = {"file": "文件", "image": "图片", "audio": "语音", "video": "视频", "media": "媒体"}.get(msg_type, msg_type)
            text = f"[{label}] {fname}" if fname else f"[{label}]"
        elif msg_type == "merge_forward":
            text = str(parsed_obj.get("title") or "[合并转发消息]").strip()
        else:
            text = str(parsed_obj.get("text") or parsed_obj.get("title") or raw_text).strip()
    else:
        text = raw_text

    # Substitute Lark mention placeholders (@_user_1 -> @Name) when mentions[] are provided
    mentions = msg.get("mentions")
    if text and isinstance(mentions, list):
        for m in mentions:
            if not isinstance(m, dict):
                continue
            mkey = str(m.get("key") or "").strip()
            mname = str(m.get("name") or "").strip()
            if mkey and mname and mkey in text:
                text = text.replace(mkey, f"@{mname}")

    # Parse any inline resource markers emitted by `lark-cli im`
    if text:
        inline_atts = _parse_inline_resource_markers(text)
        seen_keys = {(a.get("type"), a.get("resource_key") or a.get("filename")) for a in attachments}
        for att in inline_atts:
            k = (att.get("type"), att.get("resource_key") or att.get("filename"))
            if k not in seen_keys:
                seen_keys.add(k)
                attachments.append(att)

    # Also accept pre-extracted attachment metadata (never local_path!)
    if not is_recalled:
        for att in msg.get("attachments") or []:
            if not isinstance(att, dict):
                continue
            fname = _sanitize_filename(att.get("filename") or att.get("file_name") or att.get("name"))
            if not fname:
                continue
            entry: Dict[str, Any] = {
                "type": str(att.get("type") or "file").lower(),
                "filename": fname,
            }
            if isinstance(att.get("byte_size"), int):
                entry["byte_size"] = att["byte_size"]
            elif isinstance(att.get("size_bytes"), int):
                entry["byte_size"] = att["size_bytes"]
            if att.get("content_type"):
                entry["content_type"] = str(att["content_type"]).lower()
            attachments.append(entry)

    low_text = text.lower().strip()
    norm_low = low_text.strip(" .!。！[]【】()（）")
    if norm_low in _RECALLED_SENTINELS or ("\n" not in norm_low and norm_low.endswith("撤回了一条消息") and len(norm_low) <= 40):
        is_recalled = True

    if is_recalled:
        return "[已撤回消息]", [], True

    return text, attachments[:12], is_recalled


def _extract_commitment_and_deadlines(text: str) -> Tuple[Optional[str], List[str]]:
    low = (text or "").lower()
    stage: Optional[str] = None
    if any(c in low for c in _RESCHEDULE_CUES):
        stage = "reschedule_or_cancel"
    elif any(c in low for c in _CHANGE_CUES):
        stage = "change"
    elif any(c in low for c in _PROMISE_CUES):
        stage = "promise"
    elif any(c in low for c in _REQUEST_CUES):
        stage = "request"

    deadlines: List[str] = []
    for pat in _DEADLINE_PATTERNS:
        for m in pat.finditer(text or ""):
            val = m.group(0).strip()
            if val and val not in deadlines:
                deadlines.append(val)
                if len(deadlines) >= 6:
                    break
        if len(deadlines) >= 6:
            break
    return stage, deadlines


def _load_project_map(data_dir: Path) -> Dict[str, str]:
    """Read optional session->project mappings from chat_allowlist.json fail-safely (never upgrades privacy)."""
    path = data_dir / "inbox" / "chat" / "chat_allowlist.json"
    try:
        raw_bytes = _read_regular(path, max_bytes=MAX_ALLOWLIST_BYTES)
        if raw_bytes is None:
            return {}
        raw = json.loads(raw_bytes.decode("utf-8"))
        pmap = raw.get("project_map") if isinstance(raw, dict) else None
        if isinstance(pmap, dict):
            return {str(k): str(v) for k, v in pmap.items() if isinstance(k, str) and isinstance(v, str) and v.strip()}
    except (OSError, ValueError, RuntimeError):
        return {}
    return {}


def _flatten_chat_messages(raw_messages: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Flatten top-level messages + nested `thread_replies[]` while preserving parent/thread links."""
    flat: Dict[str, Dict[str, Any]] = {}
    top_level_ids: Set[str] = set()
    for msg in raw_messages:
        if not isinstance(msg, dict):
            continue
        mid = str(msg.get("message_id") or msg.get("id") or "").strip()
        if not mid:
            continue
        top_level_ids.add(mid)
        flat[mid] = {k: v for k, v in msg.items() if k != "thread_replies"}
    for msg in raw_messages:
        if not isinstance(msg, dict):
            continue
        mid = str(msg.get("message_id") or msg.get("id") or "").strip()
        if not mid:
            continue
        host_thread = str(msg.get("thread_id") or "").strip()
        host_root = str(msg.get("root_id") or mid).strip()
        replies = msg.get("thread_replies")
        if isinstance(replies, list):
            for rep in replies:
                if not isinstance(rep, dict):
                    continue
                rmid = str(rep.get("message_id") or rep.get("id") or "").strip()
                if not rmid or rmid == mid or rmid in top_level_ids or rmid in flat:
                    continue
                rep_copy = {k: v for k, v in rep.items() if k != "thread_replies"}
                if host_thread and not rep_copy.get("thread_id"):
                    rep_copy["thread_id"] = host_thread
                if rmid != host_root:
                    if (
                        not rep_copy.get("parent_id")
                        and not rep_copy.get("upper_message_id")
                        and not rep_copy.get("reply_to_id")
                    ):
                        rep_copy["parent_id"] = host_root
                    if not rep_copy.get("root_id"):
                        rep_copy["root_id"] = host_root
                flat[rmid] = rep_copy
    return list(flat.values())


def _extract_sender_info(sender: Any) -> Tuple[str, Set[str], str, str]:
    if isinstance(sender, dict):
        ordered_ids: List[str] = []
        for key in ("open_id", "openId"):
            val = sender.get(key)
            if isinstance(val, str) and val.strip():
                ordered_ids.append(val.strip())
        nested_sid = sender.get("sender_id")
        if isinstance(nested_sid, dict):
            for key in ("open_id", "openId", "user_id", "userId", "union_id", "unionId"):
                val = nested_sid.get(key)
                if isinstance(val, str) and val.strip():
                    ordered_ids.append(val.strip())
        elif isinstance(nested_sid, str) and nested_sid.strip():
            ordered_ids.append(nested_sid.strip())
        for key in ("id", "user_id", "userId", "union_id", "unionId"):
            val = sender.get(key)
            if isinstance(val, str) and val.strip():
                ordered_ids.append(val.strip())
        sender_id = ordered_ids[0] if ordered_ids else ""
        sender_name = str(sender.get("name") or sender_id or "unknown").strip()
        sender_type = str(sender.get("sender_type") or sender.get("type") or "user").strip().lower()
        return sender_id, set(ordered_ids), sender_name, sender_type
    sender_id = str(sender).strip() if sender is not None else ""
    return sender_id, ({sender_id} if sender_id else set()), (sender_id or "unknown"), "user"


def build_chat_events(
    rt: PluginRuntime,
    *,
    chat_id: str,
    chat_name: str,
    chat_type: str,
    messages: Sequence[Dict[str, Any]],
    self_open_id: Optional[str] = None,
    self_ids: Optional[Set[str]] = None,
    project_map: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Build v2 RawEvents with thread anchors, reply-state, recall/edit tracking, and attachment metadata."""
    flat = _flatten_chat_messages(messages)
    if not flat:
        return []

    is_group = str(chat_type or "group").lower() != "p2p"
    chat_hash = sha256_text(chat_id)[:14]
    pmap = project_map or {}
    resolved_project = pmap.get(chat_id) or pmap.get(chat_name) or None
    known_self_ids: Set[str] = set()
    if self_open_id and str(self_open_id).strip():
        known_self_ids.add(str(self_open_id).strip())
    if self_ids:
        for sid in self_ids:
            if isinstance(sid, str) and sid.strip():
                known_self_ids.add(sid.strip())

    parsed_rows: List[Dict[str, Any]] = []
    for msg in flat:
        msg_id = str(msg.get("message_id") or msg.get("id") or "").strip()
        if not msg_id:
            continue
        t_start = parse_iso_to_ms(msg.get("create_time") or msg.get("timestamp"), 0)
        if t_start <= 0:
            t_start = rt.first_seen_ms(f"lark:im:{chat_id}:{msg_id}", now_ms())

        text, attachments, is_recalled = parse_lark_message_content(msg)
        if not text and not attachments and not is_recalled:
            continue

        sender_id, candidate_ids, sender_name, sender_type = _extract_sender_info(msg.get("sender") or {})

        is_self = bool(known_self_ids and sender_type in {"user", ""} and (candidate_ids & known_self_ids))
        actor = "self" if is_self else ("participant" if sender_name.casefold() in {"self", "owner", "user", "me"} else sender_name)
        direction = "outbound" if is_self else "inbound"

        day_str = datetime.fromtimestamp(t_start / 1000.0, tz=timezone.utc).strftime("%Y%m%d")
        explicit_thread = str(msg.get("thread_id") or "").strip()
        root_id = str(msg.get("root_id") or "").strip()
        reply_to_id = str(msg.get("parent_id") or msg.get("upper_message_id") or msg.get("reply_to_id") or "").strip()
        thread_id = explicit_thread or (f"lark_root_{root_id}" if root_id else f"lark_thr_{chat_hash}_{day_str}")

        update_time_ms = parse_iso_to_ms(msg.get("update_time"), 0) if msg.get("update_time") else 0
        edited = False if is_recalled else bool(msg.get("updated") is True or (update_time_ms > 0 and update_time_ms != t_start))

        reaction_counts: Dict[str, int] = {}
        raw_reacts = msg.get("reactions")
        if isinstance(raw_reacts, dict) and isinstance(raw_reacts.get("counts"), dict):
            for rk, rv in raw_reacts["counts"].items():
                if isinstance(rv, int) and rv > 0:
                    reaction_counts[str(rk)] = rv

        parsed_rows.append(
            {
                "msg_id": msg_id,
                "t_start": t_start,
                "text": text,
                "attachments": attachments,
                "recalled": is_recalled,
                "edited": edited,
                "update_time_ms": update_time_ms,
                "actor": actor,
                "sender_id": sender_id,
                "sender_type": sender_type,
                "direction": direction,
                "thread_id": thread_id,
                "explicit_thread": explicit_thread,
                "root_id": root_id,
                "reply_to_id": reply_to_id,
                "msg_type": str(msg.get("msg_type") or msg.get("type") or "text").lower(),
                "reaction_counts": reaction_counts,
            }
        )

    # Index explicit replies chat-wide by their direct target (reply_to_id, else root_id)
    explicit_replies_by_target: Dict[str, List[Dict[str, Any]]] = {}
    for row in parsed_rows:
        if row["recalled"]:
            continue
        target_id = row["reply_to_id"] or row["root_id"]
        if target_id and target_id != row["msg_id"]:
            explicit_replies_by_target.setdefault(target_id, []).append(row)
    for rep_list in explicit_replies_by_target.values():
        rep_list.sort(key=lambda r: (int(r["t_start"]), str(r["msg_id"])))

    # Group by thread_id in chronological order to compute reply_state & thread sequence
    by_thread: Dict[str, List[Dict[str, Any]]] = {}
    for row in parsed_rows:
        by_thread.setdefault(row["thread_id"], []).append(row)

    events: List[Dict[str, Any]] = []
    for thread_id, t_rows in by_thread.items():
        t_rows.sort(key=lambda r: (int(r["t_start"]), str(r["msg_id"])))
        t_size = len(t_rows)
        for pos, row in enumerate(t_rows):
            recalled = bool(row["recalled"])
            direction = str(row["direction"])
            row_ts = int(row["t_start"])
            direct_replies = explicit_replies_by_target.get(row["msg_id"], [])
            can_use_p2p_fallback = (
                not is_group
                and not row["explicit_thread"]
                and not row["root_id"]
            )
            later_outbound = next(
                (r for r in direct_replies if r["direction"] == "outbound" and int(r["t_start"]) >= row_ts),
                None,
            )
            if later_outbound is None and can_use_p2p_fallback:
                later_outbound = next(
                    (
                        t_rows[j]
                        for j in range(pos + 1, t_size)
                        if t_rows[j]["direction"] == "outbound"
                        and not t_rows[j]["recalled"]
                        and not t_rows[j]["reply_to_id"]
                        and not t_rows[j]["root_id"]
                        and not t_rows[j]["explicit_thread"]
                    ),
                    None,
                )
            later_inbound = next(
                (r for r in direct_replies if r["direction"] == "inbound" and int(r["t_start"]) >= row_ts),
                None,
            )
            if later_inbound is None and can_use_p2p_fallback:
                later_inbound = next(
                    (
                        t_rows[j]
                        for j in range(pos + 1, t_size)
                        if t_rows[j]["direction"] == "inbound"
                        and not t_rows[j]["recalled"]
                        and not t_rows[j]["reply_to_id"]
                        and not t_rows[j]["root_id"]
                        and not t_rows[j]["explicit_thread"]
                    ),
                    None,
                )

            replied = False
            replied_at_ms: Optional[int] = None
            reply_msg_id: Optional[str] = None
            if recalled:
                reply_state = "recalled"
            elif direction == "inbound":
                if later_outbound is not None:
                    replied = True
                    replied_at_ms = int(later_outbound["t_start"])
                    reply_msg_id = str(later_outbound["msg_id"])
                    reply_state = "replied"
                else:
                    reply_state = "awaiting_reply"
            else:
                if later_inbound is not None:
                    replied = True
                    replied_at_ms = int(later_inbound["t_start"])
                    reply_msg_id = str(later_inbound["msg_id"])
                    reply_state = "peer_replied"
                else:
                    reply_state = "sent_waiting_peer"

            t_start = int(row["t_start"])
            text = str(row["text"])
            stage, deadlines = (None, []) if recalled else _extract_commitment_and_deadlines(text)

            valid_until: Optional[int]
            if recalled:
                signal_hint = "low"
                valid_until = t_start
            elif reply_state in {"awaiting_reply", "sent_waiting_peer"}:
                signal_hint = "high" if (stage or deadlines or not is_group) else "normal"
                valid_until = t_start + TTL_14D_MS
            else:
                # Keep replied / peer_replied messages durable (valid_until=None) so Core
                # evidence verification, curation, and commitment threads never expire them.
                signal_hint = "high" if (stage in {"request", "promise", "change", "reschedule_or_cancel"} or deadlines) else "normal"
                valid_until = None

            prev_msg_id = str(t_rows[pos - 1]["msg_id"]) if pos > 0 else ""
            ctx: Dict[str, Any] = {
                "platform": "lark",
                "session_id": chat_id,
                "session_name": chat_name,
                "chat_type": "group" if is_group else "p2p",
                "is_group": is_group,
                "message_id": row["msg_id"],
                "thread_id": thread_id,
                "thread_position": pos,
                "thread_size": t_size,
                "direction": direction,
                "reply_state": reply_state,
                "replied": replied,
                "recalled": recalled,
                "edited": bool(row["edited"]),
                "message_state": "recalled" if recalled else ("edited" if row["edited"] else "active"),
                "msg_type": row["msg_type"],
                "sender_type": row["sender_type"],
                "attachments": row["attachments"],
                "attachment_count": len(row["attachments"]),
            }
            if row["sender_id"]:
                ctx["sender_id"] = row["sender_id"][:120]
            if row["reply_to_id"]:
                ctx["reply_to_id"] = row["reply_to_id"][:120]
                ctx["is_reply"] = True
            elif prev_msg_id:
                ctx["previous_message_id"] = prev_msg_id[:120]
            if row["root_id"]:
                ctx["root_id"] = row["root_id"][:120]
            if row["update_time_ms"]:
                ctx["update_time_ms"] = row["update_time_ms"]
            if replied_at_ms is not None:
                ctx["replied_at_ms"] = replied_at_ms
            if reply_msg_id:
                ctx["reply_message_id"] = reply_msg_id[:120]
            if row["reaction_counts"]:
                ctx["reactions"] = row["reaction_counts"]
            if stage:
                ctx["commitment_stage"] = stage
            if deadlines:
                ctx["deadline_hints"] = deadlines

            anchors = [
                "lark:im",
                f"lark:chat:{chat_hash}",
                f"lark:thread:{thread_id}",
                f"lark:state:{reply_state}",
            ]
            if row["reply_to_id"]:
                anchors.append(f"lark:reply:{row['reply_to_id']}")
            if stage:
                anchors.append(f"commitment:{stage}")

            tags = ["lark", "im", "group" if is_group else "p2p", direction, reply_state]
            if row["attachments"]:
                tags.append("has_attachment")
            if stage:
                tags.append(stage)

            att_sig = [(a.get("type", ""), a.get("filename", ""), a.get("byte_size")) for a in row["attachments"]]
            hash_extra = {
                "recalled": recalled,
                "edited": bool(row["edited"]),
                "update_time_ms": row["update_time_ms"],
                "reply_state": reply_state,
                "replied": replied,
                "reply_message_id": reply_msg_id or "",
                "replied_at_ms": replied_at_ms,
                "thread_id": thread_id,
                "reply_to_id": row["reply_to_id"],
                "attachments": att_sig,
                "reactions": row["reaction_counts"],
            }

            events.append(
                rt.make_event(
                    kind="message",
                    t_start=t_start,
                    source_id=f"lark:im:{chat_id}:{row['msg_id']}",
                    title=f"{chat_name} · {row['actor']}",
                    text=text,
                    actor=str(row["actor"])[:120],
                    project=resolved_project,
                    project_hint=resolved_project or chat_name[:120],
                    tags=tags,
                    context=ctx,
                    anchors=anchors,
                    locator=f"lark://chat/{chat_id}#{row['msg_id']}",
                    privacy_tier="local_only",
                    pii_tags=["unlisted_im_chat"],
                    valid_until=valid_until,
                    signal_hint=signal_hint,
                    content_hash_extra=hash_extra,
                )
            )

    events.sort(key=lambda e: (int(e["t_start"]), str(e["provenance"]["source_id"])))
    return events


def _parse_strict_chat_id_list(raw_cfg: Dict[str, Any], field_name: str) -> Tuple[Optional[Set[str]], Optional[str]]:
    """Strictly parse allow/exclude chat ID lists; fail closed on null, bool, dict, or blank/non-string items."""
    if field_name not in raw_cfg:
        return set(), None
    val = raw_cfg[field_name]
    if val is None or isinstance(val, (bool, dict, int, float)):
        return None, f"{field_name}_invalid_type"
    if isinstance(val, str):
        if not val:
            return set(), None
        parts = [p.strip() for p in val.split(",")]
        if any(not p for p in parts):
            return None, f"{field_name}_invalid_item"
        return set(parts), None
    if isinstance(val, list):
        out: Set[str] = set()
        for item in val:
            if not isinstance(item, str):
                return None, f"{field_name}_invalid_item"
            cleaned = item.strip()
            if not cleaned:
                return None, f"{field_name}_invalid_item"
            out.add(cleaned)
        return out, None
    return None, f"{field_name}_invalid_type"


_SAFE_IM_CLI_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _is_safe_im_page_token(value: str) -> bool:
    return bool(value and len(value) <= 512 and not value.startswith("-") and all(32 < ord(c) < 127 for c in value))


def main() -> int:
    os.environ.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    os.environ.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    os.environ.setdefault("LARK_CLI_NO_PROXY_WARN", "1")

    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)

    # Fail closed on malformed config or allowlist/excludelist before any chat reads
    raw_user_cfg: Dict[str, Any] = {}
    config_error: Optional[str] = None
    if rt.config_path.is_symlink():
        config_error = "config_symlink_refused"
    elif rt.config_path.exists() and not rt.config_path.is_file():
        config_error = "config_not_file"
    elif rt.config_path.is_file():
        try:
            raw_user_cfg = read_state(rt.config_path)
        except RuntimeError:
            config_error = "config_invalid_json"

    allow_ids: Set[str] = set()
    exclude_ids: Set[str] = set()
    if config_error is None:
        parsed_allow, allow_err = _parse_strict_chat_id_list(raw_user_cfg, "allow_chat_ids")
        parsed_exclude, exclude_err = _parse_strict_chat_id_list(raw_user_cfg, "exclude_chat_ids")
        config_error = allow_err or exclude_err
        if parsed_allow is not None:
            allow_ids = parsed_allow
        if parsed_exclude is not None:
            exclude_ids = parsed_exclude

    if config_error is not None:
        backup_name = _backup_invalid_config(rt.config_path) if config_error != "config_symlink_refused" else None
        fail_notes = [f"invalid_config({config_error})"]
        if backup_name:
            fail_notes.append(f"config_backed_up({backup_name})")
        rt.emit_summary(
            status="degraded",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=fail_notes,
        )
        return 0

    cfg = rt.load_config(
        {
            "chat_types": "p2p,group",
            "exclude_muted": True,
            "allow_chat_ids": [],
            "exclude_chat_ids": [],
            "include_thread_replies": True,
            "include_reactions": False,
            "days_back": "7",
            "max_chats": "30",
            "messages_per_chat": "100",
            "max_pages_per_chat": "4",
        }
    )

    if read_state(rt.config_path) != raw_user_cfg:
        raise RuntimeError("Chat selection changed. Retry sync.")

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "lark_im_sample.json").read_text(encoding="utf-8"))
        self_oid = str(sample.get("self_open_id") or "")
        events: List[Dict[str, Any]] = []
        for chat in sample.get("chats") or []:
            events.extend(
                build_chat_events(
                    rt,
                    chat_id=str(chat.get("chat_id") or ""),
                    chat_name=str(chat.get("name") or chat.get("chat_id") or "Lark Chat"),
                    chat_type=str(chat.get("chat_type") or "group"),
                    messages=chat.get("messages") or [],
                    self_open_id=self_oid,
                )
            )
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("lark-cli"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未找到 lark-cli；请安装并运行 `lark-cli auth login --domain im` 后重试。"],
        )
        return 0

    # 1. Verify user identity preflight (P2P + personal group IM requires user_access_token)
    rc_auth, out_auth, err_auth = run_cmd_safe(["lark-cli", "auth", "status", "--json"], timeout_s=10.0)
    auth_obj = _parse_cli_json(out_auth)
    identities = auth_obj.get("identities") if isinstance(auth_obj, dict) else None
    user_info = identities.get("user") if isinstance(identities, dict) else None
    if rc_auth != 0 or not isinstance(user_info, dict) or user_info.get("available") is not True:
        rt.emit_summary(
            status="auth_required",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["飞书 IM 用户身份未授权或已过期，请在终端执行 `lark-cli auth login --domain im` 完成登录后重试。"],
        )
        return 0
    self_open_id = str(user_info.get("openId") or user_info.get("open_id") or "").strip() or None
    self_ids: Set[str] = set()
    for id_key in ("openId", "open_id", "userId", "user_id", "unionId", "union_id"):
        raw_id = user_info.get(id_key)
        if isinstance(raw_id, str) and raw_id.strip():
            self_ids.add(raw_id.strip())
    account_hash = sha256_text(self_open_id)[:16] if self_open_id else ""

    try:
        days_back = max(1, min(30, int(str(cfg.get("days_back") or "7").strip())))
        max_chats = max(1, min(100, int(str(cfg.get("max_chats") or "30").strip())))
        messages_per_chat = max(1, min(200, int(str(cfg.get("messages_per_chat") or "100").strip())))
        max_pages_per_chat = max(1, min(10, int(str(cfg.get("max_pages_per_chat") or "4").strip())))
    except ValueError:
        days_back, max_chats, messages_per_chat, max_pages_per_chat = 7, 30, 100, 4

    chat_types = str(cfg.get("chat_types") or "p2p,group").strip()
    if chat_types not in {"p2p,group", "group,p2p", "p2p", "group"}:
        chat_types = "p2p,group"

    selected_chats: List[Dict[str, Any]] = []
    seen_chat_ids: Set[str] = set()
    seen_chat_tokens: Set[str] = set()
    chat_page_token = ""
    chat_list_notes: List[str] = []
    for _ in range(5):
        list_cmd = [
            "lark-cli",
            "im",
            "+chat-list",
            "--as",
            "user",
            "--types",
            chat_types,
            "--sort",
            "active_time",
            "--page-size",
            str(max_chats),
            "--format",
            "json",
        ]
        if chat_page_token:
            if not _is_safe_im_page_token(chat_page_token):
                chat_list_notes.append("chat_list_partial(invalid_page_token)")
                break
            list_cmd.extend(["--page-token", chat_page_token])
        if cfg.get("exclude_muted") is True:
            list_cmd.append("--exclude-muted")

        rc_chats, out_chats, err_chats = run_cmd_safe(list_cmd, timeout_s=15.0)
        parsed_chats = _parse_cli_json(out_chats)
        page_chats = _extract_list(parsed_chats, ("items", "chats"))
        if rc_chats != 0 or page_chats is None:
            reason = _classify_cli_error(rc_chats, out_chats, err_chats)
            if not selected_chats and not chat_page_token:
                rt.emit_summary(
                    status="auth_required" if reason == "auth_required" else "degraded",
                    ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
                    notes=[f"chat_list_failed({reason})"],
                )
                return 0
            chat_list_notes.append(f"chat_list_partial({reason})")
            break

        for chat in page_chats:
            cid = str(chat.get("chat_id") or "").strip()
            if not cid or cid in seen_chat_ids:
                continue
            seen_chat_ids.add(cid)
            if allow_ids and cid not in allow_ids:
                continue
            if cid in exclude_ids:
                continue
            selected_chats.append(chat)
            if len(selected_chats) >= max_chats:
                break

        if len(selected_chats) >= max_chats:
            break
        if allow_ids and allow_ids.issubset({str(c.get("chat_id") or "").strip() for c in selected_chats}):
            break
        has_more_chats, next_chat_token = _extract_pagination(parsed_chats)
        if not has_more_chats:
            break
        if not next_chat_token or next_chat_token in seen_chat_tokens:
            chat_list_notes.append("chat_list_partial(pagination_stalled)")
            break
        seen_chat_tokens.add(next_chat_token)
        chat_page_token = next_chat_token
    else:
        chat_list_notes.append("chat_list_partial(page_limit)")

    project_map = _load_project_map(rt.data_dir)
    checkpoint = rt.load_checkpoint()
    prev_account_hash = str(checkpoint.get("account_hash") or "").strip()
    account_changed = bool(account_hash and prev_account_hash and prev_account_hash != account_hash)
    cursors: Dict[str, int] = (
        {}
        if account_changed
        else (dict(checkpoint.get("chat_cursors") or {}) if isinstance(checkpoint.get("chat_cursors"), dict) else {})
    )
    new_cursors: Dict[str, int] = dict(cursors)
    raw_resume = {} if account_changed else checkpoint.get("resume_cursors")
    resume_cursors: Dict[str, Dict[str, Any]] = {}
    now_ts = now_ms()
    if isinstance(raw_resume, dict):
        for rk, rv in raw_resume.items():
            if (
                isinstance(rk, str)
                and isinstance(rv, dict)
                and isinstance(rv.get("page_token"), str)
                and rv["page_token"].strip()
                and isinstance(rv.get("start_iso"), str)
                and rv["start_iso"].strip()
            ):
                updated_ms = rv.get("updated_ms")
                if type(updated_ms) is not int or updated_ms <= 0 or (now_ts - updated_ms) > RESUME_CURSOR_TTL_MS or updated_ms > now_ts + OVERLAP_MS:
                    continue
                resume_cursors[rk] = dict(rv)
    new_resume_cursors: Dict[str, Dict[str, Any]] = dict(resume_cursors)

    default_start_ms = int((datetime.now(timezone.utc) - timedelta(days=days_back)).timestamp() * 1000)
    include_reactions = cfg.get("include_reactions") is True
    include_threads = cfg.get("include_thread_replies") is not False

    all_events: List[Dict[str, Any]] = []
    notes: List[str] = list(chat_list_notes)
    chats_scanned = 0
    thread_fetches = 0

    for chat in selected_chats:
        if len(all_events) >= rt.rate_cap:
            break
        cid = str(chat.get("chat_id") or "").strip()
        if not cid:
            continue
        if not _SAFE_IM_CLI_ID_RE.match(cid):
            notes.append("chat_skipped(invalid_id)")
            continue

        cname = str(chat.get("name") or chat.get("chat_name") or cid).strip()
        ctype = str(chat.get("chat_mode") or chat.get("chat_type") or chat.get("type") or "group").strip().lower()
        cursor_key = sha256_text(cid)[:16]
        prev_cursor = cursors.get(cursor_key)
        prev_cursor_int = int(prev_cursor) if isinstance(prev_cursor, int) and prev_cursor > 0 else 0
        resume_state = resume_cursors.get(cursor_key)
        resuming = resume_state is not None
        if resuming:
            start_iso = str(resume_state["start_iso"]).strip()
            page_token = str(resume_state["page_token"]).strip()
            resume_max_ts = int(resume_state.get("max_ts_ms") or 0) if isinstance(resume_state.get("max_ts_ms"), int) else 0
        else:
            start_ms = max(default_start_ms, prev_cursor_int - OVERLAP_MS) if prev_cursor_int > 0 else default_start_ms
            start_iso = datetime.fromtimestamp(start_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            page_token = ""
            resume_max_ts = 0

        chats_scanned += 1
        msgs: List[Dict[str, Any]] = []
        seen_tokens: Set[str] = {page_token} if page_token else set()
        pending_next_token: Optional[str] = page_token if resuming else None
        pages_fetched = 0
        page_error: Optional[str] = None
        for _ in range(max_pages_per_chat):
            remaining_for_chat = messages_per_chat - len(msgs)
            remaining_budget = rt.rate_cap - len(all_events) - len(msgs)
            page_size = min(50, remaining_for_chat, remaining_budget)
            if page_size <= 0:
                break
            msg_cmd = [
                "lark-cli",
                "im",
                "+chat-messages-list",
                "--as",
                "user",
                "--chat-id",
                cid,
                "--start",
                start_iso,
                "--order",
                "asc",
                "--page-size",
                str(page_size),
                "--format",
                "json",
            ]
            if page_token:
                if not _is_safe_im_page_token(page_token):
                    page_error = "invalid_page_token"
                    break
                msg_cmd.extend(["--page-token", page_token])
            if not include_reactions:
                msg_cmd.append("--no-reactions")

            rc_m, out_m, err_m = run_cmd_safe(msg_cmd, timeout_s=15.0)
            pages_fetched += 1
            parsed_m = _parse_cli_json(out_m)
            page_msgs = _extract_list(parsed_m, ("messages", "items"))
            if rc_m != 0 or page_msgs is None:
                page_error = _classify_cli_error(rc_m, out_m, err_m)
                break
            msgs.extend(page_msgs)
            has_more, next_token = _extract_pagination(parsed_m)
            if not has_more:
                pending_next_token = None
                break
            if not next_token or next_token in seen_tokens:
                page_error = "pagination_stalled"
                break
            seen_tokens.add(next_token)
            page_token = next_token
            pending_next_token = next_token

        if page_error is not None and not msgs:
            if resuming and page_error.startswith("error:validation"):
                new_resume_cursors.pop(cursor_key, None)
            notes.append(f"chat_skipped({page_error})")
            if page_error == "auth_required":
                break
            continue
        if page_error is not None:
            notes.append(f"chat_partial({page_error})")

        # Optionally expand threads that carried thread_id without inline thread_replies (bounded)
        if include_threads:
            fetched_threads: Set[str] = set()
            for m in msgs:
                if thread_fetches >= 10:
                    break
                tid = str(m.get("thread_id") or "").strip()
                if tid and _SAFE_IM_CLI_ID_RE.match(tid) and tid not in fetched_threads and not m.get("thread_replies"):
                    fetched_threads.add(tid)
                    thread_fetches += 1
                    t_cmd = [
                        "lark-cli",
                        "im",
                        "+threads-messages-list",
                        "--as",
                        "user",
                        "--thread",
                        tid,
                        "--order",
                        "asc",
                        "--page-size",
                        "50",
                        "--format",
                        "json",
                    ]
                    if not include_reactions:
                        t_cmd.append("--no-reactions")
                    rc_t, out_t, _ = run_cmd_safe(t_cmd, timeout_s=10.0)
                    t_msgs = _extract_list(_parse_cli_json(out_t), ("messages", "items"))
                    if rc_t == 0 and t_msgs:
                        m["thread_replies"] = t_msgs

        chat_events = build_chat_events(
            rt,
            chat_id=cid,
            chat_name=cname,
            chat_type=ctype,
            messages=msgs,
            self_open_id=self_open_id,
            self_ids=self_ids,
            project_map=project_map,
        )
        remaining = rt.rate_cap - len(all_events)
        truncated_by_cap = False
        if chat_events:
            if len(chat_events) > remaining:
                truncated_by_cap = True
                chat_events = chat_events[:remaining]
            all_events.extend(chat_events)

        chat_max_ts = max((int(e["t_start"]) for e in chat_events), default=0)
        combined_max_ts = max(prev_cursor_int, resume_max_ts, chat_max_ts)
        if pages_fetched > 0 and page_error is None and not truncated_by_cap:
            if pending_next_token:
                new_resume_cursors[cursor_key] = {
                    "start_iso": start_iso,
                    "page_token": pending_next_token,
                    "max_ts_ms": combined_max_ts,
                    "updated_ms": now_ms(),
                }
            else:
                new_resume_cursors.pop(cursor_key, None)
                if combined_max_ts > 0:
                    new_cursors[cursor_key] = combined_max_ts

    if read_state(rt.config_path) != raw_user_cfg:
        raise RuntimeError("Chat selection changed. Retry sync.")
    ingest = rt.post_events(all_events)
    ingest_acked = _is_ingest_acked(ingest, len(all_events))
    if not ingest_acked:
        notes.append("ingest_unacked")
    degraded = bool(notes)
    if ingest_acked:
        bounded_resume = dict(
            sorted(
                new_resume_cursors.items(),
                key=lambda kv: int(kv[1].get("updated_ms", 0)) if isinstance(kv[1], dict) else 0,
            )[-500:]
        )
        cp_payload: Dict[str, Any] = {
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if degraded else now_ms(),
            "chat_cursors": dict(sorted(new_cursors.items())[-500:]),
            "resume_cursors": bounded_resume,
            "chats_scanned": chats_scanned,
        }
        if account_hash:
            cp_payload["account_hash"] = account_hash
        rt.save_checkpoint(cp_payload)
    status = "auth_required" if any("auth_required" in n for n in notes) and not all_events else ("degraded" if degraded else "ok")
    rt.emit_summary(
        status=status,
        ingest=ingest,
        notes=notes,
        extra={"chats_scanned": chats_scanned},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
