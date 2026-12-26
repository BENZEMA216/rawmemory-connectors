#!/usr/bin/env python3
"""v2 Fail-closed email connector (`email.local`).

Supports:
  - Local RFC 5322 `.eml` / `.mbox` archives (default `{data_dir}/inbox/mail` + configured `mail_dirs`)
  - Optional read-only Apple Mail `.emlx` mailboxes (`read_apple_mail_emlx: true`)
  - Optional read-only official `gmail` CLI (`enable_gmail_cli: true`, zero hardcoded credentials)
  - Optional read-only official `lark-cli mail` (`enable_lark_mail_cli: true`, zero hardcoded credentials)

v2 Context Contract & Commitment-Lifecycle Guarantees:
  - Strict fail-closed `local_only` default (honors explicit Workbench override via `PluginRuntime`)
  - Strips sensitive transport & auth headers (`Received`, `DKIM-Signature`, `Authentication-Results`, `ARC-*`, etc.)
  - RFC 5322 thread linking (`Message-ID` / `In-Reply-To` / `References` + provider thread IDs)
  - Direction (`inbound` / `outbound`) & thread reply-state tracking (`awaiting_reply` / `replied` / `sent_waiting_peer` / `peer_replied` / `informational`)
  - Deterministic deadline cues & commitment-stage hints from non-quoted body text
  - Attachment metadata only (sanitized basename / MIME type / size / inline flag — never binary payloads)
  - Deterministic 3-pass `content_hash` updates when thread reply state or metadata changes
"""

from __future__ import annotations

import base64
import email
import email.errors
import email.header
import email.policy
import email.utils
import heapq
import json
import mailbox
import os
import re
import shutil
import stat
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    fully_acknowledged as _is_full_ack,
    PluginRuntime,
    decode_text,
    is_cloud_dataless,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-mail"
SOURCE_NS = "email.local"
DEFAULT_PRIVACY = "local_only"
TTL_14D_MS = 14 * 24 * 3600 * 1000
MAX_MAIL_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MiB per .eml / .emlx / mbox message
MAX_MBOX_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB per .mbox archive
_SAFE_MAIL_CLI_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,255}$")
INBOX_FOLDER_HINTS = frozenset({"inbox", "收件箱"})
DRAFT_FOLDER_HINTS = frozenset({"draft", "drafts", "草稿", "草稿箱", "flagged", "starred", "important", "重要"})
ARCHIVE_FOLDER_HINTS = frozenset({"archive", "archives", "all mail", "归档", "所有邮件", "全部邮件"})
TRASH_FOLDER_HINTS = frozenset(
    {"trash", "deleted messages", "deleted items", "bin", "junk", "spam", "废纸篓", "已删除", "垃圾邮件"}
)
CONTAINER_MBOX_NAMES = frozenset({"[gmail]", "[google mail]"})

STRIPPED_HEADERS = frozenset(
    {
        "received",
        "dkim-signature",
        "authentication-results",
        "arc-seal",
        "arc-message-signature",
        "arc-authentication-results",
        "return-path",
        "x-received",
        "x-google-dkim-signature",
        "x-gm-message-state",
        "x-google-smtp-source",
        "delivered-to",
        "x-original-to",
        "x-forwarded-to",
        "x-spam-status",
        "x-spam-score",
    }
)
SAFE_HEADER_KEYS = frozenset(
    {
        "from",
        "to",
        "cc",
        "subject",
        "date",
        "message-id",
        "in-reply-to",
        "references",
        "reply-to",
        "list-unsubscribe",
        "auto-submitted",
        "precedence",
        "x-priority",
        "importance",
    }
)
WS_COLLAPSE_RE = re.compile(r"\n{3,}")
MSG_ID_TOKEN_RE = re.compile(r"<([^<>\s]+)>")
SUBJECT_PREFIX_RE = re.compile(r"^(?:\s*(?:re|fwd|fw|回复|答复|转发)\s*[:：]\s*)+", re.IGNORECASE)
SENT_FOLDER_HINTS = frozenset({"sent", "sent messages", "sent items", "sent mail", "已发送", "发件箱"})
AUTO_SENDER_RE = re.compile(r"(?:^|[._+-])(?:no[-_]?reply|do[-_]?not[-_]?reply|mailer-daemon|postmaster|notifications?|bounce|auto)(?:@|$)", re.IGNORECASE)

DEADLINE_PATTERNS = (
    re.compile(r"\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}\b"),
    re.compile(r"\d{1,2}月\d{1,2}[日号](?:前|之前)?"),
    re.compile(r"(?:今天|明天|后天|本周[一二三四五六日天]|下周[一二三四五六日天]|周[一二三四五六日天]|月底)(?:下班前|前|之前|晚上|上午|下午)?"),
    re.compile(r"\b(?:by\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow|eod|eow|end of (?:day|week))|deadline[:\s]+\S+|ddl[:\s]+\S+|due(?:\s+by)?[:\s]+\S+)\b", re.IGNORECASE),
    re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}(?:,\s*20\d{2})?\b", re.IGNORECASE),
)

_RESCHEDULE_CUES = (
    "推迟", "改期", "延期", "取消", "先缓一缓", "往后挪", "重新安排",
    "reschedule", "postpone", "cancel", "cancelled", "canceled", "delay", "push back", "move to next",
)
_CHANGE_CUES = (
    "改一下", "调整一下", "变更", "需求变了", "改成", "更新方案", "修改范围",
    "change the scope", "scope change", "updated requirements", "revised", "instead of",
)
_PROMISE_CUES = (
    "我来", "我负责", "好的，我", "没问题，我", "我发你", "我整理", "我确认", "答应", "已安排",
    "i will", "i'll", "will send", "will deliver", "will follow up", "on it", "confirmed, i",
)
_REQUEST_CUES = (
    "麻烦", "请帮", "能不能", "帮我", "需要你", "请确认", "请提供", "请回复", "待确认",
    "please ", "could you", "can you", "need you to", "action required", "kindly confirm", "please review",
)


class _VisibleHTML(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: List[str] = []
        self.hidden = ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if self.hidden:
            return
        if tag in {"script", "style", "head", "template", "noscript"}:
            self.hidden = tag
        elif tag in {"br", "div", "p", "li", "tr", "hr", "blockquote", "h1", "h2", "h3"}:
            self.parts.append("\n")
        elif tag in {"td", "th"}:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == self.hidden:
            self.hidden = ""
        elif not self.hidden and tag in {"div", "p", "li", "tr", "blockquote", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def _html_to_text(markup: str) -> str:
    parser = _VisibleHTML()
    parser.feed(markup)
    parser.close()
    return WS_COLLAPSE_RE.sub("\n\n", "".join(parser.parts).replace("\r\n", "\n")).strip()


def _decode_header(value: str) -> str:
    value = re.sub(r"\r?\n[ \t]+", " ", value)
    try:
        fragments = email.header.decode_header(value)
    except email.errors.HeaderParseError:
        fragments = [(value, None)]
    return "".join(
        decode_text(data, charset)
        if isinstance(data, bytes)
        else decode_text(data.encode("utf-8", errors="surrogateescape"))
        for data, charset in fragments
    ).strip()


def _extract_plain_body(msg: email.message.Message) -> str:
    # Do not descend into forwarded messages or multipart attachments.
    def parts(part: email.message.Message):
        if part.get_content_disposition() == "attachment" or part.get_filename():
            return
        if part.get_content_maintype() == "multipart":
            for child in part.get_payload() if part.is_multipart() else []:
                yield from parts(child)
        elif part.get_content_type() in ("text/plain", "text/html"):
            yield part

    plain: List[str] = []
    markup: List[str] = []
    for part in parts(msg):
        raw = part.get_payload(decode=True)
        if not raw:
            continue
        payload = decode_text(raw, part.get_content_charset()).strip()
        if payload:
            (plain if part.get_content_type() == "text/plain" else markup).append(payload)
    text = "\n\n".join(plain)
    if not text and markup:
        text = _html_to_text("\n".join(markup))
    return WS_COLLAPSE_RE.sub("\n\n", text.replace("\r\n", "\n")).strip()


def _sanitize_filename(raw: Optional[str]) -> str:
    if not raw:
        return ""
    decoded = _decode_header(str(raw))
    base = re.split(r"[/\\]", decoded)[-1].strip()
    base = re.sub(r"[\x00-\x1f\x7f]", "", base)
    return base[:160]


def _estimate_mime_part_size(part: email.message.Message) -> Optional[int]:
    """Estimate attachment byte size without base64-decoding large payloads into RAM."""
    payload = part.get_payload(decode=False)
    if payload is None or isinstance(payload, list):
        return None
    cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if isinstance(payload, str):
        if cte == "base64":
            total_chars = (
                len(payload)
                - payload.count("\n")
                - payload.count("\r")
                - payload.count(" ")
                - payload.count("\t")
            )
            if total_chars < 4:
                return 0
            tail = payload[-16:].rstrip()
            pad = 2 if tail.endswith("==") else (1 if tail.endswith("=") else 0)
            return max(0, (total_chars // 4) * 3 - pad)
        if cte == "quoted-printable":
            soft_crlf = payload.count("=\r\n")
            soft_lf = payload.count("=\n") - soft_crlf
            hex_escapes = max(0, payload.count("=") - soft_crlf - soft_lf)
            return max(0, len(payload) - soft_crlf * 3 - soft_lf * 2 - hex_escapes * 2)
        if payload.isascii():
            return len(payload)
        return len(payload.encode("utf-8", errors="surrogateescape"))
    if isinstance(payload, (bytes, bytearray)):
        if cte == "base64":
            total_chars = (
                len(payload)
                - payload.count(b"\n")
                - payload.count(b"\r")
                - payload.count(b" ")
                - payload.count(b"\t")
            )
            if total_chars < 4:
                return 0
            tail = bytes(payload[-16:]).rstrip()
            pad = 2 if tail.endswith(b"==") else (1 if tail.endswith(b"=") else 0)
            return max(0, (total_chars // 4) * 3 - pad)
        return len(payload)
    return None


def _extract_mime_attachments(msg: email.message.Message) -> List[Dict[str, Any]]:
    """Extract strictly safe attachment metadata (filename, content_type, byte_size, is_inline)."""
    attachments: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, bool]] = set()

    def walk(part: email.message.Message) -> None:
        ctype = (part.get_content_type() or "application/octet-stream").lower()
        disp = (part.get_content_disposition() or "").lower()
        raw_name = part.get_filename()
        is_multipart = part.get_content_maintype() == "multipart"
        if is_multipart:
            for child in part.get_payload() if part.is_multipart() else []:
                if isinstance(child, email.message.Message):
                    walk(child)
            return

        is_inline = disp == "inline" or (bool(part.get("Content-ID")) and disp != "attachment")
        is_attachment = disp == "attachment" or bool(raw_name) or (is_inline and ctype.startswith("image/"))
        if not is_attachment:
            return
        # Never leak raw forwarded message bodies via metadata
        fname = _sanitize_filename(raw_name) or f"attachment.{ctype.split('/')[-1][:12]}"
        byte_size = _estimate_mime_part_size(part)
        key = (fname.lower(), ctype, is_inline)
        if key in seen:
            return
        seen.add(key)
        entry: Dict[str, Any] = {
            "filename": fname,
            "content_type": ctype,
            "is_inline": is_inline,
        }
        if byte_size is not None:
            entry["byte_size"] = byte_size
        attachments.append(entry)

    walk(msg)
    return attachments[:20]


def _parse_emlx_bytes(raw: bytes) -> Tuple[bytes, Dict[str, Any]]:
    """Strip Apple Mail .emlx leading byte-count line and extract safe flags from trailing plist XML."""
    meta: Dict[str, Any] = {}
    nl = raw.find(b"\n")
    if nl > 0 and raw[:nl].strip().isdigit():
        byte_len = int(raw[:nl].strip())
        start = nl + 1
        mime_bytes = raw[start : start + byte_len]
        tail = raw[start + byte_len :]
        # Best-effort flag extraction from Apple Mail plist without executing anything
        m_flags = re.search(rb"<key>flags</key>\s*<integer>(\d+)</integer>", tail)
        if m_flags:
            flags_int = int(m_flags.group(1))
            meta["emlx_read"] = bool(flags_int & (1 << 0))
            meta["emlx_answered"] = bool(flags_int & (1 << 2))
            meta["emlx_flagged"] = bool(flags_int & (1 << 4))
        return mime_bytes, meta
    return raw, meta


def _normalize_msg_id(raw: Optional[str]) -> str:
    if not raw:
        return ""
    s = str(raw).strip()
    m = MSG_ID_TOKEN_RE.search(s)
    if m:
        return m.group(1).strip()
    return s.strip("<> \t\r\n")


def _parse_references(raw: Any) -> List[str]:
    if not raw:
        return []
    if isinstance(raw, list):
        out = [_normalize_msg_id(x) for x in raw]
        return [x for x in out if x][:30]
    text = str(raw)
    ids = [m.group(1).strip() for m in MSG_ID_TOKEN_RE.finditer(text) if m.group(1).strip()]
    if not ids:
        ids = [tok.strip("<> ") for tok in text.split() if "@" in tok]
    dedup: List[str] = []
    for mid in ids:
        if mid and mid not in dedup:
            dedup.append(mid)
    return dedup[:30]


def _normalize_subject_root(subject: str) -> str:
    cleaned = SUBJECT_PREFIX_RE.sub("", (subject or "").strip())
    return re.sub(r"\s+", " ", cleaned).strip()


def _extract_email_addr(header_val: str) -> str:
    _, addr = email.utils.parseaddr(header_val or "")
    return (addr or "").strip().lower()


def _strip_quoted_reply_body(body: str) -> str:
    """Keep fresh author text for deadline/commitment detection while excluding quoted history."""
    fresh_lines: List[str] = []
    for line in (body or "").splitlines():
        s = line.strip()
        if s.startswith(">"):
            continue
        if re.match(r"^(?:On .+ wrote:|在 .+ 写道[:：]|-{3,}\s*Original Message|-{3,}\s*原始邮件|From:\s+.+@.+)$", s, re.IGNORECASE):
            break
        fresh_lines.append(line)
    return "\n".join(fresh_lines).strip()


ISO_DATE_RE = re.compile(
    r"(?<!\d)(20\d{2})[-/](\d{1,2})[-/](\d{1,2})(?:[T ](\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?))?(?!\d)"
)
ZH_FULL_DATE_RE = re.compile(r"(20\d{2})年(\d{1,2})月(\d{1,2})[日号]")


def _extract_iso_due_at(deadlines: Sequence[str], combined_text: str) -> Optional[str]:
    """Normalize the primary explicit ISO / YYYY-MM-DD / YYYY年M月D日 deadline into `due_at`."""
    candidates = [combined_text, *deadlines]
    for text in candidates:
        if not text:
            continue
        m = ISO_DATE_RE.search(text)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            try:
                datetime(y, mo, d)
            except ValueError:
                continue
            date_part = f"{y:04d}-{mo:02d}-{d:02d}"
            if m.group(4):
                return f"{date_part}T{m.group(4)}"
            return date_part
        mz = ZH_FULL_DATE_RE.search(text)
        if mz:
            y, mo, d = int(mz.group(1)), int(mz.group(2)), int(mz.group(3))
            try:
                datetime(y, mo, d)
            except ValueError:
                continue
            return f"{y:04d}-{mo:02d}-{d:02d}"
    return None


def _resolve_emlx_folder_label(path: Path, root: Optional[Path] = None) -> str:
    """Resolve mailbox name from Apple Mail V10 `<Mailbox>.mbox/.../Messages/*.emlx` hierarchy."""
    stop = root.resolve() if root is not None else None
    for parent in path.parents:
        name = parent.name
        if name.lower().endswith(".mbox") and len(name) > 5:
            return name[:-5].strip() or "apple-mail"
        if stop is not None and parent.resolve() == stop:
            break
    return path.parent.name or "apple-mail"


def _read_mail_file_bytes(
    path: Path,
    *,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read a regular, non-dataless, non-symlink mail file safely with a hard RAM cap."""
    limit = MAX_MAIL_MESSAGE_BYTES if max_bytes is None else max_bytes
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise OSError("Not a regular mail file")
    if is_cloud_dataless(st) or st.st_size > limit:
        return None, 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        current = os.fstat(fh.fileno())
        if not os.path.samestat(current, st) or not stat.S_ISREG(current.st_mode):
            raise OSError("Mail file changed during read")
        if is_cloud_dataless(current) or current.st_size > limit:
            return None, 0
        raw = fh.read(limit + 1)
    if len(raw) > limit:
        return None, 0
    return raw, int(current.st_mtime * 1000)


def _open_safe_mbox(
    path: Path,
    *,
    max_mbox_bytes: Optional[int] = None,
) -> Tuple[Optional[mailbox.mbox], int]:
    """Validate regular/non-symlink/non-dataless/size bounds before opening an mbox archive."""
    limit = MAX_MBOX_FILE_BYTES if max_mbox_bytes is None else max_mbox_bytes
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise OSError("Not a regular mbox file")
    if is_cloud_dataless(st) or st.st_size > limit:
        return None, 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        current = os.fstat(fd)
        if not os.path.samestat(current, st) or not stat.S_ISREG(current.st_mode):
            raise OSError("mbox file changed before open")
        if is_cloud_dataless(current) or current.st_size > limit:
            return None, 0
    finally:
        os.close(fd)
    mb = mailbox.mbox(str(path), create=False)
    try:
        mb_file = getattr(mb, "_file", None)
        if mb_file is None or not os.path.samestat(os.fstat(mb_file.fileno()), st):
            raise OSError("mbox target changed during open")
    except Exception:
        mb.close()
        raise
    return mb, int(st.st_mtime * 1000)


def _read_mbox_message_bounded(
    mb: mailbox.mbox,
    key: Any,
    *,
    max_bytes: Optional[int] = None,
) -> Optional[bytes]:
    """Read a single mbox message bounded to `max_bytes` without unbounded RAM allocation."""
    limit = MAX_MAIL_MESSAGE_BYTES if max_bytes is None else max_bytes
    with closing(mb.get_file(key)) as mf:
        raw = mf.read(limit + 1)
    if len(raw) > limit:
        return None
    if os.linesep != "\n":
        raw = raw.replace(os.linesep.encode("ascii"), b"\n")
    return raw


def _emlx_mailbox_priority(dirname: str) -> Optional[int]:
    """Rank Apple Mail directories so INBOX and Sent are scanned before Archive / All Mail."""
    low = dirname.strip().lower()
    is_mbox = low.endswith(".mbox")
    label = low[:-5].strip() if is_mbox else low
    if label in INBOX_FOLDER_HINTS:
        return 0
    if label in SENT_FOLDER_HINTS:
        return 1
    if label in DRAFT_FOLDER_HINTS:
        return 3
    if label in ARCHIVE_FOLDER_HINTS:
        return 4
    if label in TRASH_FOLDER_HINTS:
        return 5
    if is_mbox and label not in CONTAINER_MBOX_NAMES:
        return 2
    return None


def _iter_emlx_newest_first(root: Path, max_files: int, *, scan_cap: Optional[int] = None) -> List[Path]:
    """Walk `.emlx` files priority-first (INBOX/Sent before Archive/All Mail) and return newest by mtime."""
    if max_files <= 0 or root.is_symlink() or not root.is_dir():
        return []
    cap = scan_cap if scan_cap is not None else max(max_files * 25, 10000)
    if cap <= 0:
        return []
    scored: List[Tuple[int, str, Path]] = []
    scanned = 0
    # Heap items: (priority, depth, path_str, path_obj, inherited_priority)
    heap: List[Tuple[int, int, str, Path, Optional[int]]] = [(2, 0, str(root), root, None)]
    while heap and scanned < cap:
        _prio, depth, _dstr, cur_dir, inherited = heapq.heappop(heap)
        try:
            with os.scandir(str(cur_dir)) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            if name.startswith("."):
                continue
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    own = _emlx_mailbox_priority(name)
                    if own is not None:
                        child_inherited: Optional[int] = own
                        child_prio = own
                    elif inherited is not None:
                        child_inherited = inherited
                        child_prio = inherited
                    else:
                        child_inherited = None
                        child_prio = 2
                    child_path = Path(entry.path)
                    heapq.heappush(heap, (child_prio, depth + 1, entry.path, child_path, child_inherited))
                    continue
                if not name.lower().endswith(".emlx"):
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st) or st.st_size > MAX_MAIL_MESSAGE_BYTES:
                continue
            p = Path(entry.path)
            scored.append((int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), entry.path, p))
            scanned += 1
            if scanned >= cap:
                break
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:max_files]]


def _extract_commitment_and_deadlines(subject: str, body: str) -> Tuple[Optional[str], List[str]]:
    fresh = _strip_quoted_reply_body(body)
    combined = f"{subject}\n{fresh}".strip()
    low = combined.lower()

    stage: Optional[str] = None
    if any(cue in low for cue in _RESCHEDULE_CUES):
        stage = "reschedule_or_cancel"
    elif any(cue in low for cue in _CHANGE_CUES):
        stage = "change"
    elif any(cue in low for cue in _PROMISE_CUES):
        stage = "promise"
    elif any(cue in low for cue in _REQUEST_CUES):
        stage = "request"

    deadlines: List[str] = []
    for pat in DEADLINE_PATTERNS:
        for m in pat.finditer(combined):
            hit = m.group(0).strip()
            if hit and hit not in deadlines:
                deadlines.append(hit)
                if len(deadlines) >= 6:
                    break
        if len(deadlines) >= 6:
            break
    return stage, deadlines


def _mime_message_to_record(
    rt: PluginRuntime,
    msg: email.message.Message,
    *,
    folder_label: str,
    locator: Optional[str] = None,
    file_time: Optional[int] = None,
    origin: str = "eml",
    emlx_meta: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    safe_headers: Dict[str, str] = {}
    for k, v in msg.raw_items():
        kl = k.lower()
        if kl in STRIPPED_HEADERS:
            continue
        if kl in SAFE_HEADER_KEYS:
            if kl in safe_headers and kl == "references":
                safe_headers[kl] = f"{safe_headers[kl]} {_decode_header(v)}"
            else:
                safe_headers[kl] = _decode_header(v)

    subject = safe_headers.get("subject") or "(No Subject)"
    sender = safe_headers.get("from") or "unknown"
    recipients = safe_headers.get("to") or ""
    cc = safe_headers.get("cc") or ""
    body = _extract_plain_body(msg)
    attachments = _extract_mime_attachments(msg)
    if not safe_headers.get("subject") and not body and not attachments:
        return None

    t_start = 0
    date_hdr = safe_headers.get("date")
    if date_hdr:
        try:
            dt = email.utils.parsedate_to_datetime(date_hdr)
            if dt is not None:
                t_start = int(dt.timestamp() * 1000)
        except Exception:
            pass

    msg_id = _normalize_msg_id(safe_headers.get("message-id"))
    in_reply_to = _normalize_msg_id(safe_headers.get("in-reply-to"))
    references = _parse_references(safe_headers.get("references"))
    if in_reply_to and in_reply_to not in references:
        references.append(in_reply_to)

    if msg_id:
        source_id = f"mail:{sha256_text(msg_id)[:32]}"
    elif t_start > 0:
        source_id = f"mail:{sha256_text(f'{sender}|{subject}|{t_start}')[:32]}"
    else:
        source_id = f"mail:{sha256_text(f'{sender}|{subject}|{body}')[:32]}"
    if t_start <= 0:
        t_start = rt.first_seen_ms(source_id, file_time or now_ms())

    sender_addr = _extract_email_addr(sender)
    is_automated = bool(
        safe_headers.get("list-unsubscribe")
        or (safe_headers.get("auto-submitted", "").lower() not in ("", "no"))
        or (safe_headers.get("precedence", "").lower() in {"bulk", "list", "junk", "auto_reply"})
        or (sender_addr and AUTO_SENDER_RE.search(sender_addr))
    )

    labels: List[str] = []
    if emlx_meta:
        if emlx_meta.get("emlx_answered"):
            labels.append("ANSWERED")
        if emlx_meta.get("emlx_flagged"):
            labels.append("FLAGGED")
        if emlx_meta.get("emlx_read") is False:
            labels.append("UNREAD")

    return {
        "source_id": source_id,
        "message_id": msg_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "provider_thread_id": "",
        "subject": subject,
        "sender": sender,
        "sender_addr": sender_addr,
        "recipients": recipients,
        "cc": cc,
        "t_start": t_start,
        "body": body,
        "folder": folder_label or "inbox",
        "labels": labels,
        "direction": None,
        "is_automated": is_automated,
        "attachments": attachments,
        "locator": locator,
        "origin": origin,
    }


def _resolve_direction(rec: Dict[str, Any], self_emails: Set[str]) -> str:
    explicit = str(rec.get("direction") or "").lower()
    if explicit in {"inbound", "outbound"}:
        return explicit
    labels = {str(x).upper() for x in (rec.get("labels") or [])}
    folder_low = str(rec.get("folder") or "").strip().lower()
    if "SENT" in labels or folder_low in SENT_FOLDER_HINTS:
        return "outbound"
    sender_addr = str(rec.get("sender_addr") or "").strip().lower()
    if sender_addr and sender_addr in self_emails:
        return "outbound"
    return "inbound"


def build_threaded_mail_events(
    rt: PluginRuntime,
    records: Sequence[Dict[str, Any]],
    *,
    self_emails: Optional[Sequence[str]] = None,
    dedupe: bool = False,
) -> List[Dict[str, Any]]:
    """Link RFC 5322 / provider threads, compute reply states & commitment cues, and emit v2 events."""
    if not records:
        return []

    self_set = {addr.strip().lower() for addr in (self_emails or []) if addr and addr.strip()}
    if dedupe:
        deduped: Dict[str, Dict[str, Any]] = {}
        for rec in records:
            sid = str(rec["source_id"])
            # Keep the richer record when the same Message-ID appears in multiple folders (e.g. Inbox + Sent)
            if sid not in deduped or len(rec.get("body") or "") > len(deduped[sid].get("body") or ""):
                deduped[sid] = dict(rec)
        items = list(deduped.values())
    else:
        items = [dict(r) for r in records]
    n = len(items)

    # Disjoint-set union over RFC 5322 Message-ID / In-Reply-To / References / provider_thread_id / subject fallback
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    id_owner: Dict[str, int] = {}
    provider_thr_owner: Dict[str, int] = {}
    subject_owner: Dict[str, int] = {}

    for idx, rec in enumerate(items):
        pthr = str(rec.get("provider_thread_id") or "").strip()
        if pthr:
            if pthr in provider_thr_owner:
                union(idx, provider_thr_owner[pthr])
            else:
                provider_thr_owner[pthr] = idx

        all_ids: List[str] = []
        if rec.get("message_id"):
            all_ids.append(str(rec["message_id"]))
        if rec.get("in_reply_to"):
            all_ids.append(str(rec["in_reply_to"]))
        for ref in rec.get("references") or []:
            if ref:
                all_ids.append(str(ref))

        for mid in all_ids:
            if mid in id_owner:
                union(idx, id_owner[mid])
            else:
                id_owner[mid] = idx

        # Fallback subject-root grouping ONLY when message lacks RFC threading headers AND
        # is either a reply/forward (Re:/Fwd:/回复:/转发:) or has no Message-ID at all.
        # Distinct root messages with separate Message-IDs and no reply prefix are never merged.
        if not pthr and not rec.get("in_reply_to") and not (rec.get("references") or []):
            raw_subj = str(rec.get("subject") or "").strip()
            subj_root = _normalize_subject_root(raw_subj).lower()
            is_reply_like = bool(SUBJECT_PREFIX_RE.match(raw_subj)) or not rec.get("message_id")
            if len(subj_root) >= 4 and subj_root != "(no subject)":
                if is_reply_like and subj_root in subject_owner:
                    union(idx, subject_owner[subj_root])
                elif subj_root not in subject_owner:
                    subject_owner[subj_root] = idx

    groups: Dict[int, List[Dict[str, Any]]] = {}
    for idx, rec in enumerate(items):
        groups.setdefault(find(idx), []).append(rec)

    events: List[Dict[str, Any]] = []
    for group in groups.values():
        group.sort(key=lambda r: (int(r["t_start"]), str(r["source_id"])))

        # Compute deterministic thread anchor rooted on earliest reference / provider thread / root message_id
        root_anchor = ""
        for rec in group:
            if rec.get("provider_thread_id"):
                root_anchor = f"pthr:{rec['provider_thread_id']}"
                break
        if not root_anchor:
            for rec in group:
                refs = rec.get("references") or []
                if refs:
                    root_anchor = f"mid:{refs[0]}"
                    break
                if rec.get("in_reply_to"):
                    root_anchor = f"mid:{rec['in_reply_to']}"
                    break
        if not root_anchor:
            first = group[0]
            root_anchor = f"mid:{first['message_id']}" if first.get("message_id") else f"sid:{first['source_id']}"

        thread_id = f"mail_thr_{sha256_text(root_anchor)[:16]}"
        thread_root_id = str(group[0].get("message_id") or group[0]["source_id"])
        thread_size = len(group)
        directions = [_resolve_direction(r, self_set) for r in group]

        for pos, rec in enumerate(group):
            direction = directions[pos]
            labels = sorted({str(x).upper() for x in (rec.get("labels") or []) if str(x).strip()})
            is_automated = bool(rec.get("is_automated"))
            later_outbound = next(
                (group[j] for j in range(pos + 1, thread_size) if directions[j] == "outbound"),
                None,
            )
            later_inbound = next(
                (group[j] for j in range(pos + 1, thread_size) if directions[j] == "inbound"),
                None,
            )

            replied = False
            replied_at_ms: Optional[int] = None
            reply_msg_id: Optional[str] = None
            if is_automated:
                reply_state = "informational"
            elif direction == "inbound":
                if later_outbound is not None:
                    replied = True
                    replied_at_ms = int(later_outbound["t_start"])
                    reply_msg_id = str(later_outbound.get("message_id") or later_outbound["source_id"])
                    reply_state = "replied"
                elif "ANSWERED" in labels:
                    replied = True
                    reply_state = "replied"
                else:
                    reply_state = "awaiting_reply"
            else:
                if later_inbound is not None:
                    replied = True
                    replied_at_ms = int(later_inbound["t_start"])
                    reply_msg_id = str(later_inbound.get("message_id") or later_inbound["source_id"])
                    reply_state = "peer_replied"
                else:
                    reply_state = "sent_waiting_peer"

            subject = str(rec.get("subject") or "(No Subject)")
            sender = str(rec.get("sender") or "unknown")
            recipients = str(rec.get("recipients") or "")
            cc = str(rec.get("cc") or "")
            body = str(rec.get("body") or "")
            folder = str(rec.get("folder") or "inbox")
            t_start = int(rec["t_start"])
            attachments = list(rec.get("attachments") or [])

            stage, deadlines = _extract_commitment_and_deadlines(subject, body)
            due_at = _extract_iso_due_at(deadlines, f"{subject}\n{_strip_quoted_reply_body(body)}")
            valid_until: Optional[int]
            if is_automated:
                signal_hint = "low"
                valid_until = t_start
            elif reply_state in {"awaiting_reply", "sent_waiting_peer"}:
                signal_hint = "high"
                valid_until = t_start + TTL_14D_MS
            else:
                # Keep replied / peer_replied messages durable (valid_until=None) so Core
                # evidence verification, curation, and commitment history never expire them.
                signal_hint = "high" if (deadlines or stage in {"request", "promise", "change", "reschedule_or_cancel"}) else "normal"
                valid_until = None

            header_lines = [f"From: {sender}"]
            if recipients:
                header_lines.append(f"To: {recipients}")
            if cc:
                header_lines.append(f"Cc: {cc}")
            if attachments:
                att_summary = ", ".join(
                    f"{a['filename']} ({a['content_type']})" for a in attachments[:6]
                )
                header_lines.append(f"Attachments: {att_summary}")
            header_summary = "\n".join(header_lines)
            full_text = f"{header_summary}\n\n{body}" if body else header_summary

            in_reply_to = str(rec.get("in_reply_to") or "")
            references = list(rec.get("references") or [])
            prev_in_thread = str(group[pos - 1].get("message_id") or group[pos - 1]["source_id"]) if pos > 0 else ""
            sender_email = str(rec.get("sender_addr") or _extract_email_addr(sender)).strip().lower()

            ctx: Dict[str, Any] = {
                "folder": folder,
                "origin": str(rec.get("origin") or "eml"),
                "from": sender[:200],
                "to": recipients[:300],
                "cc": cc[:300],
                "direction": direction,
                "reply_state": reply_state,
                "replied": replied,
                "is_automated": is_automated,
                "thread_id": thread_id,
                "thread_root_id": thread_root_id[:200],
                "thread_position": pos,
                "thread_size": thread_size,
                "has_message_id": bool(rec.get("message_id")),
                "auth_headers_stripped": True,
                "attachments": attachments,
                "attachment_count": len(attachments),
            }
            if sender_email and "@" in sender_email:
                ctx["from_email"] = sender_email[:200]
                ctx["sender_email"] = sender_email[:200]
            if rec.get("message_id"):
                ctx["message_id"] = str(rec["message_id"])[:200]
            if in_reply_to:
                ctx["in_reply_to"] = in_reply_to[:200]
            elif prev_in_thread:
                ctx["in_reply_to"] = prev_in_thread[:200]
            if references:
                ctx["references"] = [r[:200] for r in references[:20]]
            if replied_at_ms is not None:
                ctx["replied_at_ms"] = replied_at_ms
            if reply_msg_id:
                ctx["reply_message_id"] = reply_msg_id[:200]
            if labels:
                ctx["labels"] = labels[:20]
            if stage:
                ctx["commitment_stage"] = stage
            if deadlines:
                ctx["deadline_hints"] = deadlines
            if due_at:
                ctx["due_at"] = due_at

            anchors = [
                f"mail:folder:{folder}",
                f"mail:thread:{thread_id}",
                f"mail:state:{reply_state}",
            ]
            if stage:
                anchors.append(f"commitment:{stage}")

            att_sig = [
                (a.get("filename", ""), a.get("content_type", ""), a.get("byte_size"))
                for a in attachments
            ]
            hash_extra = {
                "direction": direction,
                "reply_state": reply_state,
                "replied": replied,
                "thread_id": thread_id,
                "thread_size": thread_size,
                "in_reply_to": ctx.get("in_reply_to", ""),
                "attachments": att_sig,
                "stage": stage or "",
                "deadlines": deadlines,
                "due_at": due_at or "",
                "labels": labels,
            }

            tags = ["email", folder, direction, reply_state]
            if attachments:
                tags.append("has_attachment")
            if stage:
                tags.append(stage)

            events.append(
                rt.make_event(
                    kind="email",
                    t_start=t_start,
                    source_id=str(rec["source_id"]),
                    title=subject,
                    text=full_text,
                    actor="self" if direction == "outbound" else sender[:120],
                    project=folder or "inbox",
                    project_hint=folder or "inbox",
                    tags=tags,
                    context=ctx,
                    anchors=anchors,
                    locator=rec.get("locator"),
                    privacy_tier="local_only",
                    pii_tags=["email_address"],
                    valid_until=valid_until,
                    signal_hint=signal_hint,
                    content_hash_extra=hash_extra,
                )
            )
    events.sort(key=lambda e: (int(e["t_start"]), str(e["provenance"]["source_id"])))
    return events


def parse_mail_files(
    rt: PluginRuntime,
    root: Path,
    max_messages: int,
    include_emlx: bool,
    *,
    self_emails: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """Parse `.eml`, `.mbox`, and optional `.emlx` files into threaded v2 email events."""
    records: List[Dict[str, Any]] = []
    files_scanned = 0
    for p in iter_files_limited(root, [".eml", ".mbox"], max_files=max_messages):
        if len(records) >= max_messages:
            break
        files_scanned += 1
        suf = p.suffix.lower()
        folder = p.parent.name or "mail"
        if suf == ".mbox":
            try:
                mb, file_time = _open_safe_mbox(p)
                if mb is None:
                    continue
                with closing(mb):
                    for key in mb.iterkeys():
                        if len(records) >= max_messages:
                            break
                        raw_msg = _read_mbox_message_bounded(mb, key)
                        if raw_msg is None:
                            continue
                        parsed = email.message_from_bytes(raw_msg, policy=email.policy.default)
                        rec = _mime_message_to_record(
                            rt,
                            parsed,
                            folder_label=p.stem,
                            locator=p.name,
                            file_time=file_time,
                            origin="mbox",
                        )
                        if rec is not None:
                            records.append(rec)
            except Exception:
                continue
        else:
            try:
                raw, file_time = _read_mail_file_bytes(p)
                if raw is None:
                    continue
                parsed = email.message_from_bytes(raw, policy=email.policy.default)
                rec = _mime_message_to_record(
                    rt,
                    parsed,
                    folder_label=folder,
                    locator=p.name,
                    file_time=file_time,
                    origin="eml",
                )
                if rec is not None:
                    records.append(rec)
            except Exception:
                continue

    if include_emlx and len(records) < max_messages:
        for p in _iter_emlx_newest_first(root, max_messages - len(records)):
            if len(records) >= max_messages:
                break
            files_scanned += 1
            try:
                raw_file, file_time = _read_mail_file_bytes(p)
                if raw_file is None:
                    continue
                raw, emlx_meta = _parse_emlx_bytes(raw_file)
                parsed = email.message_from_bytes(raw, policy=email.policy.default)
                rec = _mime_message_to_record(
                    rt,
                    parsed,
                    folder_label=_resolve_emlx_folder_label(p, root=root),
                    locator=p.name,
                    file_time=file_time,
                    origin="emlx",
                    emlx_meta=emlx_meta,
                )
                if rec is not None:
                    records.append(rec)
            except Exception:
                continue
    return build_threaded_mail_events(rt, records, self_emails=self_emails), files_scanned


def _parse_cli_json(stdout: str) -> Any:
    text = (stdout or "").lstrip("\ufeff").strip()
    start = re.search(r"(?m)^[ \t]*(?:\{|\[(?![A-Za-z]+\]))", text)
    if not start:
        return None
    try:
        return json.loads(text[start.start() :])
    except ValueError:
        return None


def _is_auth_failure(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    markers = (
        "needs authentication",
        "not signed in",
        "no credentials found",
        "need_user_authorization",
        "unauthorized",
        "authentication",
        "login required",
        "auth login",
        "token expired",
    )
    return any(m in combined for m in markers)


def _format_lark_addr(entry: Any) -> str:
    if isinstance(entry, dict):
        addr = str(entry.get("mail_address") or entry.get("email") or "").strip()
        name = str(entry.get("name") or "").strip()
        if name and addr:
            return f"{name} <{addr}>"
        return addr or name
    return str(entry or "").strip()


def _decode_b64url_text(data_str: str) -> str:
    if not data_str:
        return ""
    padded = data_str + "=" * (-len(data_str) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return decode_text(raw).strip()
    except Exception:
        return ""


def _extract_gmail_rest_parts(payload_obj: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]]]:
    plain_parts: List[str] = []
    html_parts: List[str] = []
    atts: List[Dict[str, Any]] = []

    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            return
        mime = str(node.get("mimeType") or "").lower()
        fname = _sanitize_filename(node.get("filename"))
        body_obj = node.get("body") if isinstance(node.get("body"), dict) else {}
        if fname or body_obj.get("attachmentId"):
            entry: Dict[str, Any] = {
                "filename": fname or f"attachment.{mime.split('/')[-1][:12] or 'bin'}",
                "content_type": mime or "application/octet-stream",
                "is_inline": False,
            }
            if isinstance(body_obj.get("size"), int):
                entry["byte_size"] = body_obj["size"]
            atts.append(entry)
            return
        if mime == "text/plain" and isinstance(body_obj.get("data"), str):
            decoded = _decode_b64url_text(body_obj["data"])
            if decoded:
                plain_parts.append(decoded)
        elif mime == "text/html" and isinstance(body_obj.get("data"), str):
            decoded = _decode_b64url_text(body_obj["data"])
            if decoded:
                html_parts.append(decoded)
        for child in node.get("parts") or []:
            walk(child)

    walk(payload_obj)
    text = "\n\n".join(plain_parts).strip()
    if not text and html_parts:
        text = _html_to_text("\n".join(html_parts))
    return text, atts


def _parse_gmail_cli_payload(rt: PluginRuntime, payload: Any) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        for k in ("messages", "items", "results", "threads"):
            if isinstance(payload.get(k), list):
                items = [x for x in payload[k] if isinstance(x, dict)]
                break

    records: List[Dict[str, Any]] = []
    for item in items:
        gid = str(item.get("id") or item.get("message_id") or item.get("messageId") or "").strip()
        payload_obj = item.get("payload") if isinstance(item.get("payload"), dict) else None
        headers_map: Dict[str, str] = {}
        raw_headers = item.get("headers") or (payload_obj.get("headers") if payload_obj else None)
        if isinstance(raw_headers, list):
            for h in raw_headers:
                if isinstance(h, dict) and h.get("name"):
                    kl = str(h["name"]).lower()
                    if kl not in STRIPPED_HEADERS and kl in SAFE_HEADER_KEYS:
                        headers_map[kl] = str(h.get("value") or "").strip()
        elif isinstance(raw_headers, dict):
            for hk, hv in raw_headers.items():
                kl = str(hk).lower()
                if kl not in STRIPPED_HEADERS and kl in SAFE_HEADER_KEYS:
                    headers_map[kl] = str(hv or "").strip()

        raw_subject = str(item.get("subject") or headers_map.get("subject") or "").strip()
        sender = str(item.get("from") or headers_map.get("from") or "unknown").strip()
        recipients = str(item.get("to") or headers_map.get("to") or "").strip()
        cc = str(item.get("cc") or headers_map.get("cc") or "").strip()
        body = str(item.get("body") or item.get("text") or item.get("plain_text") or "").strip()
        rest_atts: List[Dict[str, Any]] = []
        if payload_obj is not None:
            rest_body, rest_atts = _extract_gmail_rest_parts(payload_obj)
            if not body and rest_body:
                body = rest_body
        if not body:
            body = str(item.get("snippet") or "").strip()

        atts: List[Dict[str, Any]] = list(rest_atts)
        for att in item.get("attachments") or []:
            if not isinstance(att, dict):
                continue
            fname = _sanitize_filename(att.get("filename") or att.get("name"))
            if not fname:
                continue
            entry: Dict[str, Any] = {
                "filename": fname,
                "content_type": str(att.get("mimeType") or att.get("content_type") or "application/octet-stream").lower(),
                "is_inline": bool(att.get("is_inline")),
            }
            if isinstance(att.get("size"), int):
                entry["byte_size"] = att["size"]
            elif isinstance(att.get("byte_size"), int):
                entry["byte_size"] = att["byte_size"]
            atts.append(entry)

        if not raw_subject and not body and not atts:
            continue
        subject = raw_subject or "(No Subject)"

        msg_id = _normalize_msg_id(item.get("rfc_message_id") or headers_map.get("message-id") or gid)
        in_reply_to = _normalize_msg_id(item.get("in_reply_to") or headers_map.get("in-reply-to"))
        references = _parse_references(item.get("references") or headers_map.get("references"))
        if in_reply_to and in_reply_to not in references:
            references.append(in_reply_to)
        thread_id = str(item.get("threadId") or item.get("thread_id") or "").strip()

        t_start = 0
        for tk in ("internalDate", "internal_date", "timestamp", "date"):
            val = item.get(tk) or headers_map.get(tk)
            if not val:
                continue
            if tk == "date" and isinstance(val, str):
                try:
                    dt = email.utils.parsedate_to_datetime(val)
                    if dt is not None:
                        t_start = int(dt.timestamp() * 1000)
                        break
                except Exception:
                    pass
            parsed_ts = parse_iso_to_ms(val, 0)
            if parsed_ts > 0:
                t_start = parsed_ts
                break

        source_key = msg_id or gid or f"{sender}|{subject}|{t_start}"
        source_id = f"mail:{sha256_text(source_key)[:32]}"
        if t_start <= 0:
            t_start = rt.first_seen_ms(source_id, now_ms())

        raw_labels = item.get("labelIds") or item.get("labels") or []
        labels = [str(x).upper() for x in raw_labels if str(x).strip()] if isinstance(raw_labels, list) else []
        folder = "sent" if "SENT" in labels else "inbox"

        sender_addr = _extract_email_addr(sender)
        records.append(
            {
                "source_id": source_id,
                "message_id": msg_id,
                "in_reply_to": in_reply_to,
                "references": references,
                "provider_thread_id": f"gmail:{thread_id}" if thread_id else "",
                "subject": subject,
                "sender": sender,
                "sender_addr": sender_addr,
                "recipients": recipients,
                "cc": cc,
                "t_start": t_start,
                "body": body,
                "folder": folder,
                "labels": labels,
                "direction": "outbound" if "SENT" in labels else None,
                "is_automated": bool(sender_addr and AUTO_SENDER_RE.search(sender_addr)),
                "attachments": atts[:20],
                "locator": f"gmail://message/{gid}" if gid else None,
                "origin": "gmail_cli",
            }
        )
    return records


def _resolve_gmail_binary(gmail_cli_path: str = "") -> Tuple[Optional[str], Optional[str]]:
    raw = (gmail_cli_path or "").strip()
    if raw:
        cand = Path(raw).expanduser()
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return str(cand), None
        return None, "gmail_cli_path_invalid(file_missing_or_not_executable)"
    found = shutil.which("gmail")
    if found:
        return found, None
    return None, "gmail_cli_not_in_path(set_gmail_cli_path_or_install_gmail_cli)"


def fetch_gmail_cli_records(
    rt: PluginRuntime,
    *,
    query: str,
    max_messages: int,
    days_back: int = 14,
    gmail_cli_path: str = "",
    timeout_s: float = 15.0,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Read-only Gmail sync via official local `gmail` CLI (`gmail readonly read --json`)."""
    gmail_bin, bin_err = _resolve_gmail_binary(gmail_cli_path)
    if not gmail_bin:
        return [], bin_err
    limit = max(1, min(200, int(max_messages)))
    clean_query = (query or "").strip() or f"newer_than:{max(1, min(90, int(days_back)))}d -in:trash -in:spam"
    rc, out, err = run_cmd_safe(
        [gmail_bin, "readonly", "read", "--max", str(limit), "--json", "--", clean_query],
        timeout_s=timeout_s,
    )
    if rc == 124:
        return [], "gmail_cli_timeout"
    parsed = _parse_cli_json(out) if rc == 0 else None
    if rc == 0 and parsed is not None:
        if isinstance(parsed, dict) and (parsed.get("ok") is False or parsed.get("error")):
            err_txt = json.dumps(parsed.get("error"), ensure_ascii=False) if parsed.get("error") else ""
            return [], "gmail_auth_required" if _is_auth_failure(err_txt, err) else "gmail_cli_error"
        return _parse_gmail_cli_payload(rt, parsed), None
    if _is_auth_failure(out if rc != 0 or parsed is None else "", err):
        return [], "gmail_auth_required"
    if rc != 0:
        return [], f"gmail_cli_error(rc={rc})"
    return [], "gmail_invalid_response"


def _parse_lark_mail_messages(rt: PluginRuntime, messages: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for item in messages:
        if not isinstance(item, dict):
            continue
        mid = str(item.get("message_id") or "").strip()
        smtp_id = _normalize_msg_id(item.get("smtp_message_id") or mid)
        in_reply_to = _normalize_msg_id(item.get("in_reply_to") or item.get("reply_to_smtp_message_id"))
        references = _parse_references(item.get("references"))
        if in_reply_to and in_reply_to not in references:
            references.append(in_reply_to)
        thread_id = str(item.get("thread_id") or "").strip()

        raw_subject = str(item.get("subject") or "").strip()
        sender = _format_lark_addr(item.get("head_from") or item.get("from")) or "unknown"
        to_list = item.get("to") if isinstance(item.get("to"), list) else []
        cc_list = item.get("cc") if isinstance(item.get("cc"), list) else []
        recipients = ", ".join(x for x in (_format_lark_addr(a) for a in to_list) if x)
        cc = ", ".join(x for x in (_format_lark_addr(a) for a in cc_list) if x)

        body = str(item.get("body_plain_text") or item.get("body_preview") or "").strip()
        if not body and item.get("body_html"):
            body = _html_to_text(str(item["body_html"]))

        atts: List[Dict[str, Any]] = []
        for att in item.get("attachments") or []:
            if not isinstance(att, dict):
                continue
            fname = _sanitize_filename(att.get("filename"))
            if not fname:
                continue
            entry: Dict[str, Any] = {
                "filename": fname,
                "content_type": str(att.get("content_type") or "application/octet-stream").lower(),
                "is_inline": bool(att.get("is_inline")),
            }
            if isinstance(att.get("size"), int):
                entry["byte_size"] = att["size"]
            atts.append(entry)

        if not raw_subject and not body and not atts:
            continue
        subject = raw_subject or "(No Subject)"

        t_start = parse_iso_to_ms(item.get("internal_date") or item.get("date"), 0)
        source_key = smtp_id or mid or f"{sender}|{subject}|{t_start}"
        source_id = f"mail:{sha256_text(source_key)[:32]}"
        if t_start <= 0:
            t_start = rt.first_seen_ms(source_id, now_ms())

        state_num = item.get("message_state")
        state_text = str(item.get("message_state_text") or "").lower()
        folder = str(item.get("folder_id") or ("SENT" if state_num == 2 or state_text == "sent" else "INBOX")).lower()
        labels = [str(x).upper() for x in (item.get("label_ids") or []) if str(x).strip()]
        direction = "outbound" if (state_num == 2 or state_text == "sent" or folder == "sent") else "inbound"

        sender_addr = _extract_email_addr(sender)
        records.append(
            {
                "source_id": source_id,
                "message_id": smtp_id or mid,
                "in_reply_to": in_reply_to,
                "references": references,
                "provider_thread_id": f"larkmail:{thread_id}" if thread_id else "",
                "subject": subject,
                "sender": sender,
                "sender_addr": sender_addr,
                "recipients": recipients,
                "cc": cc,
                "t_start": t_start,
                "body": body,
                "folder": folder,
                "labels": labels,
                "direction": direction,
                "is_automated": bool(sender_addr and AUTO_SENDER_RE.search(sender_addr)),
                "attachments": atts[:20],
                "locator": f"larkmail://message/{mid}" if mid else None,
                "origin": "lark_mail_cli",
            }
        )
    return records


def fetch_lark_mail_cli_records(
    rt: PluginRuntime,
    *,
    mailbox_id: str,
    max_messages: int,
    days_back: int = 14,
    timeout_s: float = 15.0,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Read-only Lark Mail sync via official local `lark-cli mail +triage` and `+messages --html=false`."""
    if not shutil.which("lark-cli"):
        return [], "lark_mail_cli_missing"
    os.environ.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    os.environ.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    os.environ.setdefault("LARK_CLI_NO_PROXY_WARN", "1")
    mb = (mailbox_id or "me").strip() or "me"
    if not _SAFE_MAIL_CLI_ID_RE.match(mb):
        return [], "lark_mail_invalid_mailbox"
    limit = max(1, min(200, int(max_messages)))
    bounded_days = max(1, min(90, int(days_back)))
    now_utc = datetime.now(timezone.utc)
    start_iso = (now_utc - timedelta(days=bounded_days)).strftime("%Y-%m-%dT00:00:00Z")
    end_iso = now_utc.strftime("%Y-%m-%dT23:59:59Z")

    folder_ids: List[List[str]] = []
    for folder in ("inbox", "sent"):
        triage_filter = {
            "folder": folder,
            "time_range": {"start_time": start_iso, "end_time": end_iso},
        }
        rc, out, err = run_cmd_safe(
            [
                "lark-cli",
                "mail",
                "+triage",
                "--as",
                "user",
                "--mailbox",
                mb,
                "--filter",
                json.dumps(triage_filter),
                "--max",
                str(limit),
                "--format",
                "json",
            ],
            timeout_s=timeout_s,
        )
        if rc == 124:
            return [], "lark_mail_timeout"
        parsed = _parse_cli_json(out)
        if rc != 0 or not isinstance(parsed, dict):
            return [], "lark_mail_auth_required" if _is_auth_failure(out, err) else f"lark_mail_triage_error(rc={rc})"
        if parsed.get("ok") is False or parsed.get("error"):
            err_txt = json.dumps(parsed.get("error"), ensure_ascii=False) if parsed.get("error") else ""
            return [], "lark_mail_auth_required" if _is_auth_failure(err_txt, err) else "lark_mail_triage_failed"
        data_obj = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
        if not isinstance(data_obj.get("messages"), list):
            return [], "lark_mail_invalid_response"
        ids_for_folder: List[str] = []
        for row in data_obj.get("messages") or []:
            if isinstance(row, dict) and row.get("message_id"):
                mid = str(row["message_id"]).strip()
                if mid and _SAFE_MAIL_CLI_ID_RE.match(mid) and mid not in ids_for_folder:
                    ids_for_folder.append(mid)
                    if len(ids_for_folder) >= limit:
                        break
        folder_ids.append(ids_for_folder)

    msg_ids: List[str] = []
    seen_mids: Set[str] = set()
    idx = 0
    while len(msg_ids) < limit:
        progressed = False
        for ids in folder_ids:
            if idx < len(ids):
                progressed = True
                mid = ids[idx]
                if mid not in seen_mids:
                    seen_mids.add(mid)
                    msg_ids.append(mid)
                    if len(msg_ids) >= limit:
                        break
        if not progressed:
            break
        idx += 1

    if not msg_ids:
        return [], None

    rc, out, err = run_cmd_safe(
        [
            "lark-cli",
            "mail",
            "+messages",
            "--as",
            "user",
            "--mailbox",
            mb,
            "--message-ids",
            ",".join(msg_ids),
            "--html=false",
            "--format",
            "json",
        ],
        timeout_s=timeout_s,
    )
    if rc == 124:
        return [], "lark_mail_timeout"
    parsed = _parse_cli_json(out)
    if rc != 0 or not isinstance(parsed, dict):
        return [], "lark_mail_auth_required" if _is_auth_failure(out, err) else f"lark_mail_fetch_error(rc={rc})"
    if parsed.get("ok") is False or parsed.get("error"):
        err_txt = json.dumps(parsed.get("error"), ensure_ascii=False) if parsed.get("error") else ""
        return [], "lark_mail_auth_required" if _is_auth_failure(err_txt, err) else "lark_mail_fetch_failed"
    data_obj = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
    raw_msgs = data_obj.get("messages")
    if not isinstance(raw_msgs, list):
        return [], "lark_mail_invalid_response"
    return _parse_lark_mail_messages(rt, raw_msgs), None


def _iter_local_mail_files(
    roots: Sequence[Path],
    scan_cap: int = 10000,
) -> Tuple[List[Tuple[int, str, Path]], bool]:
    """Deterministically enumerate .eml and .mbox files across configured roots without following symlinks."""
    found: List[Tuple[int, str, Path]] = []
    seen_real: Set[str] = set()
    had_error = False
    for root_idx, root in enumerate(roots):
        if len(found) >= scan_cap:
            break
        if root.is_symlink() or not root.exists() or not root.is_dir():
            continue
        try:
            root_real = root.resolve()
        except OSError:
            had_error = True
            continue
        for dirpath, dirnames, filenames in os.walk(str(root)):
            dirnames[:] = sorted(
                d for d in dirnames if not d.startswith(".") and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                low = fname.lower()
                if not (low.endswith(".eml") or low.endswith(".mbox")):
                    continue
                p = Path(dirpath) / fname
                try:
                    st = p.lstat()
                    if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st):
                        continue
                    resolved = p.resolve()
                except OSError:
                    had_error = True
                    continue
                real_str = str(resolved)
                if real_str in seen_real:
                    continue
                seen_real.add(real_str)
                try:
                    rel = resolved.relative_to(root_real).as_posix()
                except ValueError:
                    continue
                found.append((root_idx, rel, p))
                if len(found) >= scan_cap:
                    break
            if len(found) >= scan_cap:
                break
    found.sort(key=lambda item: (item[0], item[1]))
    return found, had_error


def _collect_local_records(
    rt: PluginRuntime,
    files: Sequence[Tuple[int, str, Path]],
    walk_err: bool,
    limit: int,
    seen_hashes: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[str], bool, Optional[str]]:
    """Collect up to `limit` unseen local .eml/.mbox records without skipping failed entries."""
    if limit <= 0:
        return [], list(seen_hashes), False, "local_mail_read_error" if walk_err else None
    seen_list = list(seen_hashes)
    seen_set = set(seen_list)

    def _scan(active_seen: Set[str]) -> Tuple[List[Dict[str, Any]], List[str], bool, bool]:
        recs: List[Dict[str, Any]] = []
        newly_seen: List[str] = []
        has_more = False
        had_err = walk_err
        for root_idx, rel, p in files:
            suf = p.suffix.lower()
            folder = p.parent.name or "mail"
            if suf == ".mbox":
                try:
                    mb, file_time = _open_safe_mbox(p)
                    if mb is None:
                        continue
                    with closing(mb):
                        for idx, key in enumerate(mb.iterkeys()):
                            item_hash = sha256_text(f"{root_idx}:{rel}#{idx:08d}")[:24]
                            if item_hash in active_seen:
                                continue
                            if len(recs) >= limit:
                                has_more = True
                                return recs, newly_seen, has_more, had_err
                            try:
                                raw_msg = _read_mbox_message_bounded(mb, key)
                                if raw_msg is None:
                                    newly_seen.append(item_hash)
                                    continue
                                parsed = email.message_from_bytes(raw_msg, policy=email.policy.default)
                                rec = _mime_message_to_record(
                                    rt,
                                    parsed,
                                    folder_label=p.stem,
                                    locator=p.name,
                                    file_time=file_time,
                                    origin="mbox",
                                )
                            except Exception:
                                had_err = True
                                continue
                            newly_seen.append(item_hash)
                            if rec is not None:
                                recs.append(rec)
                except Exception:
                    had_err = True
                    continue
            else:
                item_hash = sha256_text(f"{root_idx}:{rel}")[:24]
                if item_hash in active_seen:
                    continue
                if len(recs) >= limit:
                    has_more = True
                    return recs, newly_seen, has_more, had_err
                try:
                    raw_file, file_time = _read_mail_file_bytes(p)
                    if raw_file is None:
                        newly_seen.append(item_hash)
                        continue
                    parsed = email.message_from_bytes(raw_file, policy=email.policy.default)
                    rec = _mime_message_to_record(
                        rt,
                        parsed,
                        folder_label=folder,
                        locator=p.name,
                        file_time=file_time,
                        origin="eml",
                    )
                except Exception:
                    had_err = True
                    continue
                newly_seen.append(item_hash)
                if rec is not None:
                    recs.append(rec)
        return recs, newly_seen, has_more, had_err

    recs, newly_seen, has_more, had_err = _scan(seen_set)
    if not recs and not had_err and seen_set:
        seen_list = []
        seen_set = set()
        recs, newly_seen, has_more, had_err = _scan(seen_set)

    if has_more or had_err:
        next_seen = (seen_list + [h for h in newly_seen if h not in seen_set])[-5000:]
    else:
        next_seen = []
    err_note = "local_mail_read_error" if had_err else None
    return recs, next_seen, has_more, err_note


def _collect_apple_mail_records(
    rt: PluginRuntime,
    apple_mail: Path,
    emlx_files: Sequence[Path],
    limit: int,
    seen_hashes: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[str], bool, Optional[str]]:
    """Collect up to `limit` unseen Apple Mail .emlx records without skipping failed entries."""
    if limit <= 0 or not emlx_files:
        return [], list(seen_hashes), False, None
    seen_list = list(seen_hashes)
    seen_set = set(seen_list)

    def _scan(active_seen: Set[str]) -> Tuple[List[Dict[str, Any]], List[str], bool, bool]:
        recs: List[Dict[str, Any]] = []
        newly_seen: List[str] = []
        has_more = False
        had_err = False
        for p in emlx_files:
            item_hash = sha256_text(str(p))[:24]
            if item_hash in active_seen:
                continue
            if len(recs) >= limit:
                has_more = True
                return recs, newly_seen, has_more, had_err
            try:
                raw_file, file_time = _read_mail_file_bytes(p)
                if raw_file is None:
                    newly_seen.append(item_hash)
                    continue
                raw, emlx_meta = _parse_emlx_bytes(raw_file)
                parsed = email.message_from_bytes(raw, policy=email.policy.default)
                rec = _mime_message_to_record(
                    rt,
                    parsed,
                    folder_label=_resolve_emlx_folder_label(p, root=apple_mail),
                    locator=p.name,
                    file_time=file_time,
                    origin="emlx",
                    emlx_meta=emlx_meta,
                )
            except Exception:
                had_err = True
                continue
            newly_seen.append(item_hash)
            if rec is not None:
                recs.append(rec)
        return recs, newly_seen, has_more, had_err

    recs, newly_seen, has_more, had_err = _scan(seen_set)
    if not recs and not had_err and seen_set:
        seen_list = []
        seen_set = set()
        recs, newly_seen, has_more, had_err = _scan(seen_set)

    if has_more or had_err:
        next_seen = (seen_list + [h for h in newly_seen if h not in seen_set])[-5000:]
    else:
        next_seen = []
    err_note = "apple_mail_read_error" if had_err else None
    return recs, next_seen, has_more, err_note


def _collect_remote_page(
    fetched_records: Sequence[Dict[str, Any]],
    limit: int,
    seen_ids: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[str], bool]:
    """Select up to `limit` unseen records from a remote batch and compute next opaque cursor."""
    if limit <= 0 or not fetched_records:
        return [], list(seen_ids), False
    seen_list = list(seen_ids)
    seen_set = set(seen_list)
    unseen = [r for r in fetched_records if str(r.get("source_id") or "") not in seen_set]
    if not unseen and seen_set:
        seen_list = []
        seen_set = set()
        unseen = list(fetched_records)
    selected = unseen[:limit]
    has_more = len(unseen) > limit
    if has_more:
        added = [str(r.get("source_id") or "") for r in selected if r.get("source_id")]
        next_seen = (seen_list + [sid for sid in added if sid not in seen_set])[-5000:]
    else:
        next_seen = []
    return selected, next_seen, has_more


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "mail_dirs": [],
            "self_emails": [],
            "read_apple_mail_emlx": False,
            "enable_gmail_cli": False,
            "gmail_cli_path": "",
            "gmail_query": "newer_than:14d -in:trash -in:spam",
            "enable_lark_mail_cli": False,
            "lark_mailbox": "me",
            "days_back": "14",
            "max_messages": "200",
        }
    )
    try:
        max_messages = max(1, min(rt.rate_cap, int(str(cfg.get("max_messages") or "200").strip())))
    except ValueError:
        max_messages = 200
    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
    except ValueError:
        days_back = 14
    self_emails = parse_csv_list(cfg.get("self_emails"))

    if rt.is_fixture_mode:
        fixture_self = self_emails or ["maintainer@example.invalid"]
        evs, _ = parse_mail_files(
            rt,
            rt.fixture_dir,
            max_messages,
            include_emlx=False,
            self_emails=fixture_self,
        )
        ingest = rt.post_events(evs)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    checkpoint = rt.load_checkpoint()
    raw_progress = checkpoint.get("progress") if isinstance(checkpoint.get("progress"), dict) else {}
    raw_seen = raw_progress.get("seen") if isinstance(raw_progress.get("seen"), dict) else {}
    provider_seen: Dict[str, List[str]] = {}
    for prov in ("local", "apple_mail", "gmail", "lark_mail"):
        vals = raw_seen.get(prov)
        provider_seen[prov] = [str(v) for v in vals if isinstance(v, str) and v][:5000] if isinstance(vals, list) else []
    raw_turn = raw_progress.get("provider_turn")
    provider_turn = raw_turn if (isinstance(raw_turn, int) and not isinstance(raw_turn, bool) and raw_turn >= 0) else 0

    active_providers: List[str] = ["local"]
    if cfg.get("read_apple_mail_emlx") is True:
        active_providers.append("apple_mail")
    if cfg.get("enable_gmail_cli") is True:
        active_providers.append("gmail")
    if cfg.get("enable_lark_mail_cli") is True:
        active_providers.append("lark_mail")

    start_idx = provider_turn % len(active_providers)
    ordered_providers = active_providers[start_idx:] + active_providers[:start_idx]

    roots = [rt.data_dir / "inbox" / "mail"]
    for raw_dir in parse_csv_list(cfg.get("mail_dirs")):
        roots.append(Path(raw_dir).expanduser())

    records: List[Dict[str, Any]] = []
    notes: List[str] = []
    advisory_notes: List[str] = []
    next_provider_seen: Dict[str, List[str]] = {k: list(v) for k, v in provider_seen.items()}
    provider_has_more: Dict[str, bool] = {}
    provider_failed: Set[str] = set()
    local_files_cache: Optional[Tuple[List[Tuple[int, str, Path]], bool]] = None
    emlx_files_cache: Optional[List[Path]] = None
    remote_cache: Dict[str, List[Dict[str, Any]]] = {}

    def _run_provider(prov: str, quota: int, rem_total: int) -> int:
        nonlocal local_files_cache, emlx_files_cache
        if quota <= 0:
            return 0
        if prov == "local":
            if local_files_cache is None:
                local_files_cache = _iter_local_mail_files(roots)
            files, walk_err = local_files_cache
            recs, n_seen, has_more, err_note = _collect_local_records(
                rt, files, walk_err, quota, next_provider_seen["local"]
            )
            next_provider_seen["local"] = n_seen
            provider_has_more["local"] = has_more
            if err_note:
                provider_failed.add("local")
                if err_note not in notes:
                    notes.append(err_note)
            records.extend(recs)
            return len(recs)

        if prov == "apple_mail":
            apple_mail = Path.home() / "Library" / "Mail"
            if not apple_mail.exists():
                provider_has_more["apple_mail"] = False
                return 0
            if emlx_files_cache is None:
                try:
                    os.listdir(str(apple_mail))
                except OSError as exc:
                    provider_failed.add("apple_mail")
                    provider_has_more["apple_mail"] = False
                    notes.append(f"apple_mail_permission_required({type(exc).__name__})")
                    return 0
                win_size = min(2000, max(len(next_provider_seen["apple_mail"]) + rem_total + 1, max_messages * 4, 200))
                emlx_files_cache = _iter_emlx_newest_first(apple_mail, win_size)
            recs, n_seen, has_more, err_note = _collect_apple_mail_records(
                rt, apple_mail, emlx_files_cache, quota, next_provider_seen["apple_mail"]
            )
            next_provider_seen["apple_mail"] = n_seen
            provider_has_more["apple_mail"] = has_more
            if err_note:
                provider_failed.add("apple_mail")
                if err_note not in notes:
                    notes.append(err_note)
            records.extend(recs)
            return len(recs)

        if prov == "gmail":
            if "gmail" not in remote_cache:
                raw_gq = str(cfg.get("gmail_query") or "").strip()
                if not raw_gq or raw_gq == "newer_than:14d -in:trash -in:spam":
                    raw_gq = f"newer_than:{days_back}d -in:trash -in:spam"
                fetch_limit = min(200, len(next_provider_seen["gmail"]) + max(quota, rem_total) + 1)
                g_recs, g_note = fetch_gmail_cli_records(
                    rt,
                    query=raw_gq,
                    max_messages=fetch_limit,
                    days_back=days_back,
                    gmail_cli_path=str(cfg.get("gmail_cli_path") or ""),
                )
                if g_note:
                    provider_failed.add("gmail")
                    if g_note.startswith("gmail_cli_not_in_path("):
                        advisory_notes.append(g_note)
                    else:
                        notes.append(g_note)
                    if not g_recs:
                        provider_has_more["gmail"] = False
                        return 0
                remote_cache["gmail"] = g_recs
            recs, n_seen, has_more = _collect_remote_page(
                remote_cache["gmail"], quota, next_provider_seen["gmail"]
            )
            next_provider_seen["gmail"] = n_seen
            provider_has_more["gmail"] = has_more
            records.extend(recs)
            return len(recs)

        if prov == "lark_mail":
            if "lark_mail" not in remote_cache:
                fetch_limit = min(200, len(next_provider_seen["lark_mail"]) + max(quota, rem_total) + 1)
                l_recs, l_note = fetch_lark_mail_cli_records(
                    rt,
                    mailbox_id=str(cfg.get("lark_mailbox") or "me"),
                    max_messages=fetch_limit,
                    days_back=days_back,
                )
                if l_note:
                    provider_failed.add("lark_mail")
                    notes.append(l_note)
                    if not l_recs:
                        provider_has_more["lark_mail"] = False
                        return 0
                remote_cache["lark_mail"] = l_recs
            recs, n_seen, has_more = _collect_remote_page(
                remote_cache["lark_mail"], quota, next_provider_seen["lark_mail"]
            )
            next_provider_seen["lark_mail"] = n_seen
            provider_has_more["lark_mail"] = has_more
            records.extend(recs)
            return len(recs)

        return 0

    remaining = max_messages
    n_provs = len(ordered_providers)
    for idx, prov in enumerate(ordered_providers):
        if remaining <= 0:
            break
        left_provs = n_provs - idx
        quota = (remaining + left_provs - 1) // left_provs
        added = _run_provider(prov, quota, remaining)
        remaining = max(0, remaining - added)

    while remaining > 0:
        progressed = 0
        for prov in ordered_providers:
            if remaining <= 0:
                break
            if not provider_has_more.get(prov) or prov in provider_failed:
                continue
            added = _run_provider(prov, remaining, remaining)
            remaining = max(0, remaining - added)
            progressed += added
        if progressed == 0:
            break

    events = build_threaded_mail_events(rt, records[:max_messages], self_emails=self_emails, dedupe=True)
    ingest = rt.post_events(events)
    full_ack = _is_full_ack(ingest, len(events))
    if not full_ack:
        notes.append("ingest_incomplete_ack")

    # If local/Apple Mail sources already produced events and the only issue is optional Gmail CLI
    # not being on system PATH, ingest cleanly without blocking overall channel health.
    degraded = bool(notes) or (bool(advisory_notes) and not events)
    all_notes = [*notes, *advisory_notes]
    if not events and not all_notes:
        all_notes.append("本地邮件投放目录 {data_dir}/inbox/mail 暂无邮件，且未开启外部邮箱通道。")

    if full_ack:
        next_turn = (provider_turn + 1) if (len(active_providers) > 1 and (events or not degraded)) else provider_turn
        next_progress = {
            "provider_turn": next_turn,
            "seen": next_provider_seen,
        }
    else:
        next_progress = {
            "provider_turn": provider_turn,
            "seen": provider_seen,
        }

    rt.save_checkpoint(
        {
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if degraded else now_ms(),
            "submitted": len(events),
            "progress": next_progress,
        }
    )
    rt.emit_summary(status="degraded" if degraded else "ok", ingest=ingest, notes=all_notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
