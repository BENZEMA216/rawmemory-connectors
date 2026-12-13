#!/usr/bin/env python3
"""Fail-closed local email connector (.eml / .mbox / optional Apple Mail .emlx) (`email.local`)."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import mailbox
import os
import re
import sys
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    decode_text,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-mail"
SOURCE_NS = "email.local"
DEFAULT_PRIVACY = "local_only"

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
    }
)
WS_COLLAPSE_RE = re.compile(r"\n{3,}")


class _VisibleHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.hidden = ""

    def handle_starttag(self, tag, attrs):
        if self.hidden:
            return
        if tag in {"script", "style", "head", "template", "noscript"}:
            self.hidden = tag
        elif tag in {"br", "div", "p", "li", "tr", "hr", "blockquote", "h1", "h2", "h3"}:
            self.parts.append("\n")
        elif tag in {"td", "th"}:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag == self.hidden:
            self.hidden = ""
        elif not self.hidden and tag in {"div", "p", "li", "tr", "blockquote", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _extract_plain_body(msg: email.message.Message) -> str:
    # Do not descend into forwarded messages or multipart attachments.
    def parts(part):
        if part.get_content_disposition() == "attachment" or part.get_filename():
            return
        if part.get_content_maintype() == "multipart":
            for child in part.get_payload() if part.is_multipart() else []:
                yield from parts(child)
        elif part.get_content_type() in ("text/plain", "text/html"):
            yield part

    plain, markup = [], []
    for part in parts(msg):
        raw = part.get_payload(decode=True)
        if not raw:
            continue
        payload = decode_text(raw, part.get_content_charset()).strip()
        if payload:
            (plain if part.get_content_type() == "text/plain" else markup).append(payload)
    text = "\n\n".join(plain)
    if not text and markup:
        parser = _VisibleHTML()
        parser.feed("\n".join(markup))
        parser.close()
        text = "".join(parser.parts)
    return WS_COLLAPSE_RE.sub("\n\n", text.replace("\r\n", "\n")).strip()


def _decode_header(value: str) -> str:
    value = re.sub(r"\r?\n[ \t]+", " ", value)
    try:
        fragments = email.header.decode_header(value)
    except email.errors.HeaderParseError:
        fragments = [(value, None)]
    return "".join(decode_text(data, charset) if isinstance(data, bytes)
                   else decode_text(data.encode("utf-8", errors="surrogateescape"))
                   for data, charset in fragments).strip()


def _parse_emlx_bytes(raw: bytes) -> bytes:
    """Strip Apple Mail .emlx leading byte-count line and trailing plist XML."""
    nl = raw.find(b"\n")
    if nl > 0 and raw[:nl].strip().isdigit():
        byte_len = int(raw[:nl].strip())
        start = nl + 1
        return raw[start : start + byte_len]
    return raw


def _message_to_event(
    rt: PluginRuntime,
    msg: email.message.Message,
    *,
    folder_label: str,
    locator: Optional[str] = None,
    file_time: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    # Strip sensitive transport/auth headers defensively
    safe_headers: Dict[str, str] = {}
    for k, v in msg.raw_items():
        if k.lower() in STRIPPED_HEADERS:
            continue
        if k.lower() in {"from", "to", "cc", "subject", "date", "message-id", "in-reply-to"}:
            safe_headers[k.lower()] = _decode_header(v)

    subject = safe_headers.get("subject") or "(No Subject)"
    sender = safe_headers.get("from") or "unknown"
    recipients = safe_headers.get("to") or ""
    body = _extract_plain_body(msg)
    if not safe_headers.get("subject") and not body:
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

    msg_id = safe_headers.get("message-id", "").strip("<> ").strip()
    if msg_id:
        source_id = f"mail:{sha256_text(msg_id)[:32]}"
    elif t_start > 0:
        source_id = f"mail:{sha256_text(f'{sender}|{subject}|{t_start}')[:32]}"
    else:
        source_id = f"mail:{sha256_text(f'{sender}|{subject}|{body}')[:32]}"
    if t_start <= 0:
        t_start = rt.first_seen_ms(source_id, file_time or now_ms())

    header_summary = f"From: {sender}" + (f"\nTo: {recipients}" if recipients else "")
    full_text = f"{header_summary}\n\n{body}" if body else header_summary

    return rt.make_event(
        kind="email",
        t_start=t_start,
        source_id=source_id,
        title=subject,
        text=full_text,
        actor=sender[:120],
        project=folder_label or "inbox",
        tags=["email", folder_label or "inbox"],
        context={
            "folder": folder_label,
            "from": sender[:200],
            "to": recipients[:300],
            "has_message_id": bool(msg_id),
            "auth_headers_stripped": True,
        },
        anchors=[f"mail:folder:{folder_label}"],
        locator=locator,
        privacy_tier="local_only",
        pii_tags=["email_address"],
    )


def parse_mail_files(rt: PluginRuntime, root: Path, max_messages: int, include_emlx: bool) -> Tuple[List[Dict[str, Any]], int]:
    events: List[Dict[str, Any]] = []
    files_scanned = 0
    suffixes = [".eml", ".mbox", ".emlx"] if include_emlx else [".eml", ".mbox"]
    for p in iter_files_limited(root, suffixes, max_files=max_messages):
        if len(events) >= max_messages:
            break
        files_scanned += 1
        suf = p.suffix.lower()
        folder = p.parent.name or "mail"
        if suf == ".mbox":
            try:
                file_time = int(p.stat().st_mtime * 1000)
                with closing(mailbox.mbox(str(p), create=False)) as mb:
                    for key in mb.iterkeys():
                        if len(events) >= max_messages:
                            break
                        parsed = email.message_from_bytes(mb.get_bytes(key), policy=email.policy.default)
                        ev = _message_to_event(rt, parsed, folder_label=p.stem, locator=p.name, file_time=file_time)
                        if ev is not None:
                            events.append(ev)
            except Exception:
                continue
        else:
            try:
                raw = p.read_bytes()
                if suf == ".emlx":
                    raw = _parse_emlx_bytes(raw)
                parsed = email.message_from_bytes(raw, policy=email.policy.default)
                ev = _message_to_event(rt, parsed, folder_label=folder, locator=p.name,
                                       file_time=int(p.stat().st_mtime * 1000))
                if ev is not None:
                    events.append(ev)
            except Exception:
                continue
    return events, files_scanned


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "mail_dirs": [],
            "read_apple_mail_emlx": False,
            "max_messages": "200",
        }
    )
    try:
        max_messages = max(1, min(2000, int(str(cfg.get("max_messages") or "200").strip())))
    except ValueError:
        max_messages = 200

    events: List[Dict[str, Any]] = []
    notes: List[str] = []

    if rt.is_fixture_mode:
        evs, _ = parse_mail_files(rt, rt.fixture_dir, max_messages, include_emlx=False)
        ingest = rt.post_events(evs)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    checkpoint = rt.load_checkpoint()
    roots = [rt.data_dir / "inbox" / "mail"]
    for raw_dir in parse_csv_list(cfg.get("mail_dirs")):
        roots.append(Path(raw_dir).expanduser())

    for root in roots:
        if len(events) >= max_messages:
            break
        if root.exists():
            evs, _ = parse_mail_files(rt, root, max_messages - len(events), include_emlx=False)
            events.extend(evs)

    if cfg.get("read_apple_mail_emlx") is True and len(events) < max_messages:
        apple_mail = Path.home() / "Library" / "Mail"
        if apple_mail.exists():
            try:
                # Non-blocking quick access probe before walking
                os.listdir(str(apple_mail))
                evs, _ = parse_mail_files(rt, apple_mail, max_messages - len(events), include_emlx=True)
                events.extend(evs)
            except OSError as exc:
                notes.append(f"apple_mail_permission_required({type(exc).__name__})")

    degraded = bool(notes)
    if not events and not notes:
        notes.append("本地邮件投放目录 {data_dir}/inbox/mail 暂无 .eml/.mbox 文件；可拖入邮件归档或在插件设置中添加 mail_dirs。")

    ingest = rt.post_events(events)
    rt.save_checkpoint({"last_sync_ms": checkpoint.get("last_sync_ms", 0) if degraded else now_ms(),
                        "submitted": len(events)})
    rt.emit_summary(status="degraded" if degraded else "ok", ingest=ingest, notes=notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
