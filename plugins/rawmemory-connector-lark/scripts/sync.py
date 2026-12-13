#!/usr/bin/env python3
"""Lark / Feishu read-only connector via official local `lark-cli` (`im.lark`)."""

from __future__ import annotations

import json
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import PluginRuntime, now_ms, parse_iso_to_ms, run_cmd_safe, sha256_text  # noqa: E402

PLUGIN_ID = "rawmemory-connector-lark"
SOURCE_NS = "im.lark"
DEFAULT_PRIVACY = "local_only"


def _extract_list(payload: Any, keys: List[str]) -> Optional[List[Dict[str, Any]]]:
    """Keep a valid empty page distinct from a malformed or failed CLI response."""
    if isinstance(payload, dict):
        if payload.get("error") or payload.get("code") not in (None, 0, "0") or payload.get("ok") is False:
            return None
        payload = payload.get("data", payload)
        if isinstance(payload, dict):
            payload = next((payload[k] for k in keys if isinstance(payload.get(k), list)), None)
    return payload if isinstance(payload, list) and all(isinstance(r, dict) for r in payload) else None


def _parse_cli_json(stdout: str) -> Any:
    text = stdout.lstrip("\ufeff").strip()
    # Some CLI builds prefix JSON with diagnostic lines such as [INFO].
    start = re.search(r"(?m)^[ \t]*(?:\{|\[(?![A-Za-z]+\]))", text)
    try:
        return json.loads(text[start.start():]) if start else None
    except ValueError:
        return None


def _time_field_ms(raw: Any, fallback_ms: int) -> int:
    if isinstance(raw, dict):
        for k in ("timestamp", "date", "time", "iso"):
            if raw.get(k):
                return parse_iso_to_ms(raw[k], fallback_ms)
    return parse_iso_to_ms(raw, fallback_ms)


def build_calendar_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for item in items:
        eid = str(item.get("event_id") or item.get("id") or item.get("uid") or "").strip()
        summary = str(item.get("summary") or item.get("title") or "").strip()
        desc = str(item.get("description") or "").strip()
        if not summary and not desc:
            continue
        t_start = _time_field_ms(item.get("start_time") or item.get("start"), 0)
        if not eid:
            eid = sha256_text(f"{summary}|{t_start}")[:24]
        t_start = t_start or rt.first_seen_ms(f"lark:cal:{eid}", now)
        t_end_raw = item.get("end_time") or item.get("end")
        t_end = _time_field_ms(t_end_raw, t_start) if t_end_raw else None
        status = str(item.get("status") or "confirmed")
        body_parts = [summary]
        if desc:
            body_parts.append(desc)
        out.append(
            rt.make_event(
                kind="calendar_event",
                t_start=t_start,
                t_end=t_end,
                source_id=f"lark:cal:{eid}",
                title=summary or "Lark Calendar Event",
                text="\n\n".join(body_parts),
                project="lark-calendar",
                tags=["lark", "calendar", status],
                context={"surface": "calendar", "status": status},
                content_hash_extra={"status": status},
                anchors=["lark:calendar"],
                locator=str(item.get("app_link") or item.get("url") or "") or None,
                privacy_tier="local_only",
            )
        )
    return out


def build_task_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for item in items:
        guid = str(item.get("guid") or item.get("id") or item.get("task_id") or "").strip()
        summary = str(item.get("summary") or item.get("title") or "").strip()
        desc = str(item.get("description") or "").strip()
        if not summary and not desc:
            continue
        completed_at = str(item.get("completed_at") or "").strip()
        is_done = bool(completed_at and completed_at != "0")
        t_start = _time_field_ms(item.get("updated_at") or item.get("created_at") or item.get("due"), 0)
        if not guid:
            guid = sha256_text(f"{summary}|{t_start}")[:24]
        t_start = t_start or rt.first_seen_ms(f"lark:task:{guid}", now)
        status_label = "completed" if is_done else "open"
        body = summary + (f"\n\n{desc}" if desc else "")
        out.append(
            rt.make_event(
                kind="task",
                t_start=t_start,
                source_id=f"lark:task:{guid}",
                title=summary or "Lark Task",
                text=body,
                project="lark-tasks",
                tags=["lark", "task", status_label],
                context={"surface": "task", "status": status_label, "due": item.get("due")},
                content_hash_extra={"status": status_label, "due": item.get("due")},
                anchors=["lark:task", f"status:{status_label}"],
                locator=str(item.get("url") or "") or None,
                privacy_tier="local_only",
            )
        )
    return out


def build_doc_events(rt: PluginRuntime, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_ms()
    for item in items:
        token = str(item.get("token") or item.get("docs_token") or item.get("obj_token") or item.get("id") or "").strip()
        title = str(item.get("title") or item.get("name") or "").strip()
        doc_type = str(item.get("doc_type") or item.get("docs_type") or item.get("type") or "doc").strip()
        if not title and not token:
            continue
        t_start = _time_field_ms(item.get("edit_time") or item.get("update_time") or item.get("create_time"), 0)
        if not token:
            token = sha256_text(f"{title}|{doc_type}")[:24]
        t_start = t_start or rt.first_seen_ms(f"lark:doc:{token}", now)
        url = str(item.get("url") or "").strip()
        snippet = str(item.get("snippet") or item.get("summary") or "").strip()
        text = f"[{doc_type}] {title}" + (f"\n\n{snippet}" if snippet else "")
        out.append(
            rt.make_event(
                kind="doc",
                t_start=t_start,
                source_id=f"lark:doc:{token}",
                title=title or f"Lark {doc_type} ({token})",
                text=text,
                project="lark-docs",
                tags=["lark", doc_type],
                context={"surface": "docs", "doc_type": doc_type, "token": token},
                anchors=["lark:doc", f"type:{doc_type}"],
                locator=url or None,
                privacy_tier="local_only",
            )
        )
    return out


def _classify_cli_error(rc: int, stdout: str, stderr: str) -> str:
    """Return a clean, PII-free error classification from lark-cli output."""
    for parsed in (_parse_cli_json(stderr), _parse_cli_json(stdout)):
        if not isinstance(parsed, dict):
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            etype = str(err.get("type") or "").strip().lower()
            emsg = str(err.get("message") or "").strip().lower()
            if etype == "authentication" or "need_user_authorization" in emsg or "unauthorized" in emsg:
                return "auth_required"
            if etype in {"permission", "validation", "network", "rate_limit"}:
                return f"error:{etype}(rc={rc})"
    return f"rc={rc}" if rc else "invalid_response"


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "sync_calendar": True,
            "sync_tasks": True,
            "sync_docs": True,
            "days_back": "14",
            "days_ahead": "7",
        }
    )

    events: List[Dict[str, Any]] = []
    notes: List[str] = []

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "lark_sample.json").read_text(encoding="utf-8"))
        events.extend(build_calendar_events(rt, sample.get("calendar") or []))
        events.extend(build_task_events(rt, sample.get("tasks") or []))
        events.extend(build_doc_events(rt, sample.get("docs") or []))
        ingest = rt.post_events(events)
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("lark-cli"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "existing": 0},
            notes=["未找到 lark-cli；请安装并运行 `lark-cli auth login` 后重试。"],
        )
        return 0

    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
        days_ahead = max(1, min(60, int(str(cfg.get("days_ahead") or "7").strip())))
    except ValueError:
        days_back, days_ahead = 14, 7

    now_utc = datetime.now(timezone.utc)
    start_iso = (now_utc - timedelta(days=days_back)).strftime("%Y-%m-%dT00:00:00Z")
    end_iso = (now_utc + timedelta(days=days_ahead)).strftime("%Y-%m-%dT23:59:59Z")

    counts = {"calendar": 0, "tasks": 0, "docs": 0}
    auth_needed = False

    checkpoint = rt.load_checkpoint()
    if cfg.get("sync_calendar") is True:
        rc, out, err = run_cmd_safe(
            ["lark-cli", "calendar", "+agenda", "--as", "user", "--start", start_iso, "--end", end_iso, "--format", "json"],
            timeout_s=15.0,
        )
        cal_items = _extract_list(_parse_cli_json(out), ["items", "events", "agenda"])
        if rc == 0 and cal_items is not None:
            cal_evs = build_calendar_events(rt, cal_items)
            events.extend(cal_evs)
            counts["calendar"] = len(cal_evs)
        else:
            reason = _classify_cli_error(rc, out, err)
            if reason == "auth_required":
                auth_needed = True
            else:
                notes.append(f"calendar_skipped({reason})")

    if cfg.get("sync_tasks") is True and not auth_needed:
        rc, out, err = run_cmd_safe(
            ["lark-cli", "task", "+get-my-tasks", "--as", "user", "--page-limit", "40", "--format", "json"],
            timeout_s=15.0,
        )
        task_items = _extract_list(_parse_cli_json(out), ["items", "tasks"])
        if rc == 0 and task_items is not None:
            task_evs = build_task_events(rt, task_items)
            events.extend(task_evs)
            counts["tasks"] = len(task_evs)
        else:
            reason = _classify_cli_error(rc, out, err)
            if reason == "auth_required":
                auth_needed = True
            else:
                notes.append(f"tasks_skipped({reason})")

    if cfg.get("sync_docs") is True and not auth_needed:
        rc, out, err = run_cmd_safe(
            [
                "lark-cli",
                "drive",
                "+search",
                "--as",
                "user",
                "--query",
                "",
                "--edited-since",
                f"{days_back}d",
                "--page-size",
                "20",
                "--format",
                "json",
            ],
            timeout_s=15.0,
        )
        doc_items = _extract_list(_parse_cli_json(out), ["items", "docs_entities", "files", "entities"])
        if rc == 0 and doc_items is not None:
            doc_evs = build_doc_events(rt, doc_items)
            events.extend(doc_evs)
            counts["docs"] = len(doc_evs)
        else:
            reason = _classify_cli_error(rc, out, err)
            if reason == "auth_required":
                auth_needed = True
            else:
                notes.append(f"docs_skipped({reason})")

    if auth_needed:
        notes.insert(0, "飞书用户态未授权或已过期，请在终端执行 `lark-cli auth login` 完成授权后重试。")

    ingest = rt.post_events(events)
    rt.save_checkpoint({"last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(), "counts": counts})
    rt.emit_summary(
        status="auth_required" if (auth_needed and not events) else ("degraded" if notes else "ok"),
        ingest=ingest,
        notes=notes,
        extra={"counts": counts},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
