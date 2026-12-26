#!/usr/bin/env python3
"""Things 3 read-only task connector for Raw Memory (`tasks.things`).

Upgraded for v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`):
  - Captures planned dates (`when` / `activationDate` / `startDate`), deadlines (`deadline` /
    `dueDate`), reschedules, completions, and cancellations across JXA, read-only SQLite
    snapshots, and JSON inbox/fixtures.
  - Emits deterministic 16-hex `provenance.content_hash` so title, notes, schedule,
    deadline, list, tag, and status changes update cleanly in place (3-pass contract).
  - Active tasks emit urgency-aware `valid_until` leases; completed and canceled tasks
    immediately expire from active `live_state` while preserving durable history.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import stat
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    _read_regular,
    decode_text,
    is_cloud_dataless,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-things"
SOURCE_NS = "tasks.things"
DEFAULT_PRIVACY = "shareable"
MAX_SQLITE_COMPONENT_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_INBOX_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB
_COPY_CHUNK_BYTES = 1024 * 1024  # 1 MiB
TWO_HOURS_MS = 2 * 3600 * 1000
ONE_DAY_MS = 24 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
_PLACEHOLDER_TITLES = frozenset({"untitled", "new to-do", "new todo", "todo", "tbd", "未命名", "新建待办"})


def _decode_things_date(value: Any) -> Tuple[int, str]:
    """Decode a Things 3 packed integer date, Unix timestamp, or ISO string into (epoch_ms, iso_str)."""
    if value is None or value == "" or isinstance(value, bool):
        return 0, ""
    if isinstance(value, int) and 0 < value < 1_000_000_000 and (value & 0x7F) == 0:
        # Things 3 SQLite packs calendar dates as (year << 16) | (month << 12) | (day << 7).
        year = (value >> 16) & 0x7FF
        month = (value >> 12) & 0xF
        day = (value >> 7) & 0x1F
        if 1970 <= year <= 2199 and 1 <= month <= 12 and 1 <= day <= 31:
            try:
                dt = datetime(year, month, day, tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000), dt.strftime("%Y-%m-%d")
            except ValueError:
                return 0, ""
    ms = parse_iso_to_ms(value, 0)
    if ms <= 0:
        return 0, ""
    if isinstance(value, str) and len(value.strip()) == 10 and value.strip()[4:5] == "-":
        return ms, value.strip()
    iso = datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ms, iso


def _normalize_status(raw_status: Any, *, trashed: bool = False) -> str:
    if trashed:
        return "canceled"
    s = str(raw_status or "open").strip().lower()
    if s in {"completed", "complete", "done", "3"}:
        return "completed"
    if s in {"canceled", "cancelled", "trashed", "deleted", "2"}:
        return "canceled"
    return "open"


def query_things_jxa(
    include_completed: bool,
    max_tasks: int,
    *,
    include_canceled: bool = True,
    known_open: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], None
    base_lists = ["Today", "Inbox", "Anytime", "Upcoming", "Someday"]
    if include_completed or include_canceled:
        base_lists.append("Logbook")
    lists_js = json.dumps(base_lists)
    jxa = f"""
    ObjC.import("Foundation");
    const stdinData = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    const stdinText = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(stdinData, $.NSUTF8StringEncoding)) || "[]";
    const knownIds = JSON.parse(stdinText);
    const app = Application("Things3");
    if (!app.running()) {{
      JSON.stringify({{ running: false, items: [], incomplete: false }});
    }} else {{
      const listNames = {lists_js};
      const seen = {{}};
      const out = [];
      let incomplete = false;
      function iso(d) {{
        return d instanceof Date && isFinite(d.getTime()) ? d.toISOString() : "";
      }}
      function safe(fn, fb) {{
        try {{ const v = fn(); return v === null || v === undefined ? fb : v; }} catch (e) {{ return fb; }}
      }}
      function collectTodo(t, lname) {{
        const id = String(safe(() => t.id(), ""));
        if (!id || seen[id]) return;
        seen[id] = true;
        let proj = "";
        let area = "";
        try {{ if (t.project()) proj = String(t.project().name() || ""); }} catch (e) {{}}
        try {{ if (t.area()) area = String(t.area().name() || ""); }} catch (e) {{}}
        let tagNames = [];
        try {{ tagNames = String(t.tagNames() || "").split(",").map(s => s.trim()).filter(Boolean); }} catch (e) {{}}
        const status = String(safe(() => t.status(), "open")).toLowerCase();
        out.push({{
          id: id,
          name: String(safe(() => t.name(), "")),
          notes: String(safe(() => t.notes(), "")),
          status: status,
          list: lname,
          project: proj,
          area: area,
          tags: tagNames,
          when: iso(safe(() => t.activationDate(), null)),
          deadline: iso(safe(() => t.dueDate(), null)),
          due_date: iso(safe(() => t.dueDate(), null)),
          created_at: iso(safe(() => t.creationDate(), null)),
          updated_at: iso(safe(() => t.modificationDate(), null)),
          completed_at: iso(safe(() => t.completionDate(), null)),
          canceled_at: iso(safe(() => t.cancellationDate(), null)),
        }});
      }}
      for (const lname of listNames) {{
        let lst;
        try {{ lst = app.lists.byName(lname); }} catch (e) {{ continue; }}
        let todos = [];
        try {{ todos = lst.toDos(); }} catch (e) {{ incomplete = true; continue; }}
        const cap = lname === "Logbook" ? 80 : {int(max_tasks)};
        for (let i = 0; i < todos.length && i < cap && out.length < {int(max_tasks)}; i++) {{
          try {{ collectTodo(todos[i], lname); }} catch (e) {{ incomplete = true; }}
        }}
      }}
      if (out.length >= {int(max_tasks)}) incomplete = true;
      const trashedIds = new Set();
      if (knownIds.length > 0) {{
        try {{
          const trashTodos = app.lists.byName("Trash").toDos();
          for (let ti = 0; ti < trashTodos.length; ti++) {{
            const tid = String(safe(() => trashTodos[ti].id(), ""));
            if (tid) trashedIds.add(tid);
          }}
        }} catch (e) {{}}
      }}
      for (const kid of knownIds) {{
        if (seen[kid]) continue;
        if (trashedIds.has(kid)) {{
          out.push({{ id: kid, name: "", notes: "", status: "canceled", list: "Trash", deleted: true }});
          seen[kid] = true;
          continue;
        }}
        try {{
          const t = app.toDos.byId(kid);
          const tid = safe(() => String(t.id() || ""), "");
          if (!tid) {{
            if (!incomplete) {{
              out.push({{ id: kid, name: "", notes: "", status: "canceled", list: "Trash", deleted: true }});
            }}
            continue;
          }}
          const st = String(safe(() => t.status(), "open")).toLowerCase();
          collectTodo(t, st === "open" ? "Active" : "Logbook");
        }} catch (e) {{
          incomplete = true;
        }}
      }}
      JSON.stringify({{ running: true, items: out, incomplete: incomplete }});
    }}
    """
    rc, stdout, _ = run_cmd_safe(
        ["osascript", "-l", "JavaScript", "-e", jxa],
        timeout_s=12.0,
        stdin_text=json.dumps(list(known_open or [])),
    )
    if rc == 124:
        return [], "things_jxa_timeout (请在 系统设置 -> 隐私与安全性 -> 自动化 中授权访问 Things3)"
    if rc != 0:
        return [], f"things_jxa_unavailable(rc={rc})"
    try:
        parsed = json.loads(stdout)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("items"), list):
            return [], "things_jxa_parse_error"
        if not parsed.get("running"):
            return [], "things_app_not_running (打开 Things 3 或在插件设置中指定 sqlite_db_path 后重试)"
        note = "things_jxa_partial" if parsed.get("incomplete") else None
        return [x for x in (parsed.get("items") or []) if isinstance(x, dict)], note
    except ValueError:
        return [], "things_jxa_parse_error"


def _snapshot_files(db_path: Path, *, max_bytes: Optional[int] = None):
    """A changing, linked, cloud-evicted, or oversized database/WAL pair cannot be copied safely."""
    cap = MAX_SQLITE_COMPONENT_BYTES if max_bytes is None else max_bytes
    result = {}
    for path in (db_path, Path(f"{db_path}-wal")):
        try:
            st = path.lstat()
        except FileNotFoundError:
            if path == db_path:
                raise
            continue
        if stat.S_ISLNK(st.st_mode):
            raise OSError("Linked database component")
        if not stat.S_ISREG(st.st_mode):
            raise OSError("Invalid database component")
        if is_cloud_dataless(st):
            raise OSError("Cloud-evicted database component")
        if st.st_size > cap:
            raise OSError("Oversized database component")
        result[path] = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return result


def _copy_regular_bounded(
    src: Path,
    dst: Path,
    *,
    max_bytes: Optional[int] = None,
) -> None:
    """Copy a regular, local, bounded file using O_NOFOLLOW|O_NONBLOCK + fstat + samestat."""
    cap = MAX_SQLITE_COMPONENT_BYTES if max_bytes is None else max_bytes
    lstat_res = src.lstat()
    if stat.S_ISLNK(lstat_res.st_mode):
        raise OSError("Linked database component")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise OSError("Invalid database component")
    if is_cloud_dataless(lstat_res):
        raise OSError("Cloud-evicted database component")
    if lstat_res.st_size > cap:
        raise OSError("Oversized database component")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    in_fd = os.open(src, flags)
    try:
        fstat_res = os.fstat(in_fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise OSError("Invalid database component")
        if not os.path.samestat(lstat_res, fstat_res):
            raise OSError("Database component changed during open")
        if is_cloud_dataless(fstat_res):
            raise OSError("Cloud-evicted database component")
        if fstat_res.st_size > cap:
            raise OSError("Oversized database component")

        out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        out_fd = os.open(dst, out_flags, 0o600)
        try:
            copied = 0
            with os.fdopen(in_fd, "rb", closefd=False) as rf, os.fdopen(out_fd, "wb", closefd=False) as wf:
                while True:
                    chunk = rf.read(_COPY_CHUNK_BYTES)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > cap:
                        raise OSError("Oversized database component")
                    wf.write(chunk)
        except Exception:
            try:
                os.close(out_fd)
            except OSError:
                pass
            try:
                dst.unlink()
            except OSError:
                pass
            raise
        else:
            os.close(out_fd)
    finally:
        os.close(in_fd)


def query_things_sqlite(
    db_path: Path,
    include_completed: bool,
    max_tasks: int,
    *,
    include_canceled: bool = True,
    known_open: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    try:
        db_path.lstat()
    except FileNotFoundError:
        return [], "sqlite_db_path_not_found"
    except OSError as exc:
        return [], f"sqlite_read_error({type(exc).__name__})"

    td: Optional[str] = None
    try:
        td = tempfile.mkdtemp(prefix="rm_things_ro_")
        cp = Path(td) / "things.sqlite"
        before = _snapshot_files(db_path)
        _copy_regular_bounded(db_path, cp)
        wal = Path(f"{db_path}-wal")
        if wal in before:
            _copy_regular_bounded(wal, Path(f"{cp}-wal"))
        if before != _snapshot_files(db_path):
            return [], "sqlite_snapshot_busy"
        # Let SQLite rebuild its transient WAL index in the private temporary directory.
        with closing(sqlite3.connect(cp.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            cols = {r[1] for r in conn.execute("PRAGMA table_info(TMTask)").fetchall()}
            areas = {r["uuid"]: r["title"] for r in conn.execute("SELECT uuid, title FROM TMArea").fetchall()}
            projects = {
                r["uuid"]: r["title"]
                for r in conn.execute("SELECT uuid, title FROM TMTask WHERE type=1 AND trashed=0").fetchall()
            }
            tag_map: Dict[str, List[str]] = {}
            try:
                for r in conn.execute(
                    "SELECT tt.tasks AS task_uuid, tg.title AS tag_title "
                    "FROM TMTaskTag tt JOIN TMTag tg ON tg.uuid = tt.tags"
                ).fetchall():
                    tag_map.setdefault(r["task_uuid"], []).append(r["tag_title"])
            except sqlite3.Error:
                pass

            statuses = [0]
            if include_completed:
                statuses.append(3)
            if include_canceled:
                statuses.append(2)
            status_sql = f"status IN ({','.join(str(s) for s in statuses)})"

            select_cols = [
                "uuid",
                "title",
                "notes",
                "status",
                "creationDate",
                "stopDate",
                "project",
                "area",
            ]
            for opt_col in ("userModificationDate", "start", "startDate", "deadline", "trashed"):
                if opt_col in cols:
                    select_cols.append(opt_col)
            order_expr = "COALESCE(userModificationDate, creationDate)" if "userModificationDate" in cols else "creationDate"
            rows = conn.execute(
                f"SELECT {', '.join(select_cols)} "
                f"FROM TMTask WHERE type=0 AND trashed=0 AND {status_sql} "
                f"ORDER BY {order_expr} DESC LIMIT ?",
                (max_tasks,),
            ).fetchall()

            seen_uuids = {r["uuid"] for r in rows}
            # Check if any previously open tasks were trashed, closed, or physically deleted.
            extra_rows = []
            deleted_known: List[str] = []
            if known_open:
                missing = [u for u in known_open if u not in seen_uuids][:200]
                if missing:
                    placeholders = ",".join("?" for _ in missing)
                    extra_rows = conn.execute(
                        f"SELECT {', '.join(select_cols)} FROM TMTask WHERE type=0 AND uuid IN ({placeholders})",
                        missing,
                    ).fetchall()
                    found_extra = {r["uuid"] for r in extra_rows}
                    seen_uuids.update(found_extra)
                    deleted_known = [u for u in missing if u not in found_extra]

        cur_ms = now_ms()
        out: List[Dict[str, Any]] = []
        # Emit status-transition rows for previously open tasks first so max_tasks truncation never drops them.
        for u in deleted_known:
            out.append({"id": u, "name": "", "notes": "", "status": "canceled", "list": "Trash", "deleted": True})
        for r in [*extra_rows, *rows]:
            row_keys = set(r.keys())
            is_trashed = bool(r["trashed"]) if "trashed" in row_keys else False
            st_norm = _normalize_status(r["status"], trashed=is_trashed)
            when_raw = r["startDate"] if "startDate" in row_keys else None
            deadline_raw = r["deadline"] if "deadline" in row_keys else None
            when_ms, when_iso = _decode_things_date(when_raw)
            _, deadline_iso = _decode_things_date(deadline_raw)
            start_bucket = r["start"] if "start" in row_keys else None
            if is_trashed:
                lst = "Trash"
            elif st_norm in {"completed", "canceled"}:
                lst = "Logbook"
            elif start_bucket == 0:
                lst = "Inbox"
            elif start_bucket == 2:
                lst = "Someday"
            elif when_ms and when_ms > cur_ms + ONE_DAY_MS:
                lst = "Upcoming"
            elif when_ms:
                lst = "Today"
            elif start_bucket == 1:
                lst = "Anytime"
            else:
                lst = "Active"

            stop_val = r["stopDate"]
            out.append(
                {
                    "id": r["uuid"],
                    "name": r["title"] or "",
                    "notes": r["notes"] or "",
                    "status": st_norm,
                    "list": lst,
                    "project": projects.get(r["project"] or "", ""),
                    "area": areas.get(r["area"] or "", ""),
                    "tags": tag_map.get(r["uuid"], []),
                    "when": when_iso,
                    "deadline": deadline_iso,
                    "due_date": deadline_iso,
                    "created_at": r["creationDate"],
                    "updated_at": r["userModificationDate"] if "userModificationDate" in row_keys else None,
                    "completed_at": stop_val if st_norm == "completed" else None,
                    "canceled_at": stop_val if st_norm == "canceled" else None,
                }
            )
        return out, None
    except Exception as exc:
        return [], f"sqlite_read_error({type(exc).__name__})"
    finally:
        if td is not None:
            shutil.rmtree(td, ignore_errors=True)


def build_task_event(
    rt: PluginRuntime,
    raw: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    status = _normalize_status(raw.get("status"), trashed=raw.get("deleted") is True or raw.get("trashed") is True)
    title = str(raw.get("name") or raw.get("title") or "").strip()
    notes = str(raw.get("notes") or "").strip()
    if status == "canceled" and not title:
        title = "Canceled task"
    if not title and not notes:
        return None
    if status == "open" and not notes and title.lower() in _PLACEHOLDER_TITLES:
        return None

    lst = str(raw.get("list") or ("Logbook" if status in {"completed", "canceled"} else "Inbox")).strip()
    proj = str(raw.get("project") or "").strip()
    area = str(raw.get("area") or "").strip()
    tags = parse_csv_list(raw.get("tags"))
    now = now_override if now_override is not None else now_ms()
    tid = str(raw.get("id") or "").strip() or sha256_text(f"{proj}|{title}")[:24]

    when_raw = raw.get("when") or raw.get("scheduled_date") or raw.get("activation_date") or raw.get("start_date")
    deadline_raw = raw.get("deadline") or raw.get("due_date")
    when_ms, when_iso = _decode_things_date(when_raw)
    deadline_ms, deadline_iso = _decode_things_date(deadline_raw)
    created_ms, _ = _decode_things_date(raw.get("created_at"))
    updated_ms, _ = _decode_things_date(raw.get("updated_at"))
    completed_ms, completed_iso = _decode_things_date(raw.get("completed_at"))
    canceled_ms, canceled_iso = _decode_things_date(raw.get("canceled_at") or raw.get("cancelled_at"))

    is_closed = status in {"completed", "canceled"}
    if is_closed:
        closed_ms = (
            (completed_ms if status == "completed" else canceled_ms)
            or completed_ms
            or canceled_ms
            or updated_ms
            or deadline_ms
            or when_ms
            or created_ms
            or rt.first_seen_ms(f"things:task:{tid}", now)
        )
        t_start = closed_ms
        t_end: Optional[int] = closed_ms
        valid_until = min(now - 1000, closed_ms)
        signal_hint = "low" if status == "canceled" else ("normal" if (notes or proj) else "low")
        overdue = False
    else:
        t_start = when_ms or deadline_ms or created_ms or rt.first_seen_ms(f"things:task:{tid}", now)
        t_end = deadline_ms if (deadline_ms and deadline_ms >= t_start) else None
        overdue = bool(deadline_ms and deadline_ms < now)
        if deadline_ms:
            # Future deadline expires at deadline + 2h (ranks Priority 1 when within 48h);
            # overdue open tasks stay alive on a renewable 24h lease until closed/rescheduled.
            valid_until = (deadline_ms + TWO_HOURS_MS) if deadline_ms > now else (now + ONE_DAY_MS)
        elif when_ms:
            if when_ms > now:
                valid_until = max(when_ms + ONE_DAY_MS, now + ONE_DAY_MS)
            elif lst.lower() == "today":
                valid_until = now + ONE_DAY_MS
            else:
                valid_until = now + TTL_14D_MS
        elif lst.lower() == "today":
            valid_until = now + ONE_DAY_MS
        else:
            valid_until = now + TTL_14D_MS

        if lst.lower() == "today" or deadline_ms:
            signal_hint = "high"
        elif lst.lower() == "someday":
            signal_hint = "low"
        else:
            signal_hint = "normal"

    meta_line = " · ".join(x for x in [lst, status, area, proj] if x)
    body_lines = [f"[{meta_line}] {title}"]
    sched_parts = []
    if when_iso:
        sched_parts.append(f"When: {when_iso}")
    if deadline_iso:
        sched_parts.append(f"Deadline: {deadline_iso}")
    if status == "completed" and completed_iso:
        sched_parts.append(f"Completed: {completed_iso}")
    elif status == "canceled" and canceled_iso:
        sched_parts.append(f"Canceled: {canceled_iso}")
    if sched_parts:
        body_lines.append(" | ".join(sched_parts))
    if notes:
        body_lines.append(notes)
    text = "\n\n".join(body_lines)

    anchors = [f"status:{status}", f"list:{lst}"]
    if proj:
        anchors.append(f"project:{proj}")
    if area:
        anchors.append(f"area:{area}")

    project_val: Optional[str] = proj or area or None
    ctx: Dict[str, Any] = {
        "list": lst,
        "status": status,
        "state": status,
        "project": proj,
        "area": area,
        "when": when_iso,
        "deadline": deadline_iso,
        "due_date": deadline_iso,
        "has_due_date": deadline_ms > 0,
        "consumption_mode": "hybrid",
    }
    if overdue:
        ctx["overdue"] = True
    if completed_iso:
        ctx["completed_at"] = completed_iso
    if canceled_iso:
        ctx["canceled_at"] = canceled_iso

    hash_extra: Dict[str, Any] = {
        "list": lst,
        "status": status,
        "project": proj,
        "area": area,
        "tags": sorted(set(tags)),
        "when": when_iso,
        "deadline": deadline_iso,
        "completed_at": completed_iso,
        "canceled_at": canceled_iso,
    }

    return rt.make_event(
        kind="task",
        t_start=t_start,
        t_end=t_end,
        valid_until=valid_until,
        source_id=f"things:task:{tid}",
        title=title or "Things Task",
        text=text,
        project=project_val,
        project_hint=project_val,
        signal_hint=signal_hint,
        tags=["things", status, *tags],
        context=ctx,
        anchors=anchors,
        content_hash_extra=hash_extra,
        locator=f"things:///show?id={tid}",
    )


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "use_jxa": True,
            "include_completed": True,
            "include_canceled": True,
            "sqlite_db_path": "",
            "max_tasks": "300",
        }
    )
    try:
        max_tasks = max(1, min(2000, int(str(cfg.get("max_tasks") or "300").strip())))
    except ValueError:
        max_tasks = 300
    include_completed = cfg.get("include_completed", True) is True
    include_canceled = cfg.get("include_canceled", True) is True

    raw_items: List[Dict[str, Any]] = []
    notes: List[str] = []
    checkpoint = {} if rt.is_fixture_mode else rt.load_checkpoint()
    poll_time = now_ms()
    prev_open = checkpoint.get("open_tasks")
    open_tasks = (
        {
            k: v
            for k, v in prev_open.items()
            if isinstance(k, str) and k and type(v) is int and v > poll_time
        }
        if isinstance(prev_open, dict)
        else {}
    )

    if rt.is_fixture_mode:
        for jp in iter_files_limited(rt.fixture_dir, [".json"], max_files=20):
            raw_bytes = _read_regular(jp, max_bytes=MAX_INBOX_JSON_BYTES)
            if raw_bytes is None:
                continue
            data = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(data, list):
                raw_items.extend(x for x in data if isinstance(x, dict))
    else:
        # 1. JSON inbox drop folder (zero TCC)
        inbox = rt.data_dir / "inbox" / "things"
        for jp in iter_files_limited(inbox, [".json"], max_files=50):
            try:
                raw_bytes = _read_regular(jp, max_bytes=MAX_INBOX_JSON_BYTES)
                if raw_bytes is None:
                    continue
                data = json.loads(decode_text(raw_bytes))
                if isinstance(data, list):
                    raw_items.extend(x for x in data if isinstance(x, dict))
                else:
                    notes.append("things_json_invalid")
            except (OSError, ValueError, RuntimeError):
                notes.append("things_json_invalid")
                continue

        # 2. Explicit opt-in SQLite path (zero-lock temp copy) or non-blocking JXA
        explicit_db = str(cfg.get("sqlite_db_path") or "").strip()
        known_list = sorted(open_tasks)[:200]
        if explicit_db:
            sql_kwargs: Dict[str, Any] = {}
            if getattr(query_things_sqlite, "__module__", "") == __name__:
                sql_kwargs = {"include_canceled": include_canceled, "known_open": known_list}
            sql_items, note = query_things_sqlite(
                Path(explicit_db).expanduser(), include_completed, max_tasks, **sql_kwargs
            )
            raw_items.extend(sql_items)
            if note:
                notes.append(note)
        elif cfg.get("use_jxa", True) is True:
            jxa_kwargs: Dict[str, Any] = {}
            if getattr(query_things_jxa, "__module__", "") == __name__:
                jxa_kwargs = {"include_canceled": include_canceled, "known_open": known_list}
            jxa_items, note = query_things_jxa(include_completed, max_tasks, **jxa_kwargs)
            raw_items.extend(jxa_items)
            if note:
                notes.append(note)

    events: List[Dict[str, Any]] = []
    seen_ids: set = set()
    # Keep closed-state transitions for previously open tasks ahead of general items up to rate_cap.
    prioritized = sorted(
        raw_items,
        key=lambda it: 0
        if (
            str(it.get("id") or "").strip() in open_tasks
            and _normalize_status(
                it.get("status"), trashed=it.get("deleted") is True or it.get("trashed") is True
            )
            in {"completed", "canceled"}
        )
        else 1,
    )
    for item in prioritized:
        norm_st = _normalize_status(item.get("status"), trashed=item.get("deleted") is True or item.get("trashed") is True)
        tid = str(item.get("id") or "").strip()
        is_known_transition = bool(tid and tid in open_tasks and norm_st in {"completed", "canceled"})
        if len(events) >= rt.rate_cap:
            notes.append("things_rate_cap_reached")
            break
        if len(events) >= max_tasks and not is_known_transition:
            continue
        if norm_st == "completed" and not include_completed and tid not in open_tasks:
            continue
        if norm_st == "canceled" and not include_canceled and tid not in open_tasks:
            continue
        ev = build_task_event(rt, item, now_override=poll_time)
        if ev is not None:
            sid = ev["provenance"]["source_id"]
            if sid not in seen_ids:
                seen_ids.add(sid)
                events.append(ev)
                if tid:
                    if norm_st in {"completed", "canceled"}:
                        open_tasks.pop(tid, None)
                    elif isinstance(ev.get("valid_until"), int):
                        open_tasks[tid] = ev["valid_until"]

    ingest = rt.post_events(events)
    if not rt.is_fixture_mode:
        rt.save_checkpoint(
            {
                "last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
                "submitted": len(events),
                "open_tasks": open_tasks,
            }
        )
    rt.emit_summary(status="degraded" if notes else "ok", ingest=ingest, notes=notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
