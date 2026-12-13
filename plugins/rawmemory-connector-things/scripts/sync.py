#!/usr/bin/env python3
"""Things 3 read-only task connector for Raw Memory (`tasks.things`)."""

from __future__ import annotations

import json
import platform
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    decode_text,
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


def query_things_jxa(include_completed: bool, max_tasks: int) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if platform.system() != "Darwin" or not shutil.which("osascript"):
        return [], None
    lists_js = '["Today", "Inbox", "Anytime", "Upcoming", "Logbook"]' if include_completed else '["Today", "Inbox", "Anytime", "Upcoming"]'
    jxa = f"""
    const app = Application("Things3");
    if (!app.running()) {{
      JSON.stringify({{ running: false, items: [] }});
    }} else {{
      const listNames = {lists_js};
      const seen = {{}};
      const out = [];
      for (const lname of listNames) {{
        let lst;
        try {{ lst = app.lists.byName(lname); }} catch (e) {{ continue; }}
        let todos = [];
        try {{ todos = lst.toDos(); }} catch (e) {{ continue; }}
        const cap = lname === "Logbook" ? 60 : {max_tasks};
        for (let i = 0; i < todos.length && i < cap && out.length < {max_tasks}; i++) {{
          const t = todos[i];
          try {{
            const id = String(t.id() || "");
            if (!id || seen[id]) continue;
            seen[id] = true;
            let proj = "";
            let area = "";
            try {{ if (t.project()) proj = String(t.project().name() || ""); }} catch (e) {{}}
            try {{ if (t.area()) area = String(t.area().name() || ""); }} catch (e) {{}}
            let tagNames = [];
            try {{ tagNames = String(t.tagNames() || "").split(",").map(s => s.trim()).filter(Boolean); }} catch (e) {{}}
            out.push({{
              id: id,
              name: String(t.name() || ""),
              notes: String(t.notes() || ""),
              status: String(t.status() || "open"),
              list: lname,
              project: proj,
              area: area,
              tags: tagNames,
              created_at: t.creationDate() ? t.creationDate().toISOString() : "",
              due_date: t.dueDate() ? t.dueDate().toISOString() : "",
              completed_at: t.completionDate() ? t.completionDate().toISOString() : ""
            }});
          }} catch (e) {{}}
        }}
      }}
      JSON.stringify({{ running: true, items: out }});
    }}
    """
    rc, stdout, _ = run_cmd_safe(["osascript", "-l", "JavaScript", "-e", jxa], timeout_s=12.0)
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
        return [x for x in (parsed.get("items") or []) if isinstance(x, dict)], None
    except ValueError:
        return [], "things_jxa_parse_error"


def _snapshot_files(db_path: Path):
    """A changing database/WAL pair cannot be treated as a coherent offline copy."""
    result = {}
    for path in (db_path, Path(f"{db_path}-wal")):
        if path.is_symlink():
            raise OSError("Linked database component")
        try:
            st = path.stat()
        except FileNotFoundError:
            if path == db_path:
                raise
            continue
        if not path.is_file():
            raise OSError("Invalid database component")
        result[path] = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return result


def query_things_sqlite(db_path: Path, include_completed: bool, max_tasks: int) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if db_path.is_symlink() or not db_path.is_file():
        return [], "sqlite_db_path_not_found"
    try:
        with tempfile.TemporaryDirectory(prefix="rm_things_ro_") as td:
            cp = Path(td) / "things.sqlite"
            before = _snapshot_files(db_path)
            shutil.copyfile(db_path, cp)
            wal = Path(f"{db_path}-wal")
            if wal in before:
                shutil.copyfile(wal, f"{cp}-wal")
            if before != _snapshot_files(db_path):
                return [], "sqlite_snapshot_busy"
            # Let SQLite rebuild its transient WAL index in the private temporary directory.
            with closing(sqlite3.connect(cp.as_uri() + "?mode=ro", uri=True)) as conn:
                conn.row_factory = sqlite3.Row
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

                status_filter = "status IN (0, 3)" if include_completed else "status = 0"
                rows = conn.execute(
                    f"SELECT uuid, title, notes, status, creationDate, stopDate, project, area "
                    f"FROM TMTask WHERE type=0 AND trashed=0 AND {status_filter} "
                    f"ORDER BY COALESCE(userModificationDate, creationDate) DESC LIMIT ?",
                    (max_tasks,),
                ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append(
                    {
                        "id": r["uuid"],
                        "name": r["title"] or "",
                        "notes": r["notes"] or "",
                        "status": "completed" if r["status"] == 3 else "open",
                        "list": "Logbook" if r["status"] == 3 else "Active",
                        "project": projects.get(r["project"] or "", ""),
                        "area": areas.get(r["area"] or "", ""),
                        "tags": tag_map.get(r["uuid"], []),
                        "created_at": r["creationDate"],
                        "completed_at": r["stopDate"],
                    }
                )
            return out, None
    except Exception as exc:
        return [], f"sqlite_read_error({type(exc).__name__})"


def build_task_event(rt: PluginRuntime, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    title = str(raw.get("name") or raw.get("title") or "").strip()
    notes = str(raw.get("notes") or "").strip()
    if not title and not notes:
        return None
    status = str(raw.get("status") or "open").strip().lower()
    if status not in {"open", "completed", "canceled"}:
        status = "open"
    lst = str(raw.get("list") or "Inbox").strip()
    proj = str(raw.get("project") or "").strip()
    area = str(raw.get("area") or "").strip()
    tags = parse_csv_list(raw.get("tags"))
    now = now_ms()
    tid = str(raw.get("id") or "").strip() or sha256_text(f"{proj}|{title}")[:24]
    t_start = (parse_iso_to_ms(raw.get("completed_at"), 0) or parse_iso_to_ms(raw.get("due_date"), 0)
               or parse_iso_to_ms(raw.get("created_at"), 0) or rt.first_seen_ms(f"things:task:{tid}", now))

    meta_line = " · ".join(x for x in [lst, status, area, proj] if x)
    text = f"[{meta_line}] {title}" + (f"\n\n{notes}" if notes else "")
    anchors = [f"status:{status}", f"list:{lst}"]
    if proj:
        anchors.append(f"project:{proj}")
    if area:
        anchors.append(f"area:{area}")

    return rt.make_event(
        kind="task",
        t_start=t_start,
        source_id=f"things:task:{tid}",
        title=title or "Things Task",
        text=text,
        project=proj or area or "Things",
        tags=["things", status, *tags],
        context={
            "list": lst,
            "status": status,
            "project": proj,
            "area": area,
            "due_date": str(raw.get("due_date") or ""),
        },
        anchors=anchors,
        content_hash_extra={"tags": sorted(set(tags)), "due": raw.get("due_date")},
        locator=f"things:///show?id={tid}",
    )


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "use_jxa": True,
            "include_completed": True,
            "sqlite_db_path": "",
            "max_tasks": "300",
        }
    )
    try:
        max_tasks = max(1, min(2000, int(str(cfg.get("max_tasks") or "300").strip())))
    except ValueError:
        max_tasks = 300
    include_completed = cfg.get("include_completed") is True

    raw_items: List[Dict[str, Any]] = []
    notes: List[str] = []
    checkpoint = {} if rt.is_fixture_mode else rt.load_checkpoint()

    if rt.is_fixture_mode:
        for jp in iter_files_limited(rt.fixture_dir, [".json"], max_files=20):
            data = json.loads(jp.read_text(encoding="utf-8"))
            if isinstance(data, list):
                raw_items.extend(x for x in data if isinstance(x, dict))
    else:
        # 1. JSON inbox drop folder (zero TCC)
        inbox = rt.data_dir / "inbox" / "things"
        for jp in iter_files_limited(inbox, [".json"], max_files=50):
            try:
                data = json.loads(decode_text(jp.read_bytes()))
                if isinstance(data, list):
                    raw_items.extend(x for x in data if isinstance(x, dict))
                else:
                    notes.append("things_json_invalid")
            except (OSError, ValueError):
                notes.append("things_json_invalid")
                continue

        # 2. Explicit opt-in SQLite path (zero-lock temp copy)
        explicit_db = str(cfg.get("sqlite_db_path") or "").strip()
        if explicit_db:
            sql_items, note = query_things_sqlite(Path(explicit_db).expanduser(), include_completed, max_tasks)
            raw_items.extend(sql_items)
            if note:
                notes.append(note)
        elif cfg.get("use_jxa") is True:
            jxa_items, note = query_things_jxa(include_completed, max_tasks)
            raw_items.extend(jxa_items)
            if note:
                notes.append(note)

    events: List[Dict[str, Any]] = []
    seen_ids: set = set()
    for item in raw_items:
        if len(events) >= max_tasks:
            break
        if not include_completed and str(item.get("status") or "").strip().lower() == "completed":
            continue
        ev = build_task_event(rt, item)
        if ev is not None:
            sid = ev["provenance"]["source_id"]
            if sid not in seen_ids:
                seen_ids.add(sid)
                events.append(ev)

    ingest = rt.post_events(events)
    if not rt.is_fixture_mode:
        rt.save_checkpoint({"last_sync_ms": checkpoint.get("last_sync_ms", 0) if notes else now_ms(),
                            "submitted": len(events)})
    rt.emit_summary(status="degraded" if notes else "ok", ingest=ingest, notes=notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
