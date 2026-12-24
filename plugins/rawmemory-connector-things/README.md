# Raw Memory Things 3 Connector (`rawmemory-connector-things`)

Read-only v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`) connector for Things 3 tasks (`tasks.things`).

- **Non-blocking macOS JXA**: Queries `Application("Things3")` (`Today`, `Inbox`, `Anytime`, `Upcoming`, `Someday`, `Logbook`) with a strict 12s timeout when Things 3 is running (never hangs on TCC prompts or launches Things unexpectedly).
- **Optional zero-lock SQLite copy**: When a user explicitly sets `sqlite_db_path`, copies `main.sqlite` (+ WAL sidecar with race detection) to a private temporary file and opens it with `mode=ro`, decoding Things 3 packed `startDate` (`when`) and `deadline` fields as well as `open` / `completed` / `canceled` / `trashed` states.
- **JSON inbox**: Reads `.json` task exports dropped into `{data_dir}/inbox/things`.
- **v2 Lifecycle & 3-Pass Updates**:
  - Open tasks with deadlines emit `valid_until = deadline + 2h` (or a renewable 24h lease when overdue) so urgent tasks rank at the top of `live_state`.
  - Rescheduled `when` / `deadline` dates, list moves, or tag edits update the same `source_id` cleanly via deterministic 16-hex `provenance.content_hash`.
  - Completed and canceled tasks expire immediately from `live_state` (`valid_until <= now - 1s`) while preserving durable history.
