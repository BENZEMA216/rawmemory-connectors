# Raw Memory Things 3 Connector (`rawmemory-connector-things`)

Read-only connector for Things 3 tasks (`tasks.things`).

- **Non-blocking macOS JXA**: Queries `Application("Things3")` with a strict 12s timeout (never hangs on TCC prompts).
- **Optional zero-lock SQLite copy**: When a user explicitly sets `sqlite_db_path`, copies the database to a temporary file and opens it with `mode=ro`.
- **JSON inbox**: Also reads any `.json` task exports dropped into `{data_dir}/inbox/things`.
