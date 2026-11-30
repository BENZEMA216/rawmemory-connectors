# Raw Memory GitHub Connector (`rawmemory-connector-github`)

Read-only connector for GitHub developer activity backed by the official user-authenticated `gh` CLI (`dev.github`).

- **Zero tokens stored**: Reuses existing `gh auth status` credentials cleanly.
- **Deterministic IDs**: `gh:pr:<repo>#<num>`, `gh:issue:<repo>#<num>`, `gh:star:<full_name>`.
