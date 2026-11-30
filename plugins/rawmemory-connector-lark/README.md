# Raw Memory Lark / Feishu Connector (`rawmemory-connector-lark`)

Read-only connector for Lark / Feishu workspaces backed by the official user-authenticated `lark-cli`.

- **Fail-closed privacy**: Always emits `privacy.tier = "local_only"` by default.
- **Zero credentials stored**: Delegates authentication completely to the local `lark-cli` session (`lark-cli auth status`).
- **Surfaces**: Calendar agenda (`calendar_event`), assigned tasks (`task`), and recently edited docs/wikis (`doc`).
