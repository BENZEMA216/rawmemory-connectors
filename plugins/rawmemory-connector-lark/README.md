# Raw Memory Lark / Feishu Connector (`rawmemory-connector-lark`) — Legacy v0.1.1

> **Deprecated / Excluded from `release-set.json`**: This `schema_version: 1` connector is superseded by the split v2 connectors (`rawmemory-connector-lark-im`, `rawmemory-connector-lark-calendar`, `rawmemory-connector-lark-docs`, `rawmemory-connector-lark-meetings`). It is intentionally excluded from `v0.3.x` packaging because it collides on `source_namespace: "im.lark"` with `rawmemory-connector-lark-im`.

Read-only connector for Lark / Feishu workspaces backed by the official user-authenticated `lark-cli`.

- **Fail-closed privacy**: Always emits `privacy.tier = "local_only"` by default.
- **Zero credentials stored**: Delegates authentication completely to the local `lark-cli` session (`lark-cli auth status`).
- **Surfaces**: Calendar agenda (`calendar_event`), assigned tasks (`task`), and recently edited docs/wikis (`doc`).
