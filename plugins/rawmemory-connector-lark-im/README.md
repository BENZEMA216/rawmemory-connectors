# Raw Memory Connector · Lark / Feishu IM (`rawmemory-connector-lark-im` v0.2.0)

Standalone, fail-closed (`local_only`) v2 Context Contract connector for Feishu/Lark IM (`im.lark`).

## Highlights
- Strictly read-only via official local `lark-cli im` shortcuts (`+chat-list`, `+chat-messages-list`, `+threads-messages-list`), zero hardcoded credentials.
- Supports both P2P direct chats and group chats (`--types p2p,group`), with optional `--exclude-muted`, `allow_chat_ids`, and `exclude_chat_ids`.
- Preserves commitment-lifecycle thread anchors: `thread_id`, `reply_to_id`, `root_id`, `recalled`, `edited`, `direction`, `reply_state`, `commitment_stage`, and `deadline_hints`.
- Emits safe attachment metadata only (`type`, `filename`, `resource_key`, `byte_size`, `duration`) — never invokes `--download-resources` or persists binary files.
- 3-pass `content_hash` idempotency updates messages cleanly in place when edited, recalled, or replied to.

## Authorization Prerequisite
Run in your terminal before enabling live sync:
```bash
lark-cli auth login --domain im
```

## Mutual Exclusion & Migration with Legacy `rawmemory-connector-lark` (`im.lark`)
- **Mutual exclusion**: Both `rawmemory-connector-lark-im` (v0.2.0, IM P2P/group messages) and legacy `rawmemory-connector-lark` (v0.1.1, calendar/tasks/docs) declare `"source_namespace": "im.lark"`. Raw Memory Core enforces one installed plugin per `source_namespace`, so installing both simultaneously is rejected by `PluginManager`.
- **Recommended migration path**:
  1. If you only need Feishu/Lark IM, uninstall legacy `rawmemory-connector-lark` (v0.1.1) and install `rawmemory-connector-lark-im` (v0.2.0).
  2. If you also sync Feishu Calendar / Tasks / Docs alongside IM, migrate the workflow plugin to a non-IM namespace (e.g. `workspace.lark` or split calendar/docs plugins) so `rawmemory-connector-lark-im` uniquely owns `im.lark`.
