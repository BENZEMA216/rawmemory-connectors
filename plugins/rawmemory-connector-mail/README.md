# Raw Memory Connector · Email (`rawmemory-connector-mail` v0.2.0)

Fail-closed (`local_only`) v2 Context Contract email connector for `email.local`.

## Supported Read-Only Sources
- **Local archives (default)**: `.eml` and `.mbox` files in `{data_dir}/inbox/mail` or configured `mail_dirs`.
- **Apple Mail `.emlx` (opt-in)**: `read_apple_mail_emlx: true` scans `~/Library/Mail` non-blockingly, selects the newest messages first by `mtime`, and resolves mailbox folder names from the nearest `*.mbox` ancestor directory (e.g. `INBOX`, `Sent Messages`).
- **Official `gmail` CLI (opt-in)**: `enable_gmail_cli: true` runs read-only `gmail readonly read --json` (supports optional `gmail_cli_path` when `gmail` is outside the system `PATH`, and degrades non-blockingly when local/Apple Mail sources already succeed) with strict timeout and zero hardcoded credentials.
- **Official `lark-cli mail` (opt-in)**: `enable_lark_mail_cli: true` runs read-only `lark-cli mail +triage` + `+messages --html=false` with strict timeout and zero hardcoded credentials.

## v2 Context Contract & Commitment Lifecycle
- `schema_version: 2`, `consumption_mode: "hybrid"`, `default_ttl_hours: 336`, `default_privacy: "local_only"`.
- Strips sensitive transport/authentication headers (`Received`, `DKIM-Signature`, `Authentication-Results`, `ARC-*`, `Return-Path`, etc.).
- Links RFC 5322 (`Message-ID`, `In-Reply-To`, `References`) and provider threads into a deterministic `thread_id`.
- Tracks `direction` (`inbound`/`outbound`), `reply_state` (`awaiting_reply`, `replied`, `sent_waiting_peer`, `peer_replied`, `informational`), normalized `from_email` / `sender_email`, `commitment_stage`, `deadline_hints`, and ISO `due_at`.
- Extracts attachment metadata only (`filename`, `content_type`, `byte_size`, `is_inline`) — never stores raw binary payloads.
- Supports 3-pass `content_hash` in-place updates when a thread receives a reply or metadata update.
