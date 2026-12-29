# Raw Memory Community Connector Plugin Rules & v2 Context Contract

Every connector plugin in this repository is governed by **7 mandatory engineering rules** enforced automatically in CI (`scripts/verify_and_pack.py`) and by Raw Memory Core (`raw-memory-eval plugin verify`).

## The 7 Mandatory Rules

1. **Zero Core Coupling & Namespace Safety**
   - Plugins communicate ONLY over localhost `POST {RAW_MEMORY_WORKBENCH_URL}/api/v2/events/batch` (Raw Event v2 schema).
   - Never hijack an active core namespace (`browser`, `clipboard`, `window`, `ai_chat`, `voice`, `vault`, `notes.manual`).
   - Claim either an official reserved slot (`notes.obsidian`, `calendar.local`, `email.local`, `location`) or a lowercase dot-namespaced custom source (`dev.github`, `docs.example`, etc.).
   - Every emitted event MUST have `event.source == manifest.source_namespace`.

2. **Strict Fail-Closed Privacy & User Override Respect**
   - Communication & personal inbox sources (`email.local`, `im.*`) MUST declare `"default_privacy": "local_only"`.
   - When `default_privacy == "local_only"` and **no explicit user override** is configured, the sync script MUST NEVER emit events with `privacy.tier != "local_only"`.
   - When the user explicitly configures plugin-level privacy in Workbench (`RAW_MEMORY_PLUGIN_PRIVACY` env or `config.default_privacy_override`), `PluginRuntime` honors that explicit override instead of blindly hardcoding `privacy.tier`.

3. **Zero External Dependencies & Python 3.9+ Compatibility**
   - Every `.rmplugin` archive must run with macOS system `/usr/bin/python3` (Python 3.9+) using stdlib only (plus optional local user-installed CLIs like `gh`).
   - Shared helper logic lives in `sdk/rm_plugin_sdk.py` and is vendored into `plugins/<id>/scripts/rm_plugin_sdk.py` via `make sync-sdk`.

4. **Deterministic 3-Pass Update & Idempotency Contract**
   - Every event MUST have a stable, deterministic `provenance.source_id` derived from upstream stable IDs or canonical relative paths — NEVER random UUIDs or sync timestamps.
   - Every event MUST include a deterministic 16-hex-char SHA-256 `provenance.content_hash` computed via `compute_content_hash(title, body_text, t_start, t_end, extra=None)`.
   - **Pass 1 (Initial ingest)**: New `(connector, source_id)` records are created (`created > 0`).
   - **Pass 2 (Unchanged re-sync)**: Running `sync` immediately against the same data MUST yield `pass2_created == 0` AND `pass2_updated == 0` (proving both `source_id` and `content_hash` are deterministic).
   - **Pass 3 (Edited source re-sync)**: When upstream content changes (e.g., an Obsidian note is edited, a GitHub PR transitions `open -> merged`, or a meeting location/time changes), emitting the **same `source_id`** with a **new `provenance.content_hash`** updates the stored event cleanly in place (`updated += 1`) without creating duplicate rows.

5. **v2 Context Consumption Mode, TTL & Noise Filtering**
   - All `v0.2+` manifests MUST declare `"consumption_mode"` (`"narrative" | "live_state" | "hybrid" | "archive_only"`):
     - `narrative` (e.g., Obsidian notes): durable knowledge & narrative stream distilled into L3 memory.
     - `live_state` (e.g., Apple Calendar): ephemeral working context requiring `"default_ttl_hours"` and per-event `valid_until` (epoch ms, e.g., `t_end + 2h` so past meetings expire automatically).
     - `hybrid` (e.g., GitHub): active work items emit `valid_until` (open PRs/Issues valid 14d; closed/merged immediately expired from `live_state`) while preserving durable history.
     - `archive_only`: stored locally for explicit lookup only, excluded from automatic recall.
   - Connectors SHOULD emit optional `signal_hint` (`"high" | "normal" | "low"`) and `project_hint` via `rt.make_event()` / `rt.build_event()`, and drop blank/template-only files before ingest via `is_low_signal_empty(title, body_text)`.

6. **Non-Blocking OS Access & Zero Secret / Personal-Data Leaks**
   - External CLIs, AppleScript/JXA, and optional OS stores MUST be guarded with strict timeouts and graceful `needs_permission` / `not_configured` handling — never hang indefinitely on macOS TCC dialogs.
   - Zero hardcoded tokens, API keys, passwords, or `/Users/<name>/` home paths anywhere in code, manifests, or fixtures.
   - All `fixtures/` data MUST be 100% synthetic and non-personal.

7. **Transparent Compliance & Disclaimer**
   - Read-only access via OS-sanctioned APIs, official CLIs, or explicit local file exports only (zero database decryption, zero memory hooking).
   - Every `manifest.json` MUST include an accurate `disclaimer` and `settings_schema`.

## Capture receipts and local reference inventories

Use one `PluginRuntime` per sync. Pass the unmodified `post_events` result
to `emit_summary`. The SDK reports `capture_receipt` alongside `ingest` for
`ok` or `degraded` runs with balanced nonnegative counts. The schema is
`capture-receipt-v1`. The verifier compares both fixture runs with the
loopback server's independent counts. An empty acknowledged batch says
nothing about the size of the remote population.

- Set `capture_scope` to `incremental` (default), `sample` for a bounded
  query, or `snapshot` for a snapshot. No scope attests to completeness.
- Optional `capture_counts` accepts `discovered`, `read`, `parsed`,
  `filtered`, `pending`, `failed`, `excluded`, `unavailable` and `truncated`.
  Supply only observed counts. The SDK counts body truncation during
  event construction, before paging and deduplication.
- Optional `capture_limits` accepts `source_cap`, `cloud_placeholder`,
  `pagination`, `unreadable`, `time_budget`, `partial` and `content_truncated`.
  The SDK adds observed pagination, truncation and degraded status.
  Never send identifiers, paths or text in this field.
- The host may provide a one-run correlation marker. The runtime consumes it
  at startup and forwards it only to loopback batch delivery. It confers
  no permissions. Keep it out of logs, subprocesses, events and checkpoints.

For a separate local audit, use an independent, authorized source inventory.
Keep the returned object local and out of stdout, sync receipts and checkpoints.
It contains hashed native identities and hashes of exact selected strings.
Treat these digests as sensitive. The optional version is literal source
metadata. Omit it when unavailable. For excluded, withdrawn or expired
records provide only `source_id` and `state`.

```python
from rm_plugin_sdk import build_capture_reference

reference = build_capture_reference(
    source="docs.sample", connector="rawmemory-connector-example",
    since_ms=1700000000000, through_ms=1700000001000, snapshot_ms=1700000002000,
    total=2, complete=False,
    items=[
        {"source_id": "native-a", "t_start": 1700000000100, "kind": "note", "body": "Sample"},
        {"source_id": "native-b", "state": "excluded"},
    ],
)
```

Use the same native identifier as `provenance.source_id`. Derive these items
directly from the source. A successful sync, a checkpoint, or an index
cannot establish an independent inventory. Set `complete=True` only when the
source proves exhaustive enumeration of the closed interval. The default
is false.

## Local Developer Workflow

```bash
# 1. Scaffold a new plugin (via Raw Memory Core CLI)
raw-memory-eval plugin scaffold rawmemory-connector-example --namespace docs.example

# 2. Sync shared pure-stdlib SDK into all plugins
make sync-sdk

# 3. Run standalone Conformance Suite + unit tests (same suite as GitHub Actions CI)
make verify

# 4. Cross-verify against Raw Memory Core's HubStore + Pydantic RawEventIn harness
make verify-core

# 5. Package deterministic `.rmplugin` archives + SHA256SUMS + registry snippet
make pack
```

## Large events

A v2 manifest may declare `max_body_chars` from 512 through 2,097,152 on
a compatible host. Keep the source's existing byte, file type, and permission
checks separate. A higher character ceiling alone grants no larger source
selection. Upgrade the host first if a plugin declares more than 262,144
characters. Earlier hosts reject that manifest.

The SDK batches events by the smaller of the requested event count and a
2 MiB encoded request target. A single larger event travels alone, intact,
up to the 16 MiB request limit. An over-limit event or a missing acknowledgement
stops the run before its checkpoint is saved. Replays reuse native identities.
