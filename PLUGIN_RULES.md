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
