# Raw Memory Community Connector Plugin Rules & Checklist

Every connector plugin in this repository is governed by **6 mandatory engineering rules** enforced automatically in CI (`scripts/verify_and_pack.py`) and by Raw Memory Core (`raw-memory-eval plugin verify`).

## The 6 Mandatory Rules

1. **Zero Core Coupling & Namespace Safety**
   - Plugins communicate ONLY over localhost `POST {RAW_MEMORY_WORKBENCH_URL}/api/v2/events/batch` (Raw Event v2 schema).
   - Never hijack an active core namespace (`browser`, `clipboard`, `window`, `ai_chat`, `voice`, `vault`, `notes.manual`).
   - Claim either an official reserved slot (`notes.obsidian`, `calendar.local`, `email.local`, `location`) or a lowercase dot-namespaced custom source (`im.lark`, `dev.github`, `tasks.things`, etc.).
   - Every emitted event MUST have `event.source == manifest.source_namespace`.

2. **Strict Fail-Closed Privacy**
   - Communication & personal inbox sources (`email.local`, `im.*`) MUST declare `"default_privacy": "local_only"`.
   - When `default_privacy == "local_only"`, the sync script MUST NEVER emit events with `privacy.tier != "local_only"`.
   - Users explicitly promote individual events to `shareable` or L3 Memory inside the Workbench UI.

3. **Zero External Dependencies & Python 3.9+ Compatibility**
   - Every `.rmplugin` archive must run with macOS system `/usr/bin/python3` (Python 3.9+) using stdlib only (plus optional local user-installed CLIs like `gh` or `lark-cli`).
   - Shared helper logic lives in `sdk/rm_plugin_sdk.py` and is vendored into `plugins/<id>/scripts/rm_plugin_sdk.py` via `make sync-sdk`.

4. **Deterministic Idempotency (2-Pass Guarantee)**
   - Every event MUST have a stable, deterministic `provenance.source_id` derived from upstream stable IDs or canonical relative paths — NEVER random UUIDs or sync timestamps.
   - Running `sync` twice in a row against the same data MUST yield `pass2_created == 0`.

5. **Non-Blocking OS Access & Zero Secret / Personal-Data Leaks**
   - External CLIs, AppleScript/JXA, and optional OS stores MUST be guarded with strict timeouts and graceful `needs_permission` / `not_configured` handling — never hang indefinitely on macOS TCC dialogs.
   - Zero hardcoded tokens, API keys, passwords, or `/Users/<name>/` home paths anywhere in code, manifests, or fixtures.
   - All `fixtures/` data MUST be 100% synthetic and non-personal.

6. **Transparent Compliance & Disclaimer**
   - Read-only access via OS-sanctioned APIs, official CLIs, or explicit local file exports only (zero database decryption, zero memory hooking).
   - Every `manifest.json` MUST include an accurate `disclaimer` and `settings_schema`.

## Local Developer Workflow

```bash
# 1. Scaffold a new plugin (via Raw Memory Core CLI)
raw-memory-eval plugin scaffold rawmemory-connector-example --namespace docs.example

# 2. Sync shared pure-stdlib SDK into all plugins
make sync-sdk

# 3. Run standalone 5-gate Conformance Suite (same suite as GitHub Actions CI)
make verify

# 4. Cross-verify against Raw Memory Core's HubStore + Pydantic RawEventIn harness
make verify-core

# 5. Package deterministic `.rmplugin` archives + SHA256SUMS + registry snippet
make pack
```
