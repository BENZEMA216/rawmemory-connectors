<p align="center">
  <a href="https://github.com/BENZEMA216/rawmemory-connectors">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/rawmemory-connectors-banner-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="assets/rawmemory-connectors-banner-light.png" />
      <img src="assets/rawmemory-connectors-banner.png" alt="Raw Memory Community Connectors — Independent .rmplugin Ecosystem" width="100%" />
    </picture>
  </a>
</p>

<h1 align="center">Raw Memory Community Connectors</h1>

<p align="center">
  <strong>Independent community-maintained data source plugins (<code>.rmplugin</code>) for <a href="https://github.com/rawmemory/raw-memory">Raw Memory</a>.</strong><br />
  Physically isolated from the core workbench to keep Raw Memory 100% neutral, lightweight, and auditable.
</p>

<p align="center">
  <a href="https://github.com/BENZEMA216/rawmemory-connectors/actions/workflows/conformance.yml"><img src="https://github.com/BENZEMA216/rawmemory-connectors/actions/workflows/conformance.yml/badge.svg" alt="Conformance CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-brightgreen.svg" alt="MIT License" /></a>
  <a href="https://github.com/BENZEMA216/rawmemory-connectors/releases"><img src="https://img.shields.io/github/v/release/BENZEMA216/rawmemory-connectors?label=release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/ecosystem-Independent%20Community-f59e0b.svg" alt="Independent Community" />
</p>

<p align="center">
  <a href="https://github.com/rawmemory">Raw Memory Org</a> ·
  <a href="https://github.com/rawmemory/raw-memory">Raw Memory Core</a> ·
  <a href="https://github.com/BENZEMA216/rawmemory-connectors-registry">Community Registry</a> ·
  <a href="PLUGIN_RULES.md">Plugin Rules</a> ·
  <a href="https://github.com/BENZEMA216/rawmemory-connectors/releases">Releases</a>
</p>

---

## Flagship v2 Connectors (`v0.3.0` · Context Contract)

| Plugin ID | Source Namespace | Mode | TTL | Default Privacy | Upstream Mechanism |
| --- | --- | --- | --- | --- | --- |
| `rawmemory-connector-obsidian` | `notes.obsidian` | `narrative` | — | `shareable` | Local Obsidian vaults (`obsidian.json`) + full-vault stat inventory, iCloud dataless visibility, YAML frontmatter, `#tags`, `[[wiki-links]]`, highlights & `content_hash` updates |
| `rawmemory-connector-github` | `dev.github` | `hybrid` | `336h` | `shareable` | Official local `gh` CLI (authored/reviewed PRs, issues, commits, workflow runs, releases & low-signal stars) with open/closed `valid_until` TTL |
| `rawmemory-connector-apple-calendar` | `calendar.local` | `live_state` | `336h` | `shareable` | Local `.ics` folders + macOS Calendar/Reminders JXA (`osascript`) with `valid_until = t_end + 2h` live context expiration |

## Full `v0.3.0` v2 Release Set (13 Connectors)

All 13 v2 (`schema_version: 2`) connectors below are verified in conformance testing and included in [release-set.json](release-set.json) at `v0.3.0`:

| Directory suffix | Source | Mode | Default privacy | What to check |
| --- | --- | --- | --- | --- |
| [filesystem](plugins/rawmemory-connector-filesystem) | `files.local` | narrative | local_only | Explicit folders, file versions, exports and drafts |
| [git-local](plugins/rawmemory-connector-git-local) | `dev.git` | hybrid | local_only | Selected worktrees, local commits and upstream evidence |
| [linear](plugins/rawmemory-connector-linear) | `dev.linear` | hybrid | local_only | Issue identity, blockers, reopen and completion |
| [releases](plugins/rawmemory-connector-releases) | `dev.releases` | hybrid | local_only | Preview, store review and production evidence |
| [lark-calendar](plugins/rawmemory-connector-lark-calendar) | `calendar.lark` | live_state | local_only | Times, attendance, paginated snapshots and cancellations |
| [lark-docs](plugins/rawmemory-connector-lark-docs) | `docs.lark` | narrative | local_only | Reading, editing and revisions |
| [lark-im](plugins/rawmemory-connector-lark-im) | `im.lark` | hybrid | local_only | Explicit conversation scope and message-level replies |
| [lark-meetings](plugins/rawmemory-connector-lark-meetings) | `meetings.lark` | narrative | local_only | Transcripts, minutes, missing permissions and revocation |
| [mail](plugins/rawmemory-connector-mail) | `email.local` | hybrid | local_only | Selected mailboxes, thread identity and attachments |
| [things](plugins/rawmemory-connector-things) | `tasks.things` | hybrid | shareable | Due dates, completion and cancellation |

> **Deprecated legacy connector excluded from `release-set.json`**: `rawmemory-connector-lark` (`v0.1.1`, `schema_version: 1`) also claimed `im.lark` and is intentionally **excluded** from the `v0.3.0` release set to prevent a `source_namespace: "im.lark"` collision with `rawmemory-connector-lark-im`. Use the split v2 connectors (`lark-im`, `lark-calendar`, `lark-docs`, `lark-meetings`) instead. Review any change from `local_only` in Workbench before using records in an agent.

## Browser profiles

The optional [browser feed profiles](browser-plugins/README.md) supply build-time selectors and offline fixtures for Read for Agent. They are maintained separately from the signed daemon release set.

## Installation

1. Open **Raw Memory → Connectors → Install Plugin → Community Registry**.
2. Subscribe to the community registry JSON:
   `https://raw.githubusercontent.com/BENZEMA216/rawmemory-connectors-registry/main/registry.json`
3. Click **Install** on any connector, configure options in the right panel if needed, and click **Sync Now**.

Or download any `.rmplugin` asset from [GitHub Releases](https://github.com/BENZEMA216/rawmemory-connectors/releases) and install via URL or local file.

## Conformance & Quality Gates

Every pull request runs `.github/workflows/conformance.yml` across **Python 3.9+ / 3.10 / 3.12**, verifying:
- Manifest schema, `consumption_mode` / `default_ttl_hours` v2 contract & active-core namespace safety
- SDK parity & zero third-party dependencies (pure Python 3.9+ stdlib)
- Secret, personal-path & path-traversal static scanning
- Live ephemeral localhost `/api/v2/events/batch` ingestion using synthetic `fixtures/`
- Deterministic 16-hex `provenance.content_hash` on every event
- Fail-closed `local_only` privacy enforcement (with Workbench user override support via `RAW_MEMORY_PLUGIN_PRIVACY` / `default_privacy_override`)
- **3-pass update & 2-pass idempotency proof** (`pass2_created == 0`, `pass2_updated == 0` on unchanged re-sync; `updated += 1` when `content_hash` changes)

See [PLUGIN_RULES.md](PLUGIN_RULES.md) for the complete contributor guide.

## Preparing the 0.3.0 candidate

Run `make verify`, `make verify-core` and `make pack`. All fourteen source directories run through conformance; the 13 validated v2 connectors in `release-set.json` (with unique `source_namespace` values, explicitly excluding legacy `rawmemory-connector-lark`) are packaged at `v0.3.0`. The version must match each embedded manifest. Each candidate contains two runtime scripts, its README, its manifest and the listed synthetic fixtures. Compare the archive hashes with a second build using the same toolchain, then use the exact verified bytes for any release.

A successful sync requires a 2xx response and a complete, nonnegative accounting of each item. The SDK rejects non-loopback destinations, redirects, malformed pause files and partial receipts. Logs omit HTTP error bodies. The checkpoint uses the state directory supplied by the host when available.

### Health and retries

An empty response can be successful. An unsuccessful source query returns `degraded` even when some records were delivered. The GitHub connector checks all enabled queries, including reviews. The notes connector keeps independent offsets for available vaults and reports missing, inaccessible or timed out selections. Reminders and calendar cancellations use [the existing event identity](plugins/rawmemory-connector-apple-calendar/README.md#updates-and-completion). Only acknowledged writes advance delivery checkpoints.

---

## Ecosystem Boundary & Related Repositories

| Repository | Trust Boundary | Role |
| :--- | :---: | :--- |
| **[rawmemory/raw-memory](https://github.com/rawmemory/raw-memory)** | Official Core | Local-first personal memory engine, `Raw Memory.app`, CLI/MCP &amp; `.rmplugin` SDK |
| **[BENZEMA216/rawmemory-connectors](https://github.com/BENZEMA216/rawmemory-connectors)** | Independent Community | Core community plugins (Obsidian, GitHub, Apple Calendar) + Conformance CI *(you are here)* |
| **[BENZEMA216/rawmemory-connectors-registry](https://github.com/BENZEMA216/rawmemory-connectors-registry)** | Independent Community | Subscribable `registry.json` catalog with automated SHA-256 verification |
