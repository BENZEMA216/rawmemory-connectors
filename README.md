# Raw Memory Community Connectors

Independent community-maintained data source connector plugins (`.rmplugin`) for [Raw Memory](https://github.com/rawmemory/context-instrumentality-project), keeping the core workbench 100% neutral and lightweight.

## Included Connectors (`v0.1.0`)

| Plugin ID | Source Namespace | Icon | Default Privacy | Upstream Mechanism |
| --- | --- | --- | --- | --- |
| `rawmemory-connector-obsidian` | `notes.obsidian` | `doc` | `shareable` | Auto-discovers local Obsidian vaults (`obsidian.json`) + YAML frontmatter, `#tags`, `[[wiki-links]]` |
| `rawmemory-connector-lark` | `im.lark` | `chat` | `local_only` | Official local `lark-cli` (Calendar agenda, Tasks assigned to me, recent Docs/Wiki metadata) |
| `rawmemory-connector-apple-calendar` | `calendar.local` | `calendar` | `shareable` | Local `.ics` folders + macOS Calendar/Reminders JXA (`osascript`) with safe timeout |
| `rawmemory-connector-github` | `dev.github` | `code` | `shareable` | Official local `gh` CLI (authored/review PRs, issues, starred repos) |
| `rawmemory-connector-things` | `tasks.things` | `tasks` | `shareable` | macOS Things 3 AppleScript/JXA + local JSON drop folder + optional read-only SQLite copy |
| `rawmemory-connector-mail` | `email.local` | `mail` | `local_only` | Local `.eml`/`.mbox` drop folders + optional opt-in Apple Mail `.emlx` (strips auth headers) |

## Installation

1. Open **Raw Memory → Connectors → Install Plugin → Community Registry**.
2. Subscribe to the community registry JSON:
   `https://raw.githubusercontent.com/BENZEMA216/rawmemory-connectors-registry/main/registry.json`
3. Click **Install** on any connector, configure options in the right panel if needed, and click **Sync Now**.

Or download any `.rmplugin` asset from [GitHub Releases](https://github.com/BENZEMA216/rawmemory-connectors/releases) and install via URL or local file.

## Conformance & Quality Gates

Every pull request runs `.github/workflows/conformance.yml` across **Python 3.9 & 3.12**, verifying:
- Manifest schema & active-core namespace safety
- SDK parity & zero third-party dependencies
- Secret, personal-path & path-traversal static scanning
- Live ephemeral localhost `/api/v2/events/batch` ingestion using synthetic `fixtures/`
- Fail-closed `local_only` privacy enforcement
- **2-pass idempotency proof** (`pass2_created == 0` on immediate re-sync)

See [PLUGIN_RULES.md](PLUGIN_RULES.md) for the complete contributor guide.
