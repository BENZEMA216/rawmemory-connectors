# Raw Memory Obsidian Connector (`rawmemory-connector-obsidian`)

Read-only local Markdown connector for Obsidian vaults claiming the `notes.obsidian` namespace.

- **Auto-discovery**: Reads `~/Library/Application Support/obsidian/obsidian.json` (macOS), `~/.config/obsidian/obsidian.json` (Linux), or `%APPDATA%/obsidian/obsidian.json` (Windows) only when `vault_paths` is empty. Explicit roots limit collection. Linked notes and iCloud `dataless` placeholders are safely skipped with explicit skip counts reported in sync notes.
- **Zero-blindness incremental sync**: Performs a lightweight full-vault `(mtime_ns, size)` inventory scan on every run so newly created or edited notes anywhere in a large vault are detected immediately on the next tick without being hidden behind historical pagination offsets.
- **Rich metadata & signal grading**: Extracts YAML frontmatter (`title`, `tags`, `aliases`, `stage`, `signal_strength`), inline `#tags`, structured `[[wiki-links]]` reference graph (targets, embeds, heading links), active `==highlight==` annotations, callout types, and unified `signal_strength` / `artifact_stage` metadata.
- **Evidence identity**: Uses a vault name and canonical relative path. The first root keeps its previous identifier; additional roots sharing its basename receive a stable local suffix. Remote events never leak absolute home paths.
