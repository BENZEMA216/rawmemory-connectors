# Raw Memory Obsidian Connector (`rawmemory-connector-obsidian`)

Read-only local Markdown connector for Obsidian vaults claiming the `notes.obsidian` namespace.

- **Auto-discovery**: Reads `~/Library/Application Support/obsidian/obsidian.json` (macOS), `~/.config/obsidian/obsidian.json` (Linux), or `%APPDATA%/obsidian/obsidian.json` (Windows) only when `vault_paths` is empty. Explicit roots limit collection. Linked notes and cloud placeholders are skipped.
- **Rich metadata**: Extracts YAML frontmatter (`title`, `tags`, `aliases`), inline `#tags`, `[[wiki-links]]`, and first `# H1` heading.
- **Evidence identity** uses a vault name and relative path. The first root keeps its previous identifier. Other roots sharing its name receive a stable local suffix. The remote event omits absolute paths.
- Each acknowledged run advances the per-vault scan position. Later runs reach older notes even with a small sync limit. A failed or incomplete acknowledgement leaves the checkpoint untouched. Editing a note updates its existing evidence.
