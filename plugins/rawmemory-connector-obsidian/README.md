# Raw Memory Obsidian Connector (`rawmemory-connector-obsidian`)

Read-only local Markdown connector for Obsidian vaults claiming the `notes.obsidian` namespace.

- **Auto-discovery**: Reads `~/Library/Application Support/obsidian/obsidian.json` (macOS), `~/.config/obsidian/obsidian.json` (Linux), or `%APPDATA%/obsidian/obsidian.json` (Windows), plus user-configured `vault_paths`.
- **Rich metadata**: Extracts YAML frontmatter (`title`, `tags`, `aliases`), inline `#tags`, `[[wiki-links]]`, and first `# H1` heading.
- **Deterministic IDs**: `obsidian:<sha256(vault_name:rel_path)[:32]>` — re-syncing never duplicates notes.
