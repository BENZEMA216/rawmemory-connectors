# Raw Memory Obsidian Connector (`rawmemory-connector-obsidian`)

Read-only local Markdown connector for Obsidian vaults claiming the `notes.obsidian` namespace.

- **Auto-discovery**: Reads `~/Library/Application Support/obsidian/obsidian.json` (macOS), `~/.config/obsidian/obsidian.json` (Linux), or `%APPDATA%/obsidian/obsidian.json` (Windows) only when `vault_paths` is empty. Explicit roots limit collection. Linked notes and iCloud `dataless` placeholders are safely skipped with explicit skip counts reported in sync notes.
- **Zero-blindness incremental sync**: Performs a lightweight full-vault `(mtime_ns, size)` inventory scan on every run so newly created or edited notes anywhere in a large vault are detected immediately on the next tick without being hidden behind historical pagination offsets.
- **Rich metadata & signal grading**: Extracts YAML frontmatter (`title`, `tags`, `aliases`, `stage`, `signal_strength`), inline `#tags`, structured `[[wiki-links]]` reference graph (targets, embeds, heading links), active `==highlight==` annotations, callout types, and unified `signal_strength` / `artifact_stage` metadata.
- **Evidence identity**: Uses a vault name and canonical relative path. The first root keeps its previous identifier; additional roots sharing its basename receive a stable local suffix. Remote events never leak absolute home paths.

## Optional recovery

Existing installations keep automatic vault discovery, exclusions, numeric limits
and checkpoints. No cloud request or historical redelivery is enabled by default.
An incomplete scan, unreadable note, remaining dirty files or cloud placeholder
keeps the summary degraded. Metadata alone does not prove a resident body.

- `download_vault_paths` accepts only explicitly configured absolute paths in
  `vault_paths`. Discovery alone never enables downloads. Each macOS sync can
  request up to three flagged Markdown placeholders, never a folder. A sparse
  block count alone cannot authorize a request. Untried items take priority and
  each attempt has a 30-minute cooldown. Pending files keep prior index entries.
- `reconcile_resident` opts into a rolling consistency check. When the local
  dirty list is empty, resend up to 16 matching notes per sync to the same Hub,
  which still enforces withdrawals. An unchanged digest by itself does not prove
  an index survived a rebuild.
- Hidden directories, excluded paths, symlinks, hard links, empty files and
  files over 2 MiB are out of scope. A file changed during reading is retried.

## Recover clipped long notes

Upgrade the host before installing this version. The compatible host accepts
a 2,097,152-character manifest limit. The source file limit stays at 2 MiB.
The connector preserves the entire normalized, privacy-filtered note body in a
single event, including edits after the previous 120,000-character boundary.
Frontmatter and structured Markdown annotations still use the existing parser.

After new and edited files, the first eligible sync rechecks selected resident
files larger than 120,000 bytes that lack a full-body checkpoint. Only a changed
digest triggers an update. A large multibyte note may already have a complete
body. The connector keeps its native ID and waits for all batches to be
acknowledged before recording progress. Read failures and placeholders remain
eligible for later verification. Exclusions and cloud download settings stay
unchanged. A rolling verification is a separate operation. It still honors
the existing `reconcile_resident` setting.

When the staged JSON reaches 8 MiB, the next dirty note waits for a subsequent
sync. One indivisible note may cross this threshold. Run the synthetic tests
with `python3 -m unittest discover -s tests -p test_long_notes.py`.
