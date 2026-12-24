# Raw Memory Local Filesystem Artifacts Connector (`rawmemory-connector-filesystem`)

Pure-stdlib read-only local filesystem artifact connector claiming the `files.local` namespace.

- **Fail-Closed by Default**: Declares `"default_privacy": "local_only"` and requires explicit `watch_paths` in live mode. Never crawls `$HOME`, system directories, SSH keys, `.env` files, browser credential stores, or Raw Memory Vault directories.
- **Anti-Symlink & Cloud-Safe I/O**: Rejects symlinked roots and files, walks with `followlinks=False`, verifies canonical containment inside each configured root, opens files with `O_NOFOLLOW` + `samestat`, and safely skips macOS iCloud `dataless` placeholders while reporting skip counts.
- **Version Identity & Change Detection**: Tracks canonical relative path, streamed SHA-256 content hash (`file_sha256`), MIME type, size, and `mtime`. Detects `created`, `modified`, `moved_or_renamed` (via SHA-256 match against vanished paths), and `exported` deliverables.
- **Signal Grading & Artifact Stage**: Classifies every file along `artifact_stage` (`downloaded` / `draft` / `annotated` / `edited` / `exported` / `published`) and `signal_strength` (`passive` / `reference` / `annotated` / `authored` / `published`), and infers `project_hint` from `.git` roots or folder hierarchy.
- **Zero-Dependency Metadata Extraction**: Extracts Markdown/text previews, `[[wikilinks]]`, `==highlights==`, OOXML (`.docx`/`.pptx`/`.xlsx`) text & core properties, PDF info/XMP/page counts, and image dimensions using Python 3.9+ stdlib only.

## Coverage and recovery

A scan considers only eligible files inside configured roots. The inventory keeps the newest 10,000 entries after traversing the root, then resumes using a timestamp and path digest. The delivery cap applies separately. Equal timestamps have a stable order. A page with more work reports `inventory_pending` and stores progress only after a complete Hub receipt. Newer edits above a cursor are picked up when the next sweep starts. The checkpoint keeps the newest 25,000 file states, so older unchanged files may be posted again with the same identity.

A timeout, access error or cloud placeholder limits coverage. Missing files in these snapshots cannot establish a move. After the source becomes readable, the next sweep can retry it without requiring a touch. The connector does not download cloud-only files or change permission settings.
