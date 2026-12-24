# Raw Memory Lark Docs & Wiki Connector v2 (`rawmemory-connector-lark-docs`)

Independent read-only community connector claiming the `docs.lark` namespace via the official local `lark-cli`.

- **Zero Conflict with Legacy `im.lark` Plugin**: Dedicated `docs.lark` namespace focused purely on cloud documents, spreadsheets/bitable metadata, and Wiki knowledge-base nodes.
- **Fail-Closed Privacy**: Defaults strictly to `local_only` and respects explicit Workbench user overrides via `PluginRuntime`.
- **Signal Strength & Lifecycle Grading**: Merges multi-channel signals (`edited`, `commented`, `opened`, `wiki_node`) per canonical document token and classifies every item across `signal_strength` (`passive` / `reference` / `annotated` / `authored` / `published`) and `artifact_stage` (`viewed` / `draft` / `annotated` / `edited` / `published`).
- **Incremental Markdown Body Fetch**: Uses `lark-cli docs +fetch --doc-format markdown --detail simple` only for new or upstream-edited `doc`/`docx` documents, updating existing records cleanly in place via deterministic 16-hex `provenance.content_hash`.
- **Cross-Source Anchors**: Emits canonical document token anchors (`doc:lark:<token>`), Wiki space/node anchors, canonical stripped URLs, and inter-document references (`ref_doc:lark:<token>`) so browser visits, notes, and cloud docs connect automatically.
