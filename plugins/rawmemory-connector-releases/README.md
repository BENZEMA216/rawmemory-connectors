# Raw Memory Releases & Deployments Connector (`rawmemory-connector-releases`)

Read-only connector for deployment, store review, and release availability lifecycle (`dev.releases`).

By default, records stay in the local owner view (`local_only`). Review the selected scope and any private titles, branches or project details before explicitly allowing agent access in Workbench.

- **Zero tokens stored**: Reuses user-authenticated local CLIs (`gh`, `vercel`, `asc`) and optional offline release manifest JSON files.
- **Covers the final mile (`work_lifecycle`)**:
  - `in_progress` — building / queued / prepare for submission (24h–14d live TTL)
  - `blocked` — deployment error / store rejection (72h live TTL, high signal)
  - `submitted_review` — App Store `WAITING_FOR_REVIEW` / `IN_REVIEW`, TestFlight review, staged/prerelease manifests (14d live TTL, high signal)
  - `deployed` — preview / staging deployment ready (expires from active TODOs, preserved as verified shipment evidence)
  - `released` — production deployment live / App Store `READY_FOR_SALE` (expires from active TODOs, marks project `is_shipped: true`)
- **Cross-source anchors**: `repo:<owner/repo>`, `release:<project>@<version>`, `commit:<sha12>`, `deploy:<env>:<project>`, `bundle:<bundle_id>`, `issue:<KEY-NUM>`.
