# Raw Memory Releases & Deployments Connector (`rawmemory-connector-releases`)

Read-only connector for deployment, store review, and release availability lifecycle (`dev.releases`).

By default, records stay in the local owner view (`local_only`). Review the selected scope and any private titles, branches or project details before explicitly allowing agent access in Workbench.

- **Zero tokens stored**: Reuses user-authenticated local CLIs (`gh`, `vercel`, `asc`) and optional offline release manifest JSON files.
- **Covers the final mile (`work_lifecycle`)**:
  - `in_progress` — building / queued / prepare for submission (24h–14d live TTL)
  - `blocked` — deployment error / store rejection (72h live TTL, high signal)
  - `submitted_review` — App Store `WAITING_FOR_REVIEW` / `IN_REVIEW`, TestFlight review, staged/prerelease manifests (14d live TTL, high signal)
  - `deployed_preview` — a non-production environment succeeded
  - `deployed` — a deployment succeeded without a verified production destination
  - `released` — a confirmed production release
- **Store status** — The [status dashboard](https://github.com/rorkai/App-Store-Connect-CLI/blob/7.19.2/internal/cli/status/status.go) distinguishes the latest upload, internal testing, the distributed external build and a separate beta review submission. Store review IDs can lack a version. The connector preserves these observations separately, including the build expiration flag. A valid but expired build is closed. [Ready for Distribution](https://developer.apple.com/help/app-store-connect/reference/app-information/app-and-submission-statuses) only sets `distribution_ready`. It cannot verify agreements or availability in any region. This source keeps `availability_verified` false.
- **Attribution** — Provider status reports are automated observations. They do not attribute a release, approval or personal commitment to the owner.
- **Cross-source anchors**: `repo:<owner/repo>`, `release:<project>@<version>`, `commit:<sha12>`, `deploy:<env>:<project>`, `bundle:<bundle_id>`, `issue:<KEY-NUM>`.
