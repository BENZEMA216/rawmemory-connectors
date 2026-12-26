# Raw Memory Linear Connector (`rawmemory-connector-linear`)

Read-only connector for Linear issues, projects, and milestones (`dev.linear`).

By default, records stay in the local owner view (`local_only`). Review the selected scope and any private titles, branches or project details before explicitly allowing agent access in Workbench.

- **Zero hardcoded tokens**: Reuses locally authenticated `linear` CLI (OAuth/Keyring), optional `orca linear` CLI, or offline JSON exports. Raw Memory's host plugin sandbox strips secret environment variables (`*_API_KEY`/`*_TOKEN`/`*_SECRET`), so CLI auth is the recommended mode in Workbench.
- **Stable issue identity & cross-source anchors**: Uses `linear:issue:<IDENTIFIER>` (e.g. `linear:issue:REC-308`) as `provenance.source_id` and emits `issue:<IDENTIFIER>`, `branch:<branchName>`, `repo:<owner/repo>`, `linear_project:<slug>`, and `milestone:<id>` anchors.
- **Canonical `work_lifecycle` & TTL**:
  - `triage` / `backlog` → `requested` (14d live TTL)
  - `unstarted` → `ticketed` (14d live TTL)
  - `started` (review/QA states) → `submitted_review` (14d live TTL)
  - `started` → `in_progress` (14d live TTL)
  - `completed` → `completed` (expires immediately from `live_state`)
  - `canceled` → `canceled` (expires immediately from `live_state`)
- **Cross-platform project mapping**: Configure `project_map` (`KEY=project_slug`) to unify Linear teams/projects with GitHub repos, local Git worktrees, and release pipelines.
