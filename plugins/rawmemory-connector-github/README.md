# Raw Memory GitHub Connector (`rawmemory-connector-github`)

Read-only connector for full GitHub development & release lifecycle backed by the official user-authenticated `gh` CLI (`dev.github`).

- **Zero tokens stored**: Reuses existing `gh auth status` credentials cleanly.
- **Full delivery lifecycle (`work_lifecycle`)**:
  - Pull Requests (`authored` / `reviewed`): `in_progress` (draft or ready for review) → `merged` / `closed`
  - Issues: `ticketed` → `closed`
  - Recent Commits: durable history (`in_progress` / `merged`, never consumes `live_state` slots)
  - GitHub Actions / Workflow Runs: `in_progress` → `tested` (passed) / `blocked` (failed, kept in `live_state` 72h) / `canceled`
  - GitHub Releases: `submitted_review` (draft / prerelease, kept in `live_state` 14d) → `released` (published)
  - Starred Repositories: low-signal bookmark history
- **Deterministic IDs**:
  - `gh:pr:<repo>#<num>`
  - `gh:issue:<repo>#<num>`
  - `gh:commit:<repo>:<sha12>`
  - `gh:workflow_run:<repo>#<run_id>`
  - `gh:release:<repo>#<id>` (falls back to `<repo>@<tag>` when numeric ID is absent)
  - `gh:star:<full_name>`
- **Cross-source anchors**: `repo:<owner/repo>`, `issue:<KEY-NUM>`, `branch:<repo>@<branch>`, `commit:<sha12>`, `release:<repo>@<tag>`.

The authenticated [star list](https://docs.github.com/en/rest/activity/starring#list-repositories-starred-by-the-authenticated-user) is requested with `application/vnd.github.star+json`. Bookmarks use the time of the star. When that timestamp is absent, the connector records `first_seen` and retains it across retries. A repository push does not advance that time.
