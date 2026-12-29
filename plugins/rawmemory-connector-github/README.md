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

### Reading coverage

`capture_health.fetched` counts normalized events in the bounded CLI responses before the local delivery cap. No account-wide total is available. A partial response or a rotated delivery page reports `degraded`. For workflows and releases, check `github_invalid_repos` for invalid entries and `github_repo_limit_reached` when the explicit selection exceeds `max_repos`. Valid repositories may still deliver records, but the affected feeds retain their last successful timestamps. Correct the selection or raise the limit (up to 25), then sync again.

## Optional default-branch history

Existing personal feeds, project mappings, workflow and release selection are unchanged.
The recent personal commit feed reports a warning when it reaches its result limit.
An empty `commit_repos` list makes no repository history requests. To include all
authors on a default branch, select up to eight `owner/repository` pairs explicitly.
Reading workflow runs does not authorize reading commit history.

The signed-in GitHub CLI uses [List commits](https://docs.github.com/en/rest/commits/commits#list-commits)
for the last 30 days. Each sync takes one page of up to 100 commits from one
repository in rotation. Pending pages stay tied to a fixed head, account and
time window. Only a complete local acknowledgement advances the cursor.
A changed head triggers a new sweep to catch older commits pushed late.
A scan that stalls for more than one day restarts from the current window.
Provider failures, identity changes and incomplete pages leave a pending state.
