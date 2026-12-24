# Raw Memory Local Git Connector (`rawmemory-connector-git-local`)

Read-only connector for local Git repositories, worktrees, unpushed commits, tags, and optional Orca worktree-to-issue mappings (`dev.git`).

By default, records stay in the local owner view (`local_only`). Review the selected scope and any private titles, branches or project details before explicitly allowing agent access in Workbench.

- **Zero lock contention**: Every invocation passes `git --no-optional-locks` so background syncs never touch `.git/index.lock`.
- **Explicit scope**: Scans only user-configured `repo_paths` / `scan_roots` (never `$HOME/.git`, never symlinks) and never emits raw personal home paths.
- **Bridges local work to tickets & PRs**: Emits `repo:<owner/repo>`, `branch:<repo>@<branch>`, `commit:<sha12>`, `release:<repo>@<tag>`, and `issue:<KEY-NUM>` anchors (including optional read-only `orca worktree list --json` links).
- **Clear lifecycle**: Dirty or unpushed branches emit `work_lifecycle: "in_progress"` with 7d live TTL; clean default branches emit `merged` (expired from open TODOs); local commits record `pushed_to_origin` so agents know whether code has even left the laptop.
