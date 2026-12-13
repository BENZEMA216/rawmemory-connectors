# Raw Memory GitHub Connector (`rawmemory-connector-github`)

Read-only connector for GitHub developer activity backed by the official user-authenticated `gh` CLI (`dev.github`).

- **Zero tokens stored**: Reuses existing `gh auth status` credentials cleanly.
- **Deterministic IDs**: `gh:pr:<repo>#<num>`, `gh:issue:<repo>#<num>`, `gh:star:<full_name>`.

The authenticated [star list](https://docs.github.com/en/rest/activity/starring#list-repositories-starred-by-the-authenticated-user) is requested with `application/vnd.github.star+json`. Bookmarks use the time of the star. When that timestamp is absent, the connector records `first_seen` and retains it across retries. A repository push does not advance that time.
