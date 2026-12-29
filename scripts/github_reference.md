# GitHub read-only inventory

Use the script from this repository with the Python environment containing Raw Memory's host permission checks. It is a local owner command, outside the connector package. Normal sync never invokes it. Use an existing, enabled GitHub connector and its signed-in GitHub CLI. The script strips inherited token overrides and checks account identity before and after enumeration. It does not sign in, change settings, read Hub events, change checkpoints, or request repository history.

Choose a closed interval of up to 90 days in Unix milliseconds. Use an empty private directory outside the Hub for the new file. The output contains fingerprints and times. Keep it local, and delete it after review.

```sh
"$HOST_PYTHON" -IB scripts/github_reference.py --mode all \
  --data-dir "$HUB" --since-ms "$START_MS" --through-ms "$END_MS" \
  --output "$PRIVATE_DIR/reference.json"
```

Inspect the JSON summary first. A partial inventory is still useful. Run the independent owner check against the same source, connector and times.

```sh
raw-collectors --data-dir "$HUB" integrity --source dev.github \
  --connector rawmemory-connector-github --since-ms "$START_MS" \
  --through-ms "$END_MS" --reference "$PRIVATE_DIR/reference.json"
```

- The default mode `personal` enumerates the selected authored PRs, reviewed PRs, authored issues, and personal commits. It checks the [GitHub Search API](https://docs.github.com/en/rest/search/search) twice per feed, using the last update time for issues and PRs and committer time for commits. Each search page has at most 100 results. Incomplete or over-1,000-result queries are divided at adjacent UTC seconds and rechecked, subject to per-pass page budgets and the native rate limit. A single overloaded second stays partial. Search visibility, indexing lag, access and default-branch limits still apply. A paired result proves only what these queries returned.
- `auxiliary` checks enabled stars, workflows and releases with the same bounded recent selections used by the connector. Discovery can use current personal activity to select active repositories when the user has no explicit list. The script never extends an explicit selection. Dynamic selection and a full capped response stay partial. `first` and `second` count usable in-window items from each bounded observation. `read_first` and `read_second` count the fetched rows before the time filter.
- `all` combines both. An optional all-author repository history remains explicitly unverified. Reading workflows never enables commit history.
- `stable` counts identities with matching evidence across both passes, including policy-expired identities. `unique` deduplicates the overlap between authored and reviewed PRs. `beyond_sync_limit` compares upstream results with one normal sync batch. It does not count missing records. For partial output, `total` in the file counts only the independent list, and other stored identities may belong to unverified feeds.
- Exit 0 indicates a nonempty, reconciled visible query snapshot. Exit 1 writes a partial reference and reports limitations. Exit 2 blocks the export. A changed scope, disabled source, pause, account mismatch or unsafe target cannot produce a new file. Never use any result as an account-wide history guarantee.

## Targeted recovery of personal commits

Use the host Python environment for scripts/github_personal_recovery.py. Keep the prepared plan in memory. Call prepare(root, start, end, reference=path) with an existing authorized Hub, a closed window of at most 30 days, and the independent local reference. Without a reference the function requires both enumerations to be exhaustive and identical. A partial reference admits only items whose identity and expected content match both independent passes. Inspect plan.summary() and its limitations. Only a reviewed plan and its matching confirmation digest may be passed to apply(plan, hub, confirm=digest).

An isolated rehearsal can select a target_root with the same scope. A plan cannot move between accounts, scopes, or target stores. The importer rechecks the account, enforces device-only delivery, skips current and historic identifiers, respects withdrawals, and leaves original connector configuration and progress alone. It never calls a repository history endpoint. Transactions are limited to 16 records. If interrupted, generate another preview. Successfully committed records will stay out of the new plan. Do not publish plan objects, the source inventory, credentials or source text.

The regular connector establishes its incremental cursor after successful delivery for the current account. A saturated personal query alternates a fresh sample with bounded recovery of the acknowledged interval. Same-second saturation remains visible as pending. This mechanism makes no claim about older history or records indexed late by the provider.
