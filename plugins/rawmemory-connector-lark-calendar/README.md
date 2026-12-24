# Raw Memory Lark Calendar & Tasks Connector (`rawmemory-connector-lark-calendar`)

Standalone v2 `live_state` connector (`calendar.lark`, fail-closed `default_privacy: "local_only"`) powered by the official local `lark-cli`.

## Capabilities

- **Lark Calendar (`lark-cli calendar +agenda --as user`)**:
  - Server-side expanded recurring instances (`instance_view`), exception instances (`is_exception` / `recurring_event_id`), timezones, and inclusive all-day dates.
  - Explicit RSVP (`accepted` / `declined` / `tentative` / `needs_action` / `removed`) and status (`confirmed` / `tentative` / `cancelled`) governance: active events emit `valid_until = t_end + 2h`, while cancelled or declined events expire immediately from `live_state`.
  - PII-free checkpoint reconciliation detects upcoming events cancelled/removed between polls and emits explicit cancellation updates.
- **Lark Tasks (`lark-cli task +get-my-tasks --as user`, optional `+get-related-tasks`)**:
  - Tracks due dates, milestones, tasklists, reschedules, completions, and deletions via deterministic 16-hex `provenance.content_hash`.
  - Completed or cancelled tasks immediately exit active `live_state`.

## Prerequisite

Authenticate the official `lark-cli` user session locally before syncing:

```bash
lark-cli auth login
```
