# Raw Memory Apple Calendar & ICS Connector (`rawmemory-connector-apple-calendar`)

Claims the reserved `calendar.local` namespace with dual-source support:

1. **Standard `.ics` folders** (cross-platform, zero TCC permissions): scans `{data_dir}/inbox/calendar` plus any configured `ics_dirs`.
2. **macOS Apple Calendar & Reminders** (via official `osascript -l JavaScript` with strict non-blocking timeout so it never hangs when Automation permission is not yet granted).

The parser preserves ISO offsets, fractional seconds and ICS time zones. Date-only values follow the calendar's local midnight. A missing end date on an all-day item defaults to the next midnight. Unknown time zones and invalid starts are skipped. The connector imports explicit events and exceptions provided by the source. It does not expand recurrence rules.

For nonrecurring items, the checkpoint retains the first observed start of each UID. Rescheduling updates the original evidence and cancellation expires it. An explicit RECURRENCE-ID identifies a series exception. Keep the checkpoint across upgrades so older identifiers stay stable.
