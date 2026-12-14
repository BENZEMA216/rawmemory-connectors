# Raw Memory Apple Calendar & ICS Connector (`rawmemory-connector-apple-calendar`)

Claims the reserved `calendar.local` namespace with dual-source support:

1. **Standard `.ics` folders** (cross-platform, zero TCC permissions): scans `{data_dir}/inbox/calendar` plus any configured `ics_dirs`.
2. **macOS Apple Calendar & Reminders** (via official `osascript -l JavaScript` with strict non-blocking timeout so it never hangs when Automation permission is not yet granted).

The parser preserves ISO offsets, fractional seconds and ICS time zones. Date-only values follow the calendar's local midnight. A missing end date on an all-day item defaults to the next midnight. Unknown time zones and invalid starts are skipped.

Daily, weekly, monthly and yearly series expand inside the configured window, including series that started earlier. Supported fields include INTERVAL, COUNT, UNTIL, WKST, simple BYDAY weekday lists, BYMONTHDAY, BYMONTH and EXDATE. Calendar.app supplies dates in the Mac's local time for repetition. Explicit exceptions take precedence over generated occurrences of the same revision. Unsupported rules (such as ordinal weekdays and BYSETPOS) report a degraded sync and retain only an explicit in-window start. Explicit nonrecurring ICS imports remain independent of the window.

For nonrecurring items, the checkpoint retains the first observed start of each UID. Rescheduling updates the original evidence and cancellation expires it. An explicit RECURRENCE-ID identifies a series exception. Keep the checkpoint across upgrades so older identifiers stay stable.

### Updates and completion

The connector compares `SEQUENCE` and `DTSTAMP` across imported files, then keeps a single revision for each observed occurrence. [RFC 5546 section 3.2.5](https://www.rfc-editor.org/rfc/rfc5546#section-3.2.5) permits a cancellation without a title or start date. The connector uses known occurrences of that UID for a series cancellation. It keeps the original occurrence time for an exception. A later revision can reopen a cancelled date. Alarm descriptions stay out of meeting notes.

Reminders are opt-in. The local checkpoint holds open reminder IDs and deadlines after Hub acknowledgement. A subsequent poll checks completion only for those known IDs, sent through standard input to the local macOS script. A missing item, timeout or incomplete scan never counts as completion. Incomplete polls report `degraded` and retain the last successful sync time. Repeated syncs do not scan completed history.
