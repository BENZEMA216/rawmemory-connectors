# Raw Memory Apple Calendar & ICS Connector (`rawmemory-connector-apple-calendar`)

Claims the reserved `calendar.local` namespace with dual-source support:

1. **Standard `.ics` folders** (cross-platform, zero TCC permissions): scans `{data_dir}/inbox/calendar` plus any configured `ics_dirs`.
2. **macOS Apple Calendar & Reminders**:
   - **Zero-prompt EventKit fast path**: checks `EKEventStore.authorizationStatusForEntityType` first; when Full Access (`3`) is already granted, reads calendars or reminders natively via EventKit in ~200ms without launching Calendar/Reminders or triggering TCC dialogs.
   - **Optimized JXA fallback**: when EventKit is not yet Full Access, falls back to `osascript -l JavaScript` using bulk Apple Event property reads, holiday-calendar pre-filtering (`skip_holiday_calendars: true` by default), and a bounded 25s timeout.

The parser preserves ISO offsets, fractional seconds, ICS time zones, and macOS Calendar's 12-hour locale `UNTIL` strings (such as `20240604T40000 AMZ`). Date-only values follow the calendar's local midnight. A missing end date on an all-day item defaults to the next midnight. Unknown time zones and invalid starts are skipped.

Daily, weekly, monthly and yearly series expand inside the configured window, including series that started earlier. Supported RFC 5545 fields include `INTERVAL`, `COUNT`, `UNTIL`, `WKST`, plain and ordinal `BYDAY` (such as `2MO`, `-1FR`, `4TH`), `BYMONTHDAY`, `BYMONTH`, `BYSETPOS`, and `EXDATE`. Calendar.app supplies dates in the Mac's local time for repetition. Explicit `RECURRENCE-ID` exceptions take precedence over generated occurrences of the same revision. Unsupported or invalid rules report a degraded sync and retain only an explicit in-window start.

For nonrecurring items, the checkpoint retains the first observed start of each UID. Rescheduling updates the original evidence in place (`content_hash` v2 contract), active events carry `valid_until = t_end + 2h`, and cancelled or declined invitations expire immediately from `live_state`. Public holiday calendars are skipped by default (or downranked to `signal_hint: "low"` without polluting `project` when explicitly enabled).

### Reminders & Updates

The connector compares `SEQUENCE` and `DTSTAMP` across imported files, then keeps a single revision for each observed occurrence. [RFC 5546 section 3.2.5](https://www.rfc-editor.org/rfc/rfc5546#section-3.2.5) permits a cancellation without a title or start date. The connector uses known occurrences of that UID for a series cancellation. It keeps the original occurrence time for an exception. A later revision can reopen a cancelled date. Alarm descriptions stay out of meeting notes.

Reminders are opt-in (`include_reminders: true`). The local checkpoint holds open reminder IDs and deadlines after Hub acknowledgement. Subsequent polls track due-date reschedules, completions (`status: "completed"`), and confirmed deletions (`status: "cancelled"`, strictly when the scan is complete and the item no longer exists) so closed reminders exit `live_state` immediately. Incomplete polls report `degraded` and retain the last successful sync time.
