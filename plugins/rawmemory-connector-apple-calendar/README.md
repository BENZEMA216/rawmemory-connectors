# Raw Memory Apple Calendar & ICS Connector (`rawmemory-connector-apple-calendar`)

Claims the reserved `calendar.local` namespace with dual-source support:

1. **Standard `.ics` folders** (cross-platform, zero TCC permissions): scans `{data_dir}/inbox/calendar` plus any configured `ics_dirs`.
2. **macOS Apple Calendar & Reminders** (via official `osascript -l JavaScript` with strict non-blocking timeout so it never hangs when Automation permission is not yet granted).
