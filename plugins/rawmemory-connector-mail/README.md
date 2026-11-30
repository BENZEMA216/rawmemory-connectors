# Raw Memory Local Mail Connector (`rawmemory-connector-mail`)

Strict fail-closed (`default_privacy: "local_only"`) mail connector claiming the reserved `email.local` slot.

- **Zero TCC by default**: Scans `{data_dir}/inbox/mail` + configured `mail_dirs` for standard `.eml` and `.mbox` exports.
- **Header sanitization**: Strips `DKIM-Signature`, `Authentication-Results`, `Received`, `ARC-*`, and `Return-Path` headers before storage.
- **Opt-in Apple Mail**: Can optionally scan `.emlx` files under `~/Library/Mail` when `read_apple_mail_emlx: true` and macOS Full Disk Access is granted.
