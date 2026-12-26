"""Wave 4A-2 security, redaction, bounded-I/O, and CI hardening regression tests.

Covers:
  - P1-C1: Shared O(N) `redact_inline_secrets()` + `PluginRuntime.make_event()`
    enforcement & `local_only` auto-demotion across all plugins (PEM/PGP full +
    truncated + escaped + inline, API/OAuth/Bearer/Basic/key=value tokens, Cf
    evasion, zero-ReDoS O(N) performance, cross-plugin end-to-end checks).
  - P1-C2: `things` safe bounded SQLite copy (`O_NOFOLLOW | O_NONBLOCK`, `fstat`
    `S_ISREG`, `samestat`, `SF_DATALESS`, `<= 128 MiB` cap, `try/finally` cleanup).
  - P1-C3: Bounded `_read_regular` enforcement across `things`, `linear`,
    `releases`, `lark-im`, `obsidian`, and `apple-calendar`.
  - P1-C4: `run_cmd_safe()` bounded concurrent stdout/stderr caps + POSIX
    `start_new_session=True` process-group `SIGKILL` (`killpg`) on timeout.
  - P2-C5: `.github/workflows/conformance.yml` `concurrency:` and `timeout-minutes:`.

Strictly synthetic fixtures constructed at runtime; zero static secret literals.
"""

from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_delivery_and_release import load

REPO_ROOT = Path(__file__).resolve().parents[1]


def _plugin(name: str):
    return load(f"w4a_{name.replace('-', '_')}", f"plugins/rawmemory-connector-{name}/scripts/sync.py")


def _syn(*parts: str) -> str:
    """Construct synthetic secret-like strings at runtime so zero static literals exist."""
    return "".join(parts)


class TestInlineSecretRedactionAndMakeEvent(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.sdk = load("w4a_sdk", "sdk/rm_plugin_sdk.py")

    def test_redact_all_token_classes_and_idempotency(self) -> None:
        jwt_tok = _syn("eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36P")
        basic_b64 = base64.b64encode(b"alice:Sup3rSecretPass99").decode("ascii")
        cases = [
            ("anthropic_key", _syn("sk-", "ant-", "api03-", "AbCdEf0123456789GhIjKlMnOpQr")),
            ("openai_key", _syn("sk-", "proj-", "AbCdEf0123456789GhIjKlMnOpQr")),
            ("stripe_key", _syn("sk_", "live_", "0123456789abcdefghijKLMN")),
            ("github_pat", _syn("github_", "pat_", "11ABCDEFG01234567890_abcdefghijklmnop")),
            ("github_token", _syn("ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4")),
            ("gitlab_token", _syn("glpat", "-", "A1b2C3d4E5f6G7h8I9j0K1l2")),
            ("slack_token", _syn("xoxb", "-", "1234567890-1234567890-AbCdEfGh")),
            ("aws_key", _syn("AKIA", "0123456789ABCDEF")),
            ("aws_key", _syn("ASIA", "9876543210FEDCBA")),
            ("google_api_key", _syn("AIza", "SyAbCdEfGhIjKlMnOpQrStUvWxYz012345")),
            ("linear_api_key", _syn("lin_", "api_", "0123456789abcdefghijKLMNOP")),
            ("supabase_key", _syn("sbp_", "0123456789abcdef0123456789abcdef")),
            ("bearer_jwt", jwt_tok),
            ("bearer_auth", _syn("Authorization: ", "Bearer ", "tok_live_9876543210abcdef1234")),
            ("bearer_auth", _syn("Bearer ", "liveToken9876543210abcdef")),
            ("basic_auth", _syn("Authorization: ", "Basic ", basic_b64)),
            ("basic_auth", _syn("https://svcuser:", "S3cretPass9876", "@api.example.invalid/v1")),
            ("secret_assignment", _syn("AWS_SECRET_ACCESS_KEY=", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSynthetic")),
            ("secret_assignment", _syn('client_secret: "', "cs_9876543210abcdef1234", '"')),
            ("password_assignment", _syn("DATABASE_PASSWORD=", "MyP@ssw0rd2026!")),
        ]
        for expected_tag, sample in cases:
            text = f"prefix {sample} suffix"
            redacted, tags = self.sdk.redact_inline_secrets(text)
            self.assertIn(expected_tag, tags, f"expected {expected_tag} for {sample!r}, got {tags}")
            self.assertIn("[REDACTED_SECRET]", redacted)
            self.assertIn("prefix ", redacted)
            self.assertIn(" suffix", redacted)
            # Raw secret payload must not survive
            if "=" in sample and expected_tag in ("secret_assignment", "password_assignment"):
                self.assertNotIn(sample.split("=", 1)[1], redacted)
            elif expected_tag == "basic_auth" and "://" in sample:
                self.assertNotIn("S3cretPass9876", redacted)
            elif expected_tag in ("bearer_auth", "basic_auth", "secret_assignment"):
                self.assertNotIn(sample.split()[-1].strip('"'), redacted)
            else:
                self.assertNotIn(sample, redacted)
            # Strictly idempotent
            redacted_2, tags_2 = self.sdk.redact_inline_secrets(redacted)
            self.assertEqual(redacted_2, redacted)
            self.assertEqual(tags_2, [])

    def test_pem_pgp_full_truncated_escaped_inline_and_cf_evasion(self) -> None:
        pem_h = _syn("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
        pem_e = _syn("-----END ", "RSA ", "PRIVATE ", "KEY-----")
        pgp_h = _syn("-----BEGIN ", "PGP ", "PRIVATE ", "KEY BLOCK-----")
        pgp_e = _syn("-----END ", "PGP ", "PRIVATE ", "KEY BLOCK-----")
        body_a = "MIIEpAIBAAKCAQEASyntheticBodyLineA001+/="
        body_b = "MIIEpAIBAAKCAQEASyntheticBodyLineB002+/="
        body_pgp = "lQOYBFsyntheticPgpKeyMaterial999+/="

        # Full PEM + PGP + escaped JSON PEM + single-line glued PEM + truncated PEM
        combined = (
            f"Safe intro.\n\n"
            f"{pem_h}\n{body_a}\n{body_b}\n{pem_e}\n\n"
            f"Middle safe sentence.\n\n"
            f"{pgp_h}\nVersion: GnuPG v2\n\n{body_pgp}\n=Ab12\n{pgp_e}\n\n"
            f'json_escaped: "{pem_h}\\n{body_a}\\n{pem_e}"\n'
            f"glued: {pem_h}{body_b}{pem_e}\n"
            f"truncated:\n> {pem_h}\n>\n> {body_a}\n> -----END RSA PRI\n>\n> Safe trailing note."
        )
        redacted, tags = self.sdk.redact_inline_secrets(combined)
        self.assertIn("private_key", tags)
        for secret_chunk in (body_a, body_b, body_pgp, "-----END RSA PRI"):
            self.assertNotIn(secret_chunk, redacted)
        self.assertIn("Safe intro.", redacted)
        self.assertIn("Middle safe sentence.", redacted)
        self.assertIn("Safe trailing note.", redacted)

        # Unicode Format (Cf) zero-width evasion inside API key and PEM header while keeping ZWJ emoji
        zwsp_tok = _syn("sk", "\u200b", "-proj-", "AbCdEf0123456789GhIjKlMnOpQr")
        zwsp_pem = _syn("-----BEG", "\u200b", "IN PRIVATE KEY-----\n", body_a)
        emoji = "\U0001f469\u200d\U0001f4bb"
        evasion_text = f"Dev {emoji} leaked {zwsp_tok} and\n{zwsp_pem}\nSafe footer."
        red_cf, cf_tags = self.sdk.redact_inline_secrets(evasion_text)
        self.assertIn("openai_key", cf_tags)
        self.assertIn("private_key", cf_tags)
        self.assertNotIn("AbCdEf0123456789GhIjKlMnOpQr", red_cf)
        self.assertNotIn(body_a, red_cf)
        self.assertIn(emoji, red_cf)
        self.assertIn("Safe footer.", red_cf)

    def test_false_positives_stay_untouched(self) -> None:
        safe = (
            "Release commit 9f8e7d6c5b4a3210fedcba9876543210abcdef12 "
            "uuid 550e8400-e29b-41d4-a716-446655440000 "
            'config {"api_key_env": "LINEAR_API_KEY", "api_key": "your_api_key_here", '
            '"secret_redacted": true, "password": false} '
            "prose: task-12345678901234567890123456 token: internationalization "
            "url: https://github.com/org/repo/issues/42"
        )
        out, tags = self.sdk.redact_inline_secrets(safe)
        self.assertEqual(out, safe)
        self.assertEqual(tags, [])

    def test_pem_and_assignment_redos_linear_time(self) -> None:
        pem_h = _syn("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
        # Adversarial inputs designed to trigger quadratic/exponential backtracking in naive regexes
        adversarial_cases = [
            pem_h + (" \t\n> " * 25000) + "NotBase64!",
            pem_h + ("\n  " + "A" * 64) * 1500 + "\nSafe trailing line.",
            ("password=" * 2000) + ("0" * 40000),
            "Authorization:" + (" " * 40000) + "Bearer " + ("-" * 40000),
            ("api_key=" + "_" * 100 + " ") * 1000,
        ]
        for idx, payload in enumerate(adversarial_cases):
            t0 = time.monotonic()
            self.sdk.redact_inline_secrets(payload)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5, f"Adversarial case {idx} took {elapsed:.3f}s (expected O(N) < 0.5s)")

    def test_make_event_enforces_redaction_and_local_only_demotion_even_under_shareable_override(self) -> None:
        tok_title = _syn("ghp", "_", "TitleSecretToken1234567890ab")
        tok_body = _syn("sk-", "proj-", "BodySecretToken0123456789abcd")
        tok_meta = _syn("AIza", "SyMetaSecretToken0123456789abcdefgh")
        tok_loc = _syn("glpat", "-", "LocatorSecretToken0123456789")

        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"}):
            rt = self.sdk.PluginRuntime("test-shareable", "notes.test", "shareable")
            # Clean event remains shareable
            clean_ev = rt.make_event(
                kind="note",
                t_start=1700000000000,
                source_id="clean:1",
                title="Normal architecture note",
                text="Design decision recorded cleanly.",
            )
            self.assertEqual(clean_ev["privacy"]["tier"], "shareable")
            self.assertEqual(clean_ev["privacy"]["pii_tags"], [])

            # Secret in any field triggers redaction + local_only demotion + secret_redacted tag
            dirty_ev = rt.make_event(
                kind="note",
                t_start=1700000000000,
                source_id="dirty:1",
                title=f"Deploy note {tok_title}",
                text=f"Used {tok_body} in staging",
                extra_content={"summary": f"Key {tok_meta}", "snippet": f"Snippet {tok_body}"},
                context={"nested": {"tokens": [tok_meta]}},
                anchors=[f"token:{tok_title}"],
                locator=f"https://example.invalid/item?t={tok_loc}",
                privacy_tier="shareable",
            )
            dumped = json.dumps(dirty_ev, ensure_ascii=False)
            for raw_secret in (tok_title, tok_body, tok_meta, tok_loc):
                self.assertNotIn(raw_secret, dumped)
            self.assertIn("[REDACTED_SECRET]", dirty_ev["content"]["title"])
            self.assertIn("[REDACTED_SECRET]", dirty_ev["content"]["text"])
            self.assertIn("[REDACTED_SECRET]", dirty_ev["content"]["summary"])
            self.assertIn("[REDACTED_SECRET]", dirty_ev["context"]["nested"]["tokens"][0])
            self.assertEqual(dirty_ev["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", dirty_ev["privacy"]["pii_tags"])

    def test_cross_plugin_secret_redaction_and_demotion_across_high_risk_plugins(self) -> None:
        tok_openai = _syn("sk-", "proj-", "PluginTestSecret0123456789abcd")
        tok_slack = _syn("xoxb", "-", "9999999999-8888888888-SecretTokenX")
        tok_stripe = _syn("sk_", "live_", "PluginStripeSecret0123456789")
        tok_gh = _syn("ghp", "_", "PluginGithubSecret0123456789")
        pem_block = _syn("-----BEGIN ", "OPENSSH ", "PRIVATE ", "KEY-----\nb3BlbnNzaC1rZXktdjESynthetic999==\n-----END ", "OPENSSH ", "PRIVATE ", "KEY-----")

        with mock.patch.dict(os.environ, {"RAW_MEMORY_PLUGIN_PRIVACY": "shareable"}):
            # 1. things (DEFAULT_PRIVACY = "shareable")
            things = _plugin("things")
            rt_t = things.PluginRuntime(things.PLUGIN_ID, things.SOURCE_NS, things.DEFAULT_PRIVACY)
            ev_t = things.build_task_event(
                rt_t,
                {"id": "t1", "name": "Rotate prod key", "notes": f"Old key: {tok_openai}", "status": "open"},
                now_override=1700000000000,
            )
            assert ev_t is not None
            self.assertNotIn(tok_openai, json.dumps(ev_t))
            self.assertEqual(ev_t["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", ev_t["privacy"]["pii_tags"])

            # 2. obsidian (DEFAULT_PRIVACY = "shareable")
            obs = _plugin("obsidian")
            vault = self.root / "vault"
            vault.mkdir()
            note = vault / "creds.md"
            note.write_text(f"# Ops\n\nOPENAI_API_KEY={tok_openai}\n\n{pem_block}\n", encoding="utf-8")
            rt_o = obs.PluginRuntime(obs.PLUGIN_ID, obs.SOURCE_NS, obs.DEFAULT_PRIVACY)
            ev_o = obs.build_note_event(rt_o, note.stat().st_mtime, "vault", vault, "creds.md")
            assert ev_o is not None
            dumped_o = json.dumps(ev_o)
            self.assertNotIn(tok_openai, dumped_o)
            self.assertNotIn("b3BlbnNzaC1rZXktdjESynthetic999==", dumped_o)
            self.assertEqual(ev_o["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", ev_o["privacy"]["pii_tags"])

            # 3. lark-im
            lark_im = _plugin("lark-im")
            rt_im = lark_im.PluginRuntime(lark_im.PLUGIN_ID, lark_im.SOURCE_NS, lark_im.DEFAULT_PRIVACY)
            evs_im = lark_im.build_chat_events(
                rt_im,
                chat_id="oc_sec_1",
                chat_name="Ops",
                chat_type="group",
                messages=[
                    {
                        "message_id": "om_sec_1",
                        "msg_type": "text",
                        "create_time": "1700000000000",
                        "sender": {"name": "Alice", "sender_id": "ou_alice_1", "sender_type": "user"},
                        "body": {"content": json.dumps({"text": f"Posted bot token {tok_slack} by mistake"})},
                    }
                ],
            )
            self.assertEqual(len(evs_im), 1)
            self.assertNotIn(tok_slack, json.dumps(evs_im[0]))
            self.assertEqual(evs_im[0]["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", evs_im[0]["privacy"]["pii_tags"])

            # 4. mail
            mail = _plugin("mail")
            rt_m = mail.PluginRuntime(mail.PLUGIN_ID, mail.SOURCE_NS, mail.DEFAULT_PRIVACY)
            evs_m = mail.build_threaded_mail_events(
                rt_m,
                [
                    {
                        "source_id": "mail:sec:1",
                        "subject": "Billing key",
                        "sender": "ops@example.invalid",
                        "recipients": ["me@example.invalid"],
                        "t_start": 1700000000000,
                        "body": f"Use Stripe key {tok_stripe} to test.",
                    }
                ],
            )
            self.assertEqual(len(evs_m), 1)
            self.assertNotIn(tok_stripe, json.dumps(evs_m[0]))
            self.assertEqual(evs_m[0]["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", evs_m[0]["privacy"]["pii_tags"])

            # 5. github (DEFAULT_PRIVACY = "shareable")
            gh = _plugin("github")
            rt_g = gh.PluginRuntime(gh.PLUGIN_ID, gh.SOURCE_NS, gh.DEFAULT_PRIVACY)
            evs_g = gh.build_issue_events(
                rt_g,
                [
                    {
                        "repository": "acme/app",
                        "number": 99,
                        "title": "CI leak",
                        "state": "open",
                        "body": f"Accidental token {tok_gh} in logs",
                        "updated_at": "2026-12-20T00:00:00Z",
                    }
                ],
                now_override=1700000000000,
            )
            self.assertEqual(len(evs_g), 1)
            self.assertNotIn(tok_gh, json.dumps(evs_g[0]))
            self.assertEqual(evs_g[0]["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", evs_g[0]["privacy"]["pii_tags"])

            # 6. apple-calendar (DEFAULT_PRIVACY = "shareable")
            cal = _plugin("apple-calendar")
            rt_c = cal.PluginRuntime(cal.PLUGIN_ID, cal.SOURCE_NS, cal.DEFAULT_PRIVACY)
            ev_c = cal.build_cal_event(
                rt_c,
                {
                    "UID": "cal-sec-1",
                    "SUMMARY": "Key handoff",
                    "DESCRIPTION": _syn("API_SECRET=", "ProdSecretValue0123456789"),
                    "DTSTART": "20261226T100000Z",
                    "DTEND": "20261226T110000Z",
                },
                now_override=1700000000000,
            )
            assert ev_c is not None
            self.assertNotIn("ProdSecretValue0123456789", json.dumps(ev_c))
            self.assertEqual(ev_c["privacy"]["tier"], "local_only")
            self.assertIn("secret_redacted", ev_c["privacy"]["pii_tags"])


class TestThingsBoundedSqliteCopy(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)
        self.things = _plugin("things")

    def _make_valid_things_db(self, db_path: Path) -> None:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("CREATE TABLE TMArea (uuid TEXT PRIMARY KEY, title TEXT)")
            conn.execute(
                "CREATE TABLE TMTask ("
                "uuid TEXT PRIMARY KEY, type INTEGER, trashed INTEGER, status INTEGER, "
                "title TEXT, notes TEXT, creationDate REAL, stopDate REAL, project TEXT, area TEXT)"
            )
            conn.execute(
                "INSERT INTO TMTask VALUES ('u1', 0, 0, 0, 'Ship wave 4A', 'Bounded SQLite check', 1700000000, NULL, NULL, NULL)"
            )
            conn.commit()
        finally:
            conn.close()

    def test_valid_db_copies_cleanly_and_cleans_temp_dir(self) -> None:
        db = self.root / "main.sqlite"
        self._make_valid_things_db(db)
        created_dirs = []
        orig_mkdtemp = tempfile.mkdtemp

        def track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        with mock.patch.object(self.things.tempfile, "mkdtemp", side_effect=track_mkdtemp):
            items, err = self.things.query_things_sqlite(db, include_completed=True, max_tasks=10)
        self.assertIsNone(err)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["name"], "Ship wave 4A")
        self.assertTrue(created_dirs)
        self.assertFalse(created_dirs[0].exists())

    def test_refuses_symlink_fifo_dataless_oversized_and_samestat_mismatch(self) -> None:
        real_db = self.root / "real.sqlite"
        self._make_valid_things_db(real_db)

        # 1. Symlinked db_path refused
        link_db = self.root / "link.sqlite"
        link_db.symlink_to(real_db)
        items, err = self.things.query_things_sqlite(link_db, True, 10)
        self.assertEqual(items, [])
        self.assertEqual(err, "sqlite_read_error(OSError)")

        # 2. FIFO db_path and FIFO WAL refused immediately without blocking
        if hasattr(os, "mkfifo"):
            fifo_db = self.root / "fifo.sqlite"
            os.mkfifo(fifo_db)
            t0 = time.monotonic()
            items, err = self.things.query_things_sqlite(fifo_db, True, 10)
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertEqual(items, [])
            self.assertEqual(err, "sqlite_read_error(OSError)")

            wal_fifo = Path(f"{real_db}-wal")
            os.mkfifo(wal_fifo)
            try:
                t0 = time.monotonic()
                items, err = self.things.query_things_sqlite(real_db, True, 10)
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertEqual(items, [])
                self.assertEqual(err, "sqlite_read_error(OSError)")
            finally:
                wal_fifo.unlink()

        # 3. Cloud-evicted SF_DATALESS DB refused
        orig_lstat = Path.lstat

        def fake_dataless_lstat(path_self: Path):
            st = orig_lstat(path_self)
            if path_self == real_db:
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino,
                    st_size=st.st_size,
                    st_mtime_ns=st.st_mtime_ns,
                    st_ctime_ns=st.st_ctime_ns,
                    st_flags=0x40000000,
                    st_blocks=st.st_blocks,
                )
            return st

        with mock.patch.object(Path, "lstat", fake_dataless_lstat):
            items, err = self.things.query_things_sqlite(real_db, True, 10)
        self.assertEqual(items, [])
        self.assertEqual(err, "sqlite_read_error(OSError)")

        # 4. Oversized DB and oversized WAL refused (cap enforced dynamically)
        with mock.patch.object(self.things, "MAX_SQLITE_COMPONENT_BYTES", 64):
            items, err = self.things.query_things_sqlite(real_db, True, 10)
        self.assertEqual(items, [])
        self.assertEqual(err, "sqlite_read_error(OSError)")

        db_size = real_db.stat().st_size
        wal_path = Path(f"{real_db}-wal")
        wal_path.write_bytes(b"W" * (db_size + 512))
        try:
            with mock.patch.object(self.things, "MAX_SQLITE_COMPONENT_BYTES", db_size + 64):
                items, err = self.things.query_things_sqlite(real_db, True, 10)
            self.assertEqual(items, [])
            self.assertEqual(err, "sqlite_read_error(OSError)")
        finally:
            wal_path.unlink()

        # 5. samestat mismatch between lstat and fstat refused + cleans up temp dir
        created_dirs = []
        orig_mkdtemp = tempfile.mkdtemp

        def track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        orig_samestat = os.path.samestat
        real_db_ino = real_db.stat().st_ino

        def fail_db_samestat(s1, s2):
            if s1.st_ino == real_db_ino or s2.st_ino == real_db_ino:
                return False
            return orig_samestat(s1, s2)

        with mock.patch.object(self.things.tempfile, "mkdtemp", side_effect=track_mkdtemp), \
                mock.patch.object(self.things.os.path, "samestat", side_effect=fail_db_samestat):
            items, err = self.things.query_things_sqlite(real_db, True, 10)
        self.assertEqual(items, [])
        self.assertEqual(err, "sqlite_read_error(OSError)")
        self.assertTrue(created_dirs)
        self.assertFalse(created_dirs[0].exists())


class TestSixPluginsBoundedReadRegular(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "RAW_MEMORY_DATA_DIR": str(self.root / "data"),
                "RAW_MEMORY_PLUGIN_CONFIG": str(self.root / "config.json"),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(self.root / "state"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)

    def test_things_inbox_bounds_and_rejects_oversized_json(self) -> None:
        things = _plugin("things")
        inbox = self.root / "data" / "inbox" / "things"
        inbox.mkdir(parents=True)
        (inbox / "big.json").write_text(json.dumps([{"id": "1", "name": "x" * 200}]), encoding="utf-8")
        (self.root / "config.json").write_text(json.dumps({"use_jxa": False}), encoding="utf-8")
        buf = io.StringIO()
        with mock.patch.object(things, "MAX_INBOX_JSON_BYTES", 64), \
                mock.patch.object(things.PluginRuntime, "post_events", return_value={"submitted": 0, "created": 0, "updated": 0, "existing": 0, "deleted_skipped": 0, "batches": 0}), \
                redirect_stdout(buf):
            rc = things.main()
        self.assertEqual(rc, 0)
        summary = json.loads(buf.getvalue().strip())
        self.assertEqual(summary["status"], "degraded")
        self.assertIn("things_json_invalid", summary["notes"])

    def test_linear_export_dirs_bounds_and_refuses_oversized_and_symlink(self) -> None:
        linear = _plugin("linear")
        exp = self.root / "linear_export"
        exp.mkdir()
        outside = self.root / "outside.json"
        outside.write_text(json.dumps([{"id": "OUT-1", "title": "Leaked"}]), encoding="utf-8")
        (exp / "link.json").symlink_to(outside)
        (exp / "big.json").write_text(json.dumps([{"id": "BIG-1", "title": "A" * 200}]), encoding="utf-8")
        (exp / "ok.json").write_text(json.dumps([{"id": "OK-1", "title": "Good"}]), encoding="utf-8")

        with mock.patch.object(linear, "MAX_EXPORT_JSON_BYTES", 100):
            issues, projects, notes = linear._load_export_dirs([exp])
        self.assertEqual([i["id"] for i in issues], ["OK-1"])
        self.assertEqual(projects, [])
        self.assertIn("export_invalid_json", notes)

    def test_releases_local_manifests_bounds_and_refuses_oversized_and_symlink(self) -> None:
        rel = _plugin("releases")
        mdir = self.root / "manifests"
        mdir.mkdir()
        outside = self.root / "outside.json"
        outside.write_text(json.dumps({"version": "9.9.9"}), encoding="utf-8")
        (mdir / "link.json").symlink_to(outside)
        (mdir / "big.json").write_text(json.dumps({"version": "1.0.0", "notes": "B" * 200}), encoding="utf-8")
        (mdir / "ok.json").write_text(json.dumps({"version": "1.2.3"}), encoding="utf-8")

        with mock.patch.object(rel, "MAX_LOCAL_MANIFEST_BYTES", 100):
            _, _, _, manifests, notes = rel._load_local_manifests([mdir])
        self.assertEqual([m["version"] for m in manifests], ["1.2.3"])
        self.assertIn("manifest_invalid_json", notes)

    def test_lark_im_project_map_refuses_symlink_fifo_and_oversized(self) -> None:
        lark_im = _plugin("lark-im")
        allow_dir = self.root / "data" / "inbox" / "chat"
        allow_dir.mkdir(parents=True)
        allow_path = allow_dir / "chat_allowlist.json"

        # Symlink refused
        target = self.root / "target.json"
        target.write_text(json.dumps({"project_map": {"oc_1": "alpha"}}), encoding="utf-8")
        allow_path.symlink_to(target)
        self.assertEqual(lark_im._load_project_map(self.root / "data"), {})
        allow_path.unlink()

        # FIFO refused without blocking
        if hasattr(os, "mkfifo"):
            os.mkfifo(allow_path)
            t0 = time.monotonic()
            self.assertEqual(lark_im._load_project_map(self.root / "data"), {})
            self.assertLess(time.monotonic() - t0, 1.0)
            allow_path.unlink()

        # Oversized refused
        allow_path.write_text(json.dumps({"project_map": {"oc_1": "a" * 200}}), encoding="utf-8")
        with mock.patch.object(lark_im, "MAX_ALLOWLIST_BYTES", 64):
            self.assertEqual(lark_im._load_project_map(self.root / "data"), {})
        # Within cap loads cleanly
        self.assertEqual(lark_im._load_project_map(self.root / "data"), {"oc_1": "a" * 200})

    def test_obsidian_discover_vaults_refuses_symlink_fifo_and_oversized_config(self) -> None:
        obs = _plugin("obsidian")
        cfg_dir = self.root / ".config" / "obsidian"
        cfg_dir.mkdir(parents=True)
        cfg_file = cfg_dir / "obsidian.json"
        vault = self.root / "secret_vault"
        vault.mkdir()

        # Symlinked obsidian.json refused
        outside = self.root / "outside_obs.json"
        outside.write_text(json.dumps({"vaults": {"a": {"path": str(vault)}}}), encoding="utf-8")
        cfg_file.symlink_to(outside)
        self.assertEqual(obs.discover_vaults([]), [])
        cfg_file.unlink()

        # FIFO refused without blocking
        if hasattr(os, "mkfifo"):
            os.mkfifo(cfg_file)
            t0 = time.monotonic()
            self.assertEqual(obs.discover_vaults([]), [])
            self.assertLess(time.monotonic() - t0, 1.0)
            cfg_file.unlink()

        # Oversized obsidian.json refused
        cfg_file.write_text(
            json.dumps({"vaults": {"a": {"path": str(vault)}}, "pad": "x" * 200}),
            encoding="utf-8-sig",
        )
        with mock.patch.object(obs, "MAX_OBSIDIAN_CONFIG_BYTES", 64):
            self.assertEqual(obs.discover_vaults([]), [])
        # Normal size loads cleanly
        self.assertEqual(obs.discover_vaults([]), [("secret_vault", vault)])

    def test_apple_calendar_parse_ics_uses_bounded_read_regular(self) -> None:
        cal = _plugin("apple-calendar")
        ics_body = (
            "BEGIN:VCALENDAR\r\n"
            "BEGIN:VEVENT\r\n"
            "UID:ics-test-1\r\n"
            "SUMMARY:Design review\r\n"
            "DTSTART:20261226T100000Z\r\n"
            "DTEND:20261226T110000Z\r\n"
            "END:VEVENT\r\n"
            "END:VCALENDAR\r\n"
        )
        real_ics = self.root / "cal.ics"
        real_ics.write_text(ics_body, encoding="utf-8")
        self.assertEqual(len(cal.parse_ics_file(real_ics)), 1)

        # Symlink refused
        link_ics = self.root / "link.ics"
        link_ics.symlink_to(real_ics)
        self.assertEqual(cal.parse_ics_file(link_ics), [])

        # Oversized refused
        with mock.patch.object(cal, "MAX_ICS_BYTES", 32):
            self.assertEqual(cal.parse_ics_file(real_ics), [])

        # FIFO refused without blocking
        if hasattr(os, "mkfifo"):
            fifo_ics = self.root / "fifo.ics"
            os.mkfifo(fifo_ics)
            t0 = time.monotonic()
            self.assertEqual(cal.parse_ics_file(fifo_ics), [])
            self.assertLess(time.monotonic() - t0, 1.0)


class TestRunCmdSafeAndCiHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.sdk = load("w4a_sdk_cmd", "sdk/rm_plugin_sdk.py")

    def test_run_cmd_safe_caps_stdout_and_stderr_without_oom_or_deadlock(self) -> None:
        # 512 KiB stdout capped at 4096 bytes
        rc, out, err = self.sdk.run_cmd_safe(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * (512 * 1024))"],
            timeout_s=5.0,
            max_stdout_bytes=4096,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.encode("utf-8")), 4096)
        self.assertEqual(err, "")

        # 256 KiB stderr capped at 1024 bytes while valid JSON stdout stays intact
        script = (
            "import sys; "
            "sys.stderr.buffer.write(b'E' * (256 * 1024)); sys.stderr.buffer.flush(); "
            "sys.stdout.write('{\"ok\": true}')"
        )
        rc, out, err = self.sdk.run_cmd_safe(
            [sys.executable, "-c", script],
            timeout_s=5.0,
            max_stdout_bytes=4096,
            max_stderr_bytes=1024,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {"ok": True})
        self.assertEqual(len(err.encode("utf-8")), 1024)

        # Large stdin (> 128 KiB) + simultaneous stdout/stderr does not deadlock
        big_in = "x" * (160 * 1024)
        echo_script = (
            "import sys; data = sys.stdin.read(); "
            "sys.stderr.write('W' * 8192); sys.stderr.flush(); "
            "sys.stdout.write(str(len(data)))"
        )
        rc, out, err = self.sdk.run_cmd_safe(
            [sys.executable, "-c", echo_script],
            timeout_s=5.0,
            stdin_text=big_in,
            max_stderr_bytes=512,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, str(len(big_in)))
        self.assertEqual(len(err.encode("utf-8")), 512)

    @unittest.skipUnless(os.name == "posix", "POSIX process group killpg test")
    def test_run_cmd_safe_timeout_kills_entire_process_group_including_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "grandchild.pid"
            spawner = (
                "import subprocess, sys, time; "
                f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
                "time.sleep(30)"
            )
            t0 = time.monotonic()
            rc, out, err = self.sdk.run_cmd_safe([sys.executable, "-c", spawner], timeout_s=0.5)
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 124)
            self.assertEqual(out, "")
            self.assertIn("timed out", err)
            self.assertLess(elapsed, 3.0)

            self.assertTrue(pid_file.is_file(), "grandchild pid file should have been written before timeout")
            gpid = int(pid_file.read_text(encoding="utf-8").strip())
            # Give the kernel a brief moment to reap SIGKILL'd grandchild
            alive = True
            for _ in range(20):
                try:
                    os.kill(gpid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"Grandchild PID {gpid} survived timeout (process group killpg failed)")

    @unittest.skipUnless(os.name == "posix", "POSIX process group orphan pipe test")
    def test_run_cmd_safe_kills_grandchild_holding_stdout_after_parent_exits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "holder.pid"
            spawner = (
                "import subprocess, sys; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
                "sys.stdout.write('parent-done'); sys.stdout.flush()"
            )
            t0 = time.monotonic()
            rc, _, err = self.sdk.run_cmd_safe([sys.executable, "-c", spawner], timeout_s=0.5)
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 124)
            self.assertIn("timed out", err)
            self.assertLess(elapsed, 3.0)

            gpid = int(pid_file.read_text(encoding="utf-8").strip())
            alive = True
            for _ in range(20):
                try:
                    os.kill(gpid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"Orphan pipe-holding grandchild PID {gpid} survived")

    def test_conformance_workflow_has_concurrency_and_timeout_minutes(self) -> None:
        wf = (REPO_ROOT / ".github" / "workflows" / "conformance.yml").read_text(encoding="utf-8")
        self.assertIn("concurrency:", wf)
        self.assertIn("cancel-in-progress:", wf)
        self.assertIn("pull_request", wf)
        self.assertIn("timeout-minutes: 20", wf)

    def test_all_14_plugins_have_byte_identical_vendored_sdk(self) -> None:
        canonical = (REPO_ROOT / "sdk" / "rm_plugin_sdk.py").read_bytes()
        plugins = sorted(p for p in (REPO_ROOT / "plugins").iterdir() if p.is_dir() and (p / "manifest.json").is_file())
        self.assertEqual(len(plugins), 14)
        for pdir in plugins:
            self.assertEqual(
                (pdir / "scripts" / "rm_plugin_sdk.py").read_bytes(),
                canonical,
                f"SDK drifted in {pdir.name}",
            )


if __name__ == "__main__":
    unittest.main()
