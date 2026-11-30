#!/usr/bin/env python3
"""Conformance Verifier, SDK Sync & `.rmplugin` Packager for `rawmemory-connectors`.

Works BOTH:
  - Standalone in GitHub Actions CI (pure Python 3.9+ stdlib, zero external deps)
  - Alongside Raw Memory Core (`raw-memory-eval plugin verify`) when installed locally

Usage:
  python3 scripts/verify_and_pack.py sync-sdk
  python3 scripts/verify_and_pack.py verify [--plugin <id>]
  python3 scripts/verify_and_pack.py pack [--version 0.1.0] [--repo https://github.com/BENZEMA216/rawmemory-connectors]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SDK_SOURCE = REPO_ROOT / "sdk" / "rm_plugin_sdk.py"
PLUGINS_DIR = REPO_ROOT / "plugins"
DIST_DIR = REPO_ROOT / "dist"

ACTIVE_CORE_NAMESPACES = frozenset({"browser", "clipboard", "window", "ai_chat", "voice", "vault", "notes.manual"})
ALLOWED_ICONS = frozenset({"chat", "mail", "calendar", "doc", "globe", "tasks", "code", "plug"})
ALLOWED_PRIVACY = frozenset({"local_only", "redacted", "shareable"})
SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
)
PERSONAL_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|C:\\\\Users\\\\[A-Za-z0-9._-]+\\\\)")
TEXT_SUFFIXES = frozenset({".py", ".sh", ".json", ".md", ".txt", ".yml", ".yaml", ".ics", ".eml"})
SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "dist"})


class _StandaloneSandboxServer:
    """Pure-stdlib ephemeral sandbox matching Raw Memory Core's `/api/v2/events/batch` contract."""

    def __init__(self) -> None:
        self.seen_keys: set = set()
        self.events: List[Dict[str, Any]] = []
        self.batch_results: List[Dict[str, int]] = []
        self.validation_errors: List[str] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/v2/health"):
                    self._send(200, {"status": "ok", "service": "standalone-conformance-sandbox"})
                else:
                    self._send(404, {"detail": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                if not self.path.startswith("/api/v2/events/batch"):
                    self._send(404, {"detail": "unsupported endpoint"})
                    return
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(length, 16 * 1024 * 1024))
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    evs = payload.get("events")
                    if not isinstance(evs, list):
                        raise ValueError("Payload must include 'events' list")
                    created = 0
                    existing = 0
                    for idx, ev in enumerate(evs):
                        _validate_raw_event_dict(ev, idx)
                        prov = ev["provenance"]
                        key = (str(prov["connector"]), str(prov["source_id"]))
                        with parent._lock:
                            parent.events.append(ev)
                            if key in parent.seen_keys:
                                existing += 1
                            else:
                                parent.seen_keys.add(key)
                                created += 1
                except Exception as exc:
                    with parent._lock:
                        parent.validation_errors.append(str(exc))
                    self._send(422, {"detail": str(exc)})
                    return

                res = {"created": created, "existing": existing, "deleted_skipped": 0, "links_created": 0}
                with parent._lock:
                    parent.batch_results.append(res)
                self._send(201, res)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _validate_raw_event_dict(ev: Any, idx: int) -> None:
    if not isinstance(ev, dict):
        raise ValueError(f"event[{idx}] must be an object")
    source = str(ev.get("source") or "")
    parts = source.split(".")
    if len(parts) < 2 or not all(p and p[0].islower() for p in parts):
        raise ValueError(f"event[{idx}].source '{source}' must be namespaced lowercase 'a.b'")
    if not str(ev.get("kind") or "").strip():
        raise ValueError(f"event[{idx}].kind missing")
    if not isinstance(ev.get("t_start"), int) or ev["t_start"] <= 0:
        raise ValueError(f"event[{idx}].t_start must be positive int ms")
    prov = ev.get("provenance")
    if not isinstance(prov, dict) or not str(prov.get("connector") or "").strip() or not str(prov.get("source_id") or "").strip():
        raise ValueError(f"event[{idx}].provenance must include connector and source_id")
    priv = ev.get("privacy") or {}
    if not isinstance(priv, dict):
        raise ValueError(f"event[{idx}].privacy must be an object")
    tier = priv.get("tier")
    if tier is not None and tier not in ALLOWED_PRIVACY:
        raise ValueError(f"event[{idx}].privacy.tier invalid: {tier}")
    content = ev.get("content")
    if not isinstance(content, dict) or (not str(content.get("title") or "").strip() and not str(content.get("text") or "").strip()):
        raise ValueError(f"event[{idx}].content must have title or text")


def discover_plugins(single_id: Optional[str] = None) -> List[Path]:
    if not PLUGINS_DIR.is_dir():
        return []
    dirs = sorted(p for p in PLUGINS_DIR.iterdir() if p.is_dir() and (p / "manifest.json").is_file())
    if single_id:
        dirs = [d for d in dirs if d.name == single_id]
    return dirs


def cmd_sync_sdk() -> int:
    if not SDK_SOURCE.is_file():
        print(f"ERROR: SDK source missing at {SDK_SOURCE}", file=sys.stderr)
        return 1
    sdk_bytes = SDK_SOURCE.read_bytes()
    plugins = discover_plugins()
    for pdir in plugins:
        target = pdir / "scripts" / "rm_plugin_sdk.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(sdk_bytes)
        print(f"Synced SDK -> {target.relative_to(REPO_ROOT)}")
    return 0


def verify_one_plugin(pdir: Path, python_bin: str = sys.executable) -> Dict[str, Any]:
    errors: List[str] = []
    checks: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] = {}

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            errors.append(f"[{name}] {detail}")

    # 1. Manifest schema & namespace policy
    try:
        manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
    except Exception as exc:
        record("manifest_schema", False, f"invalid JSON: {exc}")
        return {"plugin": pdir.name, "ok": False, "checks": checks, "errors": errors, "metrics": metrics}

    pid = str(manifest.get("id") or "")
    ns = str(manifest.get("source_namespace") or "")
    default_privacy = str(manifest.get("default_privacy") or "local_only")
    icon = str(manifest.get("icon") or "plug")
    if pid != pdir.name or not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}$", pid):
        record("manifest_schema", False, f"id '{pid}' must match directory name '{pdir.name}'")
    elif ns in ACTIVE_CORE_NAMESPACES:
        record("namespace_policy", False, f"namespace '{ns}' conflicts with active core channel")
    elif icon not in ALLOWED_ICONS:
        record("manifest_schema", False, f"unsupported icon '{icon}'")
    elif default_privacy not in ALLOWED_PRIVACY:
        record("manifest_schema", False, f"invalid default_privacy '{default_privacy}'")
    elif not str(manifest.get("disclaimer") or "").strip():
        record("manifest_schema", False, "disclaimer is required")
    elif not isinstance(manifest.get("actions"), list) or not manifest["actions"]:
        record("manifest_schema", False, "at least one action is required")
    else:
        record("manifest_schema", True, f"{pid} v{manifest.get('version')} ({ns})")

    # 2. SDK parity check (vendored SDK must match repo sdk/rm_plugin_sdk.py)
    vendored_sdk = pdir / "scripts" / "rm_plugin_sdk.py"
    if vendored_sdk.is_file() and SDK_SOURCE.is_file():
        if vendored_sdk.read_bytes() != SDK_SOURCE.read_bytes():
            record("sdk_parity", False, "scripts/rm_plugin_sdk.py drifted from sdk/rm_plugin_sdk.py (run `make sync-sdk`)")
        else:
            record("sdk_parity", True, "vendored SDK matches sdk/rm_plugin_sdk.py")
    else:
        record("sdk_parity", False, "missing scripts/rm_plugin_sdk.py")

    # 3. Static security, path traversal & Python syntax check
    sec_issues: List[str] = []
    py_count = 0
    for act in manifest.get("actions") or []:
        for tok in [*(act.get("command") or []), *(act.get("args") or [])]:
            if ".." in Path(str(tok)).parts:
                sec_issues.append(f"path traversal in action '{act.get('id')}': {tok}")
    for item in sorted(pdir.rglob("*")):
        rel = item.relative_to(pdir)
        if any(part in SKIP_DIRS for part in rel.parts) or not item.is_file():
            continue
        if item.suffix.lower() in TEXT_SUFFIXES and item.stat().st_size <= 2 * 1024 * 1024:
            text = item.read_text(encoding="utf-8", errors="ignore")
            for label, pat in SECRET_PATTERNS:
                if pat.search(text):
                    sec_issues.append(f"{rel}: potential hardcoded secret ({label})")
            if PERSONAL_PATH_RE.search(text):
                sec_issues.append(f"{rel}: personal home path leak")
        if item.suffix == ".py":
            try:
                py_compile.compile(str(item), doraise=True)
                py_count += 1
            except py_compile.PyCompileError as exc:
                sec_issues.append(f"{rel}: syntax error: {exc.msg}")
    metrics["py_files_checked"] = py_count
    if sec_issues:
        record("security_and_syntax", False, "; ".join(sec_issues))
    else:
        record("security_and_syntax", True, f"0 leaks/traversal issues ({py_count} .py checked)")

    # 4. Fixture presence & 2-pass sandboxed ingestion idempotency
    fdir = pdir / "fixtures"
    if not fdir.is_dir() or not any(fdir.iterdir()):
        record("fixtures", False, "fixtures/ directory missing or empty")
        return {"plugin": pdir.name, "ok": False, "checks": checks, "errors": errors, "metrics": metrics}

    sync_act = next((a for a in manifest["actions"] if a.get("id") in {"sync", "sync_now", "sync_once"}), manifest["actions"][0])
    sandbox = _StandaloneSandboxServer()
    sandbox.start()
    try:
        with tempfile.TemporaryDirectory(prefix="rm_ci_verify_") as tmp_str:
            tmp_hub = Path(tmp_str)
            cfg_path = tmp_hub / "plugins" / pid / "config.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            repl = {
                "{plugin_dir}": str(pdir),
                "{data_dir}": str(tmp_hub),
                "{config_path}": str(cfg_path),
                "{workbench_url}": sandbox.base_url,
            }
            raw_cmd = [*(sync_act.get("command") or []), *(sync_act.get("args") or [])]
            cmd = []
            for idx_tok, tok in enumerate(raw_cmd):
                t = str(tok)
                for k, v in repl.items():
                    t = t.replace(k, v)
                if idx_tok == 0 and t == "python3":
                    t = python_bin
                cmd.append(t)

            env = {
                **os.environ,
                "RAW_MEMORY_WORKBENCH_URL": sandbox.base_url,
                "RAW_MEMORY_DATA_DIR": str(tmp_hub),
                "RAW_MEMORY_PLUGIN_DIR": str(pdir),
                "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path),
                "RAW_MEMORY_CONFORMANCE_FIXTURE": "1",
                "RAW_MEMORY_FIXTURE_DIR": str(fdir),
            }

            p1 = subprocess.run(cmd, cwd=str(pdir), env=env, capture_output=True, text=True, timeout=25, check=False)
            if p1.returncode != 0:
                record("sandbox_sync_pass1", False, f"rc={p1.returncode} err={(p1.stderr or p1.stdout).strip()[:240]}")
            else:
                p1_created = sum(r["created"] for r in sandbox.batch_results)
                metrics["pass1_created"] = p1_created
                metrics["pass1_events"] = len(sandbox.events)
                if sandbox.validation_errors:
                    record("sandbox_schema", False, "; ".join(sandbox.validation_errors[:3]))
                elif p1_created == 0:
                    record("sandbox_sync_pass1", False, "fixture sync ingested 0 events")
                else:
                    record("sandbox_sync_pass1", True, f"created {p1_created} events")

                bad_ns = [e.get("source") for e in sandbox.events if e.get("source") != ns]
                if bad_ns:
                    record("namespace_isolation", False, f"unexpected namespaces: {sorted(set(map(str, bad_ns)))}")
                else:
                    record("namespace_isolation", True, f"all events isolated to '{ns}'")

                if default_privacy == "local_only":
                    leaked = [
                        (e.get("provenance") or {}).get("source_id")
                        for e in sandbox.events
                        if (e.get("privacy") or {}).get("tier") != "local_only"
                    ]
                    if leaked:
                        record("privacy_fail_closed", False, f"{len(leaked)} events violated local_only default")
                    else:
                        record("privacy_fail_closed", True, "all events respect local_only fail-closed default")

                # Pass 2: immediate re-sync MUST be 100% idempotent (0 new created)
                before_batches = len(sandbox.batch_results)
                p2 = subprocess.run(cmd, cwd=str(pdir), env=env, capture_output=True, text=True, timeout=25, check=False)
                if p2.returncode != 0:
                    record("idempotency_pass2", False, f"rc={p2.returncode} err={(p2.stderr or p2.stdout).strip()[:240]}")
                else:
                    p2_created = sum(r["created"] for r in sandbox.batch_results[before_batches:])
                    p2_existing = sum(r["existing"] for r in sandbox.batch_results[before_batches:])
                    metrics["pass2_created"] = p2_created
                    metrics["pass2_existing"] = p2_existing
                    if p2_created != 0:
                        record("idempotency_pass2", False, f"pass2 created {p2_created} duplicate events (expected 0)")
                    else:
                        record("idempotency_pass2", True, f"0 duplicates on re-sync ({p2_existing} deduplicated)")
    finally:
        sandbox.stop()

    return {
        "plugin": pdir.name,
        "ok": len(errors) == 0,
        "checks": checks,
        "errors": errors,
        "metrics": metrics,
    }


def cmd_verify(single_id: Optional[str]) -> int:
    plugins = discover_plugins(single_id)
    if not plugins:
        print("No plugins found.", file=sys.stderr)
        return 1

    all_ok = True
    results = []
    for pdir in plugins:
        res = verify_one_plugin(pdir)
        results.append(res)
        status = "PASS" if res["ok"] else "FAIL"
        m = res["metrics"]
        print(
            f"[{status}] {pdir.name}: "
            f"pass1_created={m.get('pass1_created', 0)}, "
            f"pass2_created={m.get('pass2_created', '-')}, "
            f"py={m.get('py_files_checked', 0)}"
        )
        if not res["ok"]:
            all_ok = False
            for err in res["errors"]:
                print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if all_ok else 1


def cmd_pack(version_override: Optional[str], repo_url: str) -> int:
    if cmd_verify(None) != 0:
        print("Aborting pack: conformance verification failed.", file=sys.stderr)
        return 1

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    sha_lines: List[str] = []
    registry_entries: List[Dict[str, Any]] = []

    for pdir in discover_plugins():
        manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
        pid = manifest["id"]
        ver = version_override or manifest["version"]
        archive_name = f"{pid}-v{ver}.rmplugin"
        out_path = DIST_DIR / archive_name

        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(pdir.rglob("*")):
                rel = item.relative_to(pdir)
                if any(part in SKIP_DIRS for part in rel.parts) or item.name == ".DS_Store" or not item.is_file():
                    continue
                # Deterministic zip timestamp for reproducible hashes
                zi = zipfile.ZipInfo(filename=rel.as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                if item.suffix == ".sh":
                    zi.external_attr = 0o100755 << 16
                else:
                    zi.external_attr = 0o100644 << 16
                zf.writestr(zi, item.read_bytes())

        digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
        sha_lines.append(f"{digest}  {archive_name}")
        tag = f"v{ver}"
        registry_entries.append(
            {
                "id": pid,
                "name": manifest["name"],
                "version": ver,
                "author": manifest.get("author") or "BENZEMA216 (Community)",
                "description": manifest["description"],
                "disclaimer": manifest["disclaimer"],
                "source_namespace": manifest["source_namespace"],
                "icon": manifest.get("icon") or "plug",
                "default_privacy": manifest.get("default_privacy") or "local_only",
                "ui_views": manifest.get("ui_views") or ["raw_stream"],
                "platforms": manifest.get("platforms") or ["darwin", "linux", "win32"],
                "repository": f"{repo_url.rstrip('/')}/tree/main/plugins/{pid}",
                "download_url": f"{repo_url.rstrip('/')}/releases/download/{tag}/{archive_name}",
                "sha256": digest,
            }
        )
        print(f"Packed {archive_name} ({out_path.stat().st_size} bytes) sha256={digest[:16]}...")

    (DIST_DIR / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    (DIST_DIR / "registry-entries.json").write_text(
        json.dumps(registry_entries, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {DIST_DIR / 'SHA256SUMS'} and {DIST_DIR / 'registry-entries.json'}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Raw Memory community connectors conformance & packaging tool")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync-sdk", help="Vendor sdk/rm_plugin_sdk.py into every plugin's scripts/")
    p_ver = sub.add_parser("verify", help="Run 5-gate conformance verification on plugins")
    p_ver.add_argument("--plugin", default=None, help="Verify only one plugin id")
    p_pack = sub.add_parser("pack", help="Verify and pack all plugins into dist/*.rmplugin + SHA256SUMS")
    p_pack.add_argument("--version", default=None, help="Release version override")
    p_pack.add_argument(
        "--repo",
        default="https://github.com/BENZEMA216/rawmemory-connectors",
        help="GitHub repository base URL for release download links",
    )

    args = parser.parse_args()
    if args.cmd == "sync-sdk":
        return cmd_sync_sdk()
    if args.cmd == "verify":
        return cmd_verify(args.plugin)
    if args.cmd == "pack":
        return cmd_pack(args.version, args.repo)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
