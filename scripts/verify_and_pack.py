#!/usr/bin/env python3
"""Conformance Verifier, SDK Sync & `.rmplugin` Packager for `rawmemory-connectors`.

Works BOTH:
  - Standalone in GitHub Actions CI (pure Python 3.9+ stdlib, zero external deps)
  - Alongside Raw Memory Core (`raw-memory-eval plugin verify`) when installed locally

Usage:
  python3 scripts/verify_and_pack.py sync-sdk
  python3 scripts/verify_and_pack.py verify [--plugin <id>]
  python3 scripts/verify_and_pack.py pack [--version 0.3.4] [--repo https://github.com/BENZEMA216/rawmemory-connectors]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import re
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
ALLOWED_CONSUMPTION_MODES = frozenset({"narrative", "live_state", "hybrid"})
VALID_SIGNAL_HINTS = frozenset({"high", "normal", "low"})
CONTENT_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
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


def _parse_semver_tuple(version_str: str) -> Tuple[int, int, int]:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(version_str or "").strip())
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


class _StandaloneSandboxServer:
    """Pure-stdlib ephemeral sandbox matching Raw Memory Core's `/api/v2/events/batch` v2 contract.

    Supports 3-pass semantics:
      - Pass 1 (new `source_id`) -> `created += 1`
      - Pass 2 (same `source_id`, identical `content_hash`) -> `existing += 1`
      - Pass 3 (same `source_id`, changed `content_hash`) -> `updated += 1`
    """

    def __init__(self) -> None:
        self.seen_hashes: Dict[Tuple[str, str], str] = {}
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
                    updated = 0
                    existing = 0
                    for idx, ev in enumerate(evs):
                        _validate_raw_event_dict(ev, idx)
                        prov = ev["provenance"]
                        key = (str(prov["connector"]), str(prov["source_id"]))
                        chash = str(prov.get("content_hash") or "").strip().lower()
                        with parent._lock:
                            parent.events.append(ev)
                            if key not in parent.seen_hashes:
                                parent.seen_hashes[key] = chash
                                created += 1
                            elif chash and parent.seen_hashes[key] != chash:
                                parent.seen_hashes[key] = chash
                                updated += 1
                            else:
                                existing += 1
                except Exception as exc:
                    with parent._lock:
                        parent.validation_errors.append(str(exc))
                    self._send(422, {"detail": str(exc)})
                    return

                res = {
                    "created": created,
                    "updated": updated,
                    "existing": existing,
                    "deleted_skipped": 0,
                    "links_created": 0,
                }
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
    chash = str(prov.get("content_hash") or "").strip()
    if not CONTENT_HASH_RE.match(chash):
        raise ValueError(f"event[{idx}].provenance.content_hash must be 16 lowercase hex chars, got '{chash}'")
    if ev.get("valid_until") is not None:
        if not isinstance(ev["valid_until"], int) or ev["valid_until"] <= 0:
            raise ValueError(f"event[{idx}].valid_until must be positive int ms")
    if ev.get("signal_hint") is not None:
        if str(ev["signal_hint"]) not in VALID_SIGNAL_HINTS:
            raise ValueError(f"event[{idx}].signal_hint invalid: {ev['signal_hint']}")
    if ev.get("project_hint") is not None:
        if not isinstance(ev["project_hint"], str) or not ev["project_hint"].strip():
            raise ValueError(f"event[{idx}].project_hint must be non-empty string")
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


def _receipt_matches(stdout, batches):
    """Independently check each fixture run against the loopback server's own totals."""
    try:
        summary = json.loads(stdout)
    except ValueError:
        return False
    if not isinstance(summary, dict):
        return False
    receipt, ingest = summary.get("capture_receipt"), summary.get("ingest")
    if (not isinstance(receipt, dict) or not isinstance(ingest, dict)
            or receipt.get("schema") != "capture-receipt-v1"
            or receipt.get("scope") not in ("incremental", "snapshot", "sample")):
        return False
    totals = {key: sum(batch[key] for batch in batches)
              for key in ("created", "updated", "existing", "deleted_skipped")}
    totals["submitted"] = sum(totals.values())
    return all(type(obj.get(k)) is int and obj[k] == v for obj in (ingest, receipt) for k, v in totals.items())


def verify_one_plugin(pdir: Path, python_bin: str = sys.executable) -> Dict[str, Any]:
    errors: List[str] = []
    checks: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] = {}

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            errors.append(f"[{name}] {detail}")

    # 1. Manifest schema, namespace policy & v2 consumption_mode contract
    try:
        manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
    except Exception as exc:
        record("manifest_schema", False, f"invalid JSON: {exc}")
        return {"plugin": pdir.name, "ok": False, "checks": checks, "errors": errors, "metrics": metrics}

    pid = str(manifest.get("id") or "")
    ns = str(manifest.get("source_namespace") or "")
    version = str(manifest.get("version") or "0.0.0")
    ver_tuple = _parse_semver_tuple(version)
    default_privacy = str(manifest.get("default_privacy") or "local_only")
    icon = str(manifest.get("icon") or "plug")
    consumption_mode = manifest.get("consumption_mode")
    default_ttl_hours = manifest.get("default_ttl_hours")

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
        record("manifest_schema", True, f"{pid} v{version} ({ns})")

    if ver_tuple >= (0, 2, 0):
        limits = {"max_body_chars": (512, 2 * 1024 * 1024), "rate_cap_per_sync": (10, 10000)}
        if manifest.get("schema_version") != 2:
            record("schema_version", False, "v0.2+ requires schema_version 2")
        for key, (lo, hi) in limits.items():
            value = manifest.get(key)
            if type(value) is not int or not lo <= value <= hi:
                record("contract_limits", False, f"{key} must be an integer from {lo} through {hi}")
    if consumption_mode is not None:
        mode_str = str(consumption_mode).strip()
        if mode_str not in ALLOWED_CONSUMPTION_MODES:
            record(
                "consumption_mode_contract",
                False,
                f"invalid consumption_mode '{mode_str}' (allowed: {sorted(ALLOWED_CONSUMPTION_MODES)})",
            )
        elif mode_str in {"live_state", "hybrid"} and (
            type(default_ttl_hours) is not int or not 1 <= default_ttl_hours <= 2160
        ):
            record(
                "consumption_mode_contract",
                False,
                f"consumption_mode '{mode_str}' requires positive numeric default_ttl_hours",
            )
        else:
            metrics["consumption_mode"] = mode_str
            record("consumption_mode_contract", True, f"consumption_mode={mode_str}")
    elif ver_tuple >= (0, 2, 0):
        record("consumption_mode_contract", False, "v0.2+ manifests MUST declare consumption_mode")
    else:
        metrics["consumption_mode"] = "legacy"
        record("consumption_mode_contract", True, "legacy v0.1.x (consumption_mode optional)")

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
        if item.is_symlink():
            sec_issues.append(f"{rel}: symlink is not a release file")
            continue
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

    # 4. Fixture presence & 2-pass sandboxed ingestion idempotency + content_hash validation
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
                **{k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT") if k in os.environ},
                "HOME": str(tmp_hub),
                "RAW_MEMORY_PLUGIN_STATE_DIR": str(tmp_hub / "state"),
                "RAW_MEMORY_WORKBENCH_URL": sandbox.base_url,
                "RAW_MEMORY_DATA_DIR": str(tmp_hub),
                "RAW_MEMORY_PLUGIN_DIR": str(pdir),
                "RAW_MEMORY_PLUGIN_CONFIG": str(cfg_path),
                "RAW_MEMORY_CONFORMANCE_FIXTURE": "1",
                "RAW_MEMORY_FIXTURE_DIR": str(fdir),
            }
            # Ensure conformance checks default fail-closed behavior cleanly without ambient privacy overrides
            env.pop("RAW_MEMORY_PLUGIN_PRIVACY", None)

            p1 = subprocess.run(cmd, cwd=str(pdir), env=env, capture_output=True, text=True, timeout=25, check=False)
            if p1.returncode != 0:
                record("sandbox_sync_pass1", False, f"rc={p1.returncode} err={(p1.stderr or p1.stdout).strip()[:240]}")
            else:
                record("capture_receipt_pass1", _receipt_matches(p1.stdout, sandbox.batch_results),
                       "capture receipt must match initial Hub deliveries")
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

                missing_hashes = [
                    (e.get("provenance") or {}).get("source_id")
                    for e in sandbox.events
                    if not CONTENT_HASH_RE.match(str((e.get("provenance") or {}).get("content_hash") or ""))
                ]
                if missing_hashes:
                    record("content_hash_contract", False, f"{len(missing_hashes)} events missing valid 16-hex provenance.content_hash")
                else:
                    record("content_hash_contract", True, f"all {len(sandbox.events)} events emit deterministic 16-hex content_hash")

                if str(consumption_mode or "").strip() in {"live_state", "hybrid"}:
                    ttl_events = [e for e in sandbox.events if isinstance(e.get("valid_until"), int) and e["valid_until"] > 0]
                    if not ttl_events:
                        record("live_state_ttl", False, f"consumption_mode={consumption_mode} requires events with positive int valid_until")
                    else:
                        record("live_state_ttl", True, f"{len(ttl_events)}/{len(sandbox.events)} events emit valid_until")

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

                # Pass 2: immediate re-sync MUST be 100% idempotent (0 new created, 0 spurious content_hash updates)
                before_batches = len(sandbox.batch_results)
                p2 = subprocess.run(cmd, cwd=str(pdir), env=env, capture_output=True, text=True, timeout=25, check=False)
                if p2.returncode != 0:
                    record("idempotency_pass2", False, f"rc={p2.returncode} err={(p2.stderr or p2.stdout).strip()[:240]}")
                else:
                    record("capture_receipt_pass2", _receipt_matches(p2.stdout, sandbox.batch_results[before_batches:]),
                           "capture receipt must match repeated Hub deliveries")
                    p2_created = sum(r["created"] for r in sandbox.batch_results[before_batches:])
                    p2_updated = sum(r["updated"] for r in sandbox.batch_results[before_batches:])
                    p2_existing = sum(r["existing"] for r in sandbox.batch_results[before_batches:])
                    metrics["pass2_created"] = p2_created
                    metrics["pass2_updated"] = p2_updated
                    metrics["pass2_existing"] = p2_existing
                    if p2_created != 0 or p2_updated != 0:
                        record(
                            "idempotency_pass2",
                            False,
                            f"pass2 expected 0 created & 0 updated, got created={p2_created}, updated={p2_updated}",
                        )
                    else:
                        record("idempotency_pass2", True, f"0 duplicates / 0 spurious updates ({p2_existing} deduplicated)")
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
            f"[{status}] {pdir.name} ({m.get('consumption_mode', '-')}): "
            f"pass1_created={m.get('pass1_created', 0)}, "
            f"pass2_created={m.get('pass2_created', '-')}, "
            f"pass2_updated={m.get('pass2_updated', '-')}, "
            f"py={m.get('py_files_checked', 0)}"
        )
        if not res["ok"]:
            all_ok = False
            for err in res["errors"]:
                print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if all_ok else 1


def release_files(pdir: Path, version: str, fixtures: List[str]) -> List[Path]:
    """Validate a reviewed, finite release set and refuse version overrides or linked payloads."""
    manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
    if manifest["version"] != version or manifest["id"] != pdir.name:
        raise ValueError(f"Release set and embedded manifest disagree for {pdir.name}")
    files = ["README.md", "manifest.json", "scripts/sync.py", "scripts/rm_plugin_sdk.py", *fixtures]
    if not fixtures or len(set(files)) != len(files):
        raise ValueError("Missing or duplicate synthetic fixtures")
    for name in fixtures:
        if not re.fullmatch(r"fixtures/[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
            raise ValueError("Invalid fixture name")
    paths = [pdir / rel for rel in sorted(files)]
    if any(not p.is_file() or p.resolve() != p or p.stat().st_size > 2 * 1024 * 1024 for p in paths):
        raise ValueError(f"Unsafe or missing release file in {pdir.name}")
    return paths


def validate_release_set(
    release: Dict[str, Any],
    *,
    version_override: Optional[str] = None,
    index: Optional[Dict[str, Path]] = None,
) -> Tuple[str, Dict[Path, List[Path]]]:
    """Validate release-set.json: exact version parity, schema v2, and unique source_namespace."""
    version = version_override or release.get("version")
    if version != release.get("version") or not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Version must match release-set.json")
    plugins_map = release.get("plugins")
    if not isinstance(plugins_map, dict) or not plugins_map:
        raise ValueError("No release plugins selected")
    plugin_index = index if index is not None else {path.name: path for path in discover_plugins()}
    members: Dict[Path, List[Path]] = {}
    seen_namespaces: Dict[str, str] = {}
    for pid, fixtures in sorted(plugins_map.items()):
        if pid not in plugin_index or plugin_index[pid].is_symlink():
            raise ValueError(f"Unknown release plugin: {pid}")
        pdir = plugin_index[pid]
        manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("schema_version") != 2:
            raise ValueError(f"Release plugin {pid} must declare schema_version=2")
        ns = str(manifest.get("source_namespace") or "").strip()
        if not ns:
            raise ValueError(f"Release plugin {pid} is missing source_namespace")
        if ns in seen_namespaces:
            raise ValueError(
                f"Duplicate source_namespace '{ns}' in release set: {seen_namespaces[ns]} and {pid}"
            )
        seen_namespaces[ns] = pid
        members[pdir] = release_files(pdir, version, fixtures)
    return version, members


def cmd_pack(version_override: Optional[str], repo_url: str) -> int:
    release = json.loads((REPO_ROOT / "release-set.json").read_text(encoding="utf-8"))
    _version, members = validate_release_set(release, version_override=version_override)
    if cmd_verify(None) != 0:
        print("Aborting pack: conformance verification failed.", file=sys.stderr)
        return 1

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    for stale in DIST_DIR.glob("*.rmplugin"):
        stale.unlink()
    sha_lines: List[str] = []
    registry_entries: List[Dict[str, Any]] = []

    for pdir, paths in members.items():
        manifest = json.loads((pdir / "manifest.json").read_text(encoding="utf-8"))
        pid = manifest["id"]
        ver = manifest["version"]
        archive_name = f"{pid}-v{ver}.rmplugin"
        out_path = DIST_DIR / archive_name

        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in paths:
                rel = item.relative_to(pdir)
                # Deterministic zip timestamp for reproducible hashes
                zi = zipfile.ZipInfo(filename=rel.as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
                zi.create_system = 3
                zi.compress_type = zipfile.ZIP_DEFLATED
                if item.suffix == ".sh":
                    zi.external_attr = 0o100755 << 16
                else:
                    zi.external_attr = 0o100644 << 16
                zf.writestr(zi, item.read_bytes())

        digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
        sha_lines.append(f"{digest}  {archive_name}")
        tag = f"v{ver}"
        entry: Dict[str, Any] = {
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
        for key in ("schema_version", "consumption_mode", "max_body_chars", "rate_cap_per_sync"):
            entry[key] = manifest[key]
        if manifest.get("default_ttl_hours") is not None:
            entry["default_ttl_hours"] = manifest["default_ttl_hours"]
        registry_entries.append(entry)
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
    p_ver = sub.add_parser("verify", help="Run conformance verification on plugins")
    p_ver.add_argument("--plugin", default=None, help="Verify only one plugin id")
    p_pack = sub.add_parser("pack", help="Verify all plugins and pack release-set.json into dist/")
    p_pack.add_argument("--version", default=None, help="Require the selected release version (never relabel an archive)")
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
