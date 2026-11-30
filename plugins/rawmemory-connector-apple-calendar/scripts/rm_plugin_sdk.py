"""Pure-stdlib Python 3.9+ SDK for Raw Memory community connector plugins.

Single-file module vendored into each plugin's `scripts/rm_plugin_sdk.py` so every
`.rmplugin` archive runs standalone with zero third-party pip dependencies.

Design guarantees:
  - Python 3.9+ stdlib only (works with macOS system `/usr/bin/python3`)
  - Atomic JSON checkpoint writes (`tmp` + `fsync` + `os.replace`)
  - Safe config loading from `RAW_MEMORY_PLUGIN_CONFIG` with defaults
  - Automatic conformance fixture mode detection (`RAW_MEMORY_CONFORMANCE_FIXTURE=1`)
  - Deterministic SHA-256 helpers for stable `provenance.source_id` / `source_hash`
  - Chunked HTTP POST to `{RAW_MEMORY_WORKBENCH_URL}/api/v2/events/batch`
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class PluginRuntime:
    """Execution context resolved from Raw Memory plugin environment variables."""

    def __init__(self, plugin_id: str, source_namespace: str, default_privacy: str) -> None:
        self.plugin_id = plugin_id
        self.source_namespace = source_namespace
        self.default_privacy = default_privacy
        self.workbench_url = os.environ.get("RAW_MEMORY_WORKBENCH_URL", "http://127.0.0.1:8765").rstrip("/")
        self.data_dir = Path(
            os.environ.get("RAW_MEMORY_DATA_DIR") or (Path.home() / ".local" / "share" / "context-hub-v2")
        ).expanduser()
        self.plugin_dir = Path(
            os.environ.get("RAW_MEMORY_PLUGIN_DIR") or Path(__file__).resolve().parent.parent
        ).expanduser()
        self.config_path = Path(
            os.environ.get("RAW_MEMORY_PLUGIN_CONFIG")
            or (self.data_dir / "plugins" / plugin_id / "config.json")
        ).expanduser()
        self.state_dir = self.data_dir / "plugins" / plugin_id
        self.checkpoint_path = self.state_dir / "checkpoint.json"
        self.is_fixture_mode = os.environ.get("RAW_MEMORY_CONFORMANCE_FIXTURE", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        raw_fixture = os.environ.get("RAW_MEMORY_FIXTURE_DIR", "").strip()
        self.fixture_dir = Path(raw_fixture).expanduser() if raw_fixture else (self.plugin_dir / "fixtures")

    def load_config(self, defaults: Dict[str, Any]) -> Dict[str, Any]:
        """Load user plugin config merged on top of safe defaults."""
        merged = dict(defaults)
        if self.config_path.is_file():
            try:
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k, v in raw.items():
                        if v is not None:
                            merged[k] = v
            except (OSError, ValueError):
                pass
        return merged

    def load_checkpoint(self) -> Dict[str, Any]:
        """Read incremental sync checkpoint safely (returns {} if absent or corrupt)."""
        if not self.checkpoint_path.is_file():
            return {}
        try:
            raw = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_checkpoint(self, data: Dict[str, Any]) -> None:
        """Persist checkpoint atomically via tmp file + fsync + os.replace."""
        atomic_write_json(self.checkpoint_path, data)

    def make_event(
        self,
        *,
        kind: str,
        t_start: int,
        source_id: str,
        title: str,
        text: str,
        t_end: Optional[int] = None,
        actor: str = "owner",
        project: Optional[str] = None,
        tags: Optional[List[str]] = None,
        extra_content: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        anchors: Optional[List[str]] = None,
        locator: Optional[str] = None,
        privacy_tier: Optional[str] = None,
        pii_tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Construct a schema-valid RawEventIn v2 payload bound to this plugin's namespace."""
        tier = privacy_tier or self.default_privacy
        # Fail-closed guard: local_only plugins never upgrade privacy automatically
        if self.default_privacy == "local_only" and tier != "local_only":
            tier = "local_only"

        clean_title = (title or "").strip()[:240]
        clean_text = (text or "").strip()
        if len(clean_text) > 120_000:
            clean_text = clean_text[:120_000] + "\n...[truncated]"

        content: Dict[str, Any] = {
            "title": clean_title,
            "text": clean_text,
        }
        if tags:
            content["tags"] = sorted({str(t).strip() for t in tags if str(t).strip()})[:50]
        if extra_content:
            for k, v in extra_content.items():
                if v is not None:
                    content[k] = v

        source_hash = sha256_text(f"{kind}|{clean_title}|{clean_text[:4096]}")
        provenance: Dict[str, Any] = {
            "connector": self.plugin_id,
            "source_id": str(source_id)[:512],
            "source_hash": source_hash,
        }
        if locator:
            provenance["locator"] = str(locator)[:1024]

        ev: Dict[str, Any] = {
            "source": self.source_namespace,
            "kind": kind,
            "t_start": int(t_start),
            "t_observed": now_ms(),
            "actor": actor or "owner",
            "content": content,
            "context": context or {},
            "anchors": sorted({str(a).strip() for a in (anchors or []) if str(a).strip()})[:40],
            "provenance": provenance,
            "privacy": {
                "tier": tier,
                "pii_tags": list(pii_tags or []),
            },
        }
        if t_end is not None and int(t_end) >= int(t_start):
            ev["t_end"] = int(t_end)
        if project:
            ev["project"] = str(project).strip()[:160]
        return ev

    def post_events(self, events: Sequence[Dict[str, Any]], chunk_size: int = 100, timeout_s: float = 20.0) -> Dict[str, Any]:
        """Upload events in chunks to `/api/v2/events/batch` and aggregate totals."""
        totals = {
            "submitted": len(events),
            "created": 0,
            "existing": 0,
            "deleted_skipped": 0,
            "batches": 0,
        }
        if not events:
            return totals

        url = f"{self.workbench_url}/api/v2/events/batch"
        for i in range(0, len(events), chunk_size):
            batch = list(events[i : i + chunk_size])
            body = json.dumps({"events": batch}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="ignore")[:300]
                raise RuntimeError(f"Ingest HTTP {exc.code}: {detail}") from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(f"Workbench unreachable at {url}: {exc.reason}") from exc

            totals["batches"] += 1
            totals["created"] += int(res.get("created") or 0)
            totals["existing"] += int(res.get("existing") or 0)
            totals["deleted_skipped"] += int(res.get("deleted_skipped") or 0)
        return totals

    def emit_summary(
        self,
        *,
        status: str = "ok",
        ingest: Optional[Dict[str, Any]] = None,
        notes: Optional[List[str]] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Print concise structured JSON summary to stdout (never prints raw personal payloads)."""
        payload: Dict[str, Any] = {
            "plugin_id": self.plugin_id,
            "source_namespace": self.source_namespace,
            "mode": "fixture" if self.is_fixture_mode else "live",
            "status": status,
        }
        if ingest is not None:
            payload["ingest"] = ingest
        if notes:
            payload["notes"] = notes
        if extra:
            payload.update(extra)
        print(json.dumps(payload, ensure_ascii=False))


def now_ms() -> int:
    return int(time.time() * 1000)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def parse_csv_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return []


def parse_iso_to_ms(value: Any, fallback_ms: Optional[int] = None) -> int:
    """Parse ISO-8601 / RFC3339 / epoch seconds or ms into Unix milliseconds."""
    if value is None or value == "":
        return fallback_ms if fallback_ms is not None else now_ms()
    if isinstance(value, (int, float)):
        num = float(value)
        if num > 1e11:
            return int(num)
        if num > 1e8:
            return int(num * 1000)
        return fallback_ms if fallback_ms is not None else now_ms()
    s = str(value).strip()
    if not s:
        return fallback_ms if fallback_ms is not None else now_ms()
    if s.isdigit():
        num = int(s)
        return num if num > 10**11 else num * 1000
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y%m%dT%H%M%SZ", "%Y%m%d"):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            continue
    return fallback_ms if fallback_ms is not None else now_ms()


def atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def run_cmd_safe(cmd: Sequence[str], timeout_s: float = 15.0) -> Tuple[int, str, str]:
    """Run an external CLI safely with a strict timeout; never hangs on dialogs."""
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_s}s"
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", str(exc)


def iter_files_limited(root: Path, suffixes: Sequence[str], max_files: int = 500) -> Iterable[Path]:
    """Walk directory safely with suffix filtering and hard cap."""
    suffix_set = {s.lower() for s in suffixes}
    count = 0
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if p.suffix.lower() in suffix_set:
                yield p
                count += 1
                if count >= max_files:
                    return
