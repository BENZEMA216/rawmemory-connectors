"""Pure-stdlib Python 3.9+ SDK for Raw Memory community connector plugins.

Single-file module vendored into each plugin's `scripts/rm_plugin_sdk.py` so every
`.rmplugin` archive runs standalone with zero third-party pip dependencies.

Design guarantees:
  - Python 3.9+ stdlib only (works with macOS system `/usr/bin/python3`)
  - Atomic JSON checkpoint writes (`tmp` + `fsync` + `os.replace`)
  - Safe config loading from `RAW_MEMORY_PLUGIN_CONFIG` with defaults
  - Respects user plugin-level privacy overrides (`RAW_MEMORY_PLUGIN_PRIVACY` /
    `config.default_privacy_override`) while keeping fail-closed `local_only`
    defaults when no explicit override is set
  - Automatic conformance fixture mode detection (`RAW_MEMORY_CONFORMANCE_FIXTURE=1`)
  - Deterministic SHA-256 helpers for stable `provenance.source_id`, `source_hash`,
    and v2 `provenance.content_hash` (3-pass update contract)
  - Pre-ingest noise filter (`is_low_signal_empty`) and v2 context hints
    (`valid_until`, `signal_hint`, `project_hint`)
  - Chunked HTTP POST to `{RAW_MEMORY_WORKBENCH_URL}/api/v2/events/batch`
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ALLOWED_PRIVACY_TIERS = frozenset({"local_only", "redacted", "shareable"})
VALID_SIGNAL_HINTS = frozenset({"high", "normal", "low"})
SF_DATALESS = 0x40000000  # macOS APFS / FileProvider cloud-evicted placeholder
MAX_CONFIG_BYTES = 1024 * 1024  # 1 MiB
MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB
MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_PAUSE_BYTES = 16384  # 16 KiB

_TEMPLATE_TOKEN_RE = re.compile(r"\{\{.*?\}\}|<%.*?%>|\[\[?\s*\]?\]", re.DOTALL)
_EMPTY_CHECKBOX_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s*(?:\[[ xX]?\]\s*)?$")
_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}\s*(.*)$")
_DIVIDER_RE = re.compile(r"^\s*(?:[-*_]\s*){3,}$")
_CJK_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")
_ASCII_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_PLACEHOLDER_WORDS = frozenset(
    {
        "todo",
        "tbd",
        "wip",
        "draft",
        "untitled",
        "template",
        "placeholder",
        "none",
        "n/a",
        "na",
        "null",
        "empty",
        "test",
        "待办",
        "草稿",
        "未命名",
        "模板",
        "空白",
        "占位",
        "无",
        "暂无",
    }
)
_PLACEHOLDER_TITLE_RE = re.compile(
    r"^(?:untitled(?:\s*\d+)?|new\s+(?:note|file|doc|draft)(?:\s*\d+)?|draft(?:\s*\d+)?|"
    r"template(?:\s*\d+)?|未命名(?:\s*\d+)?|新建笔记(?:\s*\d+)?|新建文档(?:\s*\d+)?|\d{4}-\d{2}-\d{2})$",
    re.IGNORECASE,
)


def compute_content_hash(
    title: str,
    body_text: str,
    t_start: Optional[int] = None,
    t_end: Optional[int] = None,
    extra: Optional[Any] = None,
) -> str:
    """Compute a deterministic 16-hex-char SHA-256 content fingerprint for v2 updates."""
    payload: Dict[str, Any] = {
        "title": (title or "").strip(),
        "body": (body_text or "").strip(),
        "t_start": int(t_start) if t_start is not None else None,
        "t_end": int(t_end) if t_end is not None else None,
    }
    if extra is not None:
        payload["extra"] = extra
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _effective_signal_weight(text: str) -> int:
    cjk = len(_CJK_CHAR_RE.findall(text))
    alnum = len(_ASCII_ALNUM_RE.findall(text))
    return cjk * 2 + alnum


def is_low_signal_empty(title: str, body_text: str) -> bool:
    """Return True when a note/file is blank, placeholder-only, or an unfilled template."""
    clean_title = (title or "").strip()
    clean_body = (body_text or "").strip()
    if not clean_title and not clean_body:
        return True

    stripped_body = _TEMPLATE_TOKEN_RE.sub(" ", clean_body)
    if not stripped_body.strip():
        return True

    norm_title = re.sub(r"\s+", " ", clean_title).strip().lower()
    content_lines: List[str] = []
    for raw_line in stripped_body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _DIVIDER_RE.match(line) or _EMPTY_CHECKBOX_RE.match(line):
            continue
        if _HEADING_LINE_RE.match(line):
            continue
        cleaned_line = re.sub(
            r"^(?:>+\s*|[-*+]\s+(?:\[[ xX]?\]\s*)?|\d+\.\s+)",
            "",
            line,
        ).strip()
        if not cleaned_line:
            continue
        low_line = re.sub(r"\s+", " ", cleaned_line).lower().strip(" .,:;!?-_`~*")
        if not low_line or low_line in _PLACEHOLDER_WORDS:
            continue
        if norm_title and low_line == norm_title:
            continue
        content_lines.append(cleaned_line)

    if not content_lines:
        return True

    combined = " ".join(content_lines)
    weight = _effective_signal_weight(combined)
    if weight < 6:
        return True
    if _PLACEHOLDER_TITLE_RE.match(clean_title) and weight < 12:
        return True
    return False


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _loopback_endpoint(base: str) -> str:
    try:
        parts = urllib.parse.urlsplit(base)
        if (parts.scheme in ("http", "https") and parts.hostname in ("127.0.0.1", "::1", "localhost")
                and parts.path in ("", "/") and parts.port != 0 and not parts.query and not parts.fragment
                and parts.username is None and parts.password is None):
            return base.rstrip("/") + "/api/v2/events/batch"
    except ValueError:
        pass
    raise RuntimeError("Connector output requires a loopback Workbench URL")


def is_cloud_dataless(st: os.stat_result) -> bool:
    """Detect macOS iCloud / FileProvider evicted placeholder files whose read blocks."""
    if getattr(st, "st_flags", 0) & SF_DATALESS:
        return True
    if st.st_size > 0 and getattr(st, "st_blocks", 1) == 0:
        return True
    return False


def _paused(path: Path) -> bool:
    try:
        raw = _read_regular(path, max_bytes=MAX_PAUSE_BYTES)
        if raw is None:
            return False
        state = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError, RuntimeError):
        return True
    if not isinstance(state, dict) or type(state.get("paused", False)) is not bool:
        return True
    for key in ("paused_until_ms", "until_ms"):
        if state.get(key) is not None and type(state[key]) is not int:
            return True
    if (state.get("paused_until_ms") or 0) > now_ms():
        return True
    return bool(state.get("paused") and (state.get("until_ms") is None or state["until_ms"] > now_ms()))


def _read_regular(path: Path, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Optional[bytes]:
    """Missing is distinct from unsafe, oversized, or unreadable configuration."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError("Not a regular connector state file")
            if is_cloud_dataless(st):
                raise RuntimeError("Connector state file is cloud-evicted")
            if st.st_size > max_bytes:
                raise RuntimeError("Connector state file exceeds size limit")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise RuntimeError("Connector state file exceeds size limit")
            return data
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise RuntimeError("Cannot read connector state") from None


def backup_invalid(path: Path, *, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Optional[str]:
    """Preserve evidence once per version, without replacing the fail-closed original."""
    try:
        data = _read_regular(path, max_bytes=max_bytes)
        if data is None:
            return None
        copy = path.with_name(f"{path.name}.corrupt-{path.stat().st_mtime_ns}")
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            copy.unlink()
            raise
        return copy.name
    except (OSError, RuntimeError):
        return None


def read_state(path: Path, *, max_bytes: int = MAX_CHECKPOINT_BYTES) -> Dict[str, Any]:
    data = _read_regular(path, max_bytes=max_bytes)
    if data is None:
        return {}
    try:
        raw = json.loads(data.decode("utf-8"))
        if isinstance(raw, dict):
            return raw
    except (ValueError, RecursionError):
        pass
    backup_invalid(path, max_bytes=max_bytes)
    raise RuntimeError("Invalid connector state")


def fully_acknowledged(receipt: Any, count: int) -> bool:
    """Only a complete, consistent Hub acknowledgement can move a checkpoint."""
    if not isinstance(receipt, dict) or type(count) is not int or count < 0:
        return False
    if receipt.get("ok", True) is not True or receipt.get("error") or receipt.get("errors"):
        return False
    if receipt.get("status", "ok") not in ("ok", "success"):
        return False
    if any(receipt.get(key) for key in ("failed", "rejected", "dropped", "spooled")):
        return False
    for key in ("submitted", "accepted"):
        if key in receipt and (type(receipt[key]) is not int or receipt[key] != count):
            return False
    amounts = [receipt.get(key, 0) for key in ("created", "updated", "existing", "deleted_skipped")]
    return all(type(n) is int and n >= 0 for n in amounts) and sum(amounts) == count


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
        configured_state = os.environ.get("RAW_MEMORY_PLUGIN_STATE_DIR")
        self.state_dir = Path(configured_state).expanduser() if configured_state else self.data_dir / "plugins" / plugin_id
        self.checkpoint_path = self.state_dir / "checkpoint.json"
        self._undated: Dict[str, int] = {}
        self.is_fixture_mode = os.environ.get("RAW_MEMORY_CONFORMANCE_FIXTURE", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        raw_fixture = os.environ.get("RAW_MEMORY_FIXTURE_DIR", "").strip()
        self.fixture_dir = Path(raw_fixture).expanduser() if raw_fixture else (self.plugin_dir / "fixtures")
        self.privacy_override: Optional[str] = self._resolve_privacy_override()
        self.max_body_chars = 120000
        self.rate_cap = 10000
        manifest_path = self.plugin_dir / "manifest.json"
        raw_manifest = _read_regular(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
        if raw_manifest is not None:
            manifest = json.loads(raw_manifest.decode("utf-8"))
            if isinstance(manifest, dict) and manifest.get("id") == plugin_id and manifest.get("schema_version") == 2:
                self.max_body_chars = int(manifest.get("max_body_chars", 32768))
                self.rate_cap = int(manifest.get("rate_cap_per_sync", 500))
                if not (512 <= self.max_body_chars <= 262144 and 10 <= self.rate_cap <= 10000):
                    raise RuntimeError("Invalid context contract limits")
        self.ensure_active()

    def ensure_active(self) -> None:
        if _paused(self.data_dir / "privacy_pause.json"):
            raise RuntimeError("Capture paused")

    def _resolve_privacy_override(self, cfg: Optional[Dict[str, Any]] = None) -> Optional[str]:
        """Resolve explicit user privacy override from Workbench env or plugin config."""
        env_val = os.environ.get("RAW_MEMORY_PLUGIN_PRIVACY", "").strip().lower()
        if env_val:
            return env_val if env_val in ALLOWED_PRIVACY_TIERS else "local_only"
        if cfg is None:
            try:
                cfg = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
            except RuntimeError:
                return "local_only"
        cfg_val = str(cfg.get("default_privacy_override") or "").strip().lower()
        if cfg_val:
            return cfg_val if cfg_val in ALLOWED_PRIVACY_TIERS else "local_only"
        return None

    @property
    def effective_privacy(self) -> str:
        """Return effective privacy tier honoring explicit user override or fail-closed default."""
        if self.privacy_override in ALLOWED_PRIVACY_TIERS:
            return self.privacy_override
        if self.default_privacy in ALLOWED_PRIVACY_TIERS:
            return self.default_privacy
        return "local_only"

    def load_config(self, defaults: Dict[str, Any]) -> Dict[str, Any]:
        """Load user plugin config merged on top of safe defaults."""
        merged = dict(defaults)
        raw = read_state(self.config_path, max_bytes=MAX_CONFIG_BYTES)
        merged.update({k: v for k, v in raw.items() if v is not None})
        self.privacy_override = self._resolve_privacy_override(merged)
        return merged

    def load_checkpoint(self) -> Dict[str, Any]:
        """Only an absent checkpoint starts a new sync."""
        raw = read_state(self.checkpoint_path, max_bytes=MAX_CHECKPOINT_BYTES)
        if "undated" in raw:
            values = raw["undated"]
            if not isinstance(values, dict) or any(type(v) is not int or v <= 0 for v in values.values()):
                backup_invalid(self.checkpoint_path)
                raise RuntimeError("Invalid undated connector state")
            self._undated = dict(values)
        return raw

    def save_checkpoint(self, data: Dict[str, Any]) -> None:
        """Persist checkpoint atomically via tmp file + fsync + os.replace."""
        if self._undated:
            data = dict(data, undated=dict(sorted(self._undated.items(), key=lambda p: -p[1])[:10000]))
        atomic_write_json(self.checkpoint_path, data)

    def first_seen_ms(self, source_id: str, now: int) -> int:
        """Stable fallback for sources with no date. Persist only a digest after acknowledgement."""
        return self._undated.setdefault(sha256_text(source_id), now)

    def bounded_page(
        self, events: List[Dict[str, Any]], checkpoint: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Rotate a full-snapshot feed under the manifest cap. Never store titles.

        The cursor and any state derived from this page must be committed only
        after post_events succeeds. Unlike slicing at the head, this also works
        for reordered snapshots and for removals between polls.
        """
        if len(events) <= self.rate_cap:
            return events, ""

        def order(ev: Dict[str, Any]) -> str:
            ctx = ev.get("context") or {}
            state = str(ctx.get("status") or ctx.get("state") or "").casefold()
            priority = "0" if state in {"closed", "cancelled", "canceled", "declined", "completed"} else "1"
            return priority + sha256_text(ev["provenance"]["source_id"])

        after = checkpoint.get("page_after")
        if not isinstance(after, str) or not re.fullmatch(r"[01][0-9a-f]{64}", after):
            after = ""
        ordered = sorted(((order(e), e) for e in events), key=lambda pair: pair[0])
        pos = next((i for i, pair in enumerate(ordered) if pair[0] > after), 0)
        chosen = (ordered[pos:] + ordered[:pos])[:self.rate_cap]
        keep = {key[1:] for key, _ in chosen}
        prior = checkpoint.get("undated") or {}
        self._undated = {k: v for k, v in self._undated.items() if k in prior or k in keep}
        return [ev for _, ev in chosen], chosen[-1][0]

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
        project_hint: Optional[str] = None,
        tags: Optional[List[str]] = None,
        extra_content: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        anchors: Optional[List[str]] = None,
        locator: Optional[str] = None,
        privacy_tier: Optional[str] = None,
        pii_tags: Optional[List[str]] = None,
        valid_until: Optional[int] = None,
        signal_hint: Optional[str] = None,
        content_hash: Optional[str] = None,
        content_hash_extra: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Construct a schema-valid RawEventIn v2 payload bound to this plugin's namespace."""
        user_override = self.privacy_override
        if user_override in ALLOWED_PRIVACY_TIERS:
            tier = user_override
        else:
            tier = str(privacy_tier or self.default_privacy or "local_only").strip().lower()
            # Fail-closed guard: local_only plugins never upgrade privacy automatically without explicit user override
            if self.default_privacy == "local_only" and tier != "local_only":
                tier = "local_only"
            if tier not in ALLOWED_PRIVACY_TIERS:
                tier = "local_only"

        clean_title = (title or "").strip()[:240]
        clean_text = (text or "").strip()
        if len(clean_text) > self.max_body_chars:
            suffix = "\n...[truncated]"
            clean_text = clean_text[:self.max_body_chars - len(suffix)] + suffix

        t_start_int = int(t_start)
        t_end_int: Optional[int] = int(t_end) if (t_end is not None and int(t_end) >= t_start_int) else None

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
        computed_content_hash = (
            str(content_hash).strip().lower()
            if content_hash and str(content_hash).strip()
            else compute_content_hash(
                clean_title,
                clean_text,
                t_start_int,
                t_end_int,
                extra=content_hash_extra,
            )
        )
        provenance: Dict[str, Any] = {
            "connector": self.plugin_id,
            "source_id": str(source_id)[:512],
            "source_hash": source_hash,
            "content_hash": computed_content_hash,
        }
        if locator:
            provenance["locator"] = str(locator)[:1024]

        ev_context: Dict[str, Any] = dict(context or {})

        norm_signal: Optional[str] = None
        if signal_hint is not None and str(signal_hint).strip():
            norm_signal = str(signal_hint).strip().lower()
            if norm_signal not in VALID_SIGNAL_HINTS:
                raise ValueError(f"signal_hint must be one of {sorted(VALID_SIGNAL_HINTS)}, got {signal_hint!r}")
            ev_context["signal_hint"] = norm_signal

        valid_until_int: Optional[int] = None
        if valid_until is not None:
            valid_until_int = int(valid_until)
            if valid_until_int > 0:
                ev_context["valid_until"] = valid_until_int
            else:
                valid_until_int = None

        clean_project_hint = str(project_hint).strip()[:160] if project_hint and str(project_hint).strip() else None
        if clean_project_hint:
            ev_context["project_hint"] = clean_project_hint

        resolved_project = str(project).strip()[:160] if project and str(project).strip() else clean_project_hint

        ev: Dict[str, Any] = {
            "source": self.source_namespace,
            "kind": kind,
            "t_start": t_start_int,
            "t_observed": now_ms(),
            "actor": actor or "owner",
            "content": content,
            "context": ev_context,
            "anchors": sorted({str(a).strip() for a in (anchors or []) if str(a).strip()})[:40],
            "provenance": provenance,
            "privacy": {
                "tier": tier,
                "pii_tags": list(pii_tags or []),
            },
        }
        if t_end_int is not None:
            ev["t_end"] = t_end_int
        if resolved_project:
            ev["project"] = resolved_project
        if valid_until_int is not None:
            ev["valid_until"] = valid_until_int
        if norm_signal is not None:
            ev["signal_hint"] = norm_signal
        if clean_project_hint is not None:
            ev["project_hint"] = clean_project_hint
        return ev

    # Alias for v2 connector authoring ergonomic compatibility
    build_event = make_event

    def post_events(self, events: Sequence[Dict[str, Any]], chunk_size: int = 100, timeout_s: float = 20.0) -> Dict[str, Any]:
        """Upload events in chunks to `/api/v2/events/batch` and aggregate totals."""
        totals = {
            "submitted": len(events),
            "created": 0,
            "updated": 0,
            "existing": 0,
            "deleted_skipped": 0,
            "batches": 0,
        }
        if not events:
            return totals

        if chunk_size <= 0 or len(events) > self.rate_cap:
            raise RuntimeError("Invalid chunk size or per-sync event budget exceeded")
        url = _loopback_endpoint(self.workbench_url)
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirects())
        for i in range(0, len(events), chunk_size):
            self.ensure_active()
            batch = list(events[i : i + chunk_size])
            body = json.dumps({"events": batch}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with client.open(req, timeout=timeout_s) as resp:
                    if not 200 <= resp.status < 300:
                        raise RuntimeError("Unexpected Workbench status")
                    res = json.loads(resp.read(1024 * 1024).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                exc.close()
                raise RuntimeError(f"Ingest HTTP {exc.code}") from None
            except (OSError, http.client.HTTPException):
                raise RuntimeError("Workbench unreachable or interrupted response") from None
            except ValueError:
                raise RuntimeError("Invalid Workbench response") from None

            fields = ("created", "updated", "existing", "deleted_skipped")
            if not fully_acknowledged(res, len(batch)):
                raise RuntimeError("Incomplete Workbench acknowledgement; checkpoint not advanced")
            totals["batches"] += 1
            for key in fields:
                totals[key] += res.get(key, 0)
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


def decode_text(raw: bytes, charset: Optional[str] = None) -> str:
    """Try a declared text encoding, then UTF-8 and legacy Chinese exports without dropping bytes."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    for encoding in (charset, "utf-8-sig", "gb18030"):
        if encoding:
            try:
                return raw.decode(encoding).lstrip("\ufeff")
            except (LookupError, UnicodeError):
                continue
    return raw.decode("utf-8", errors="replace")


def parse_csv_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return []


def publication_declared(meta: Dict[str, Any]) -> bool:
    """Infer publication only from consistent, explicit source metadata, never a file name."""
    def field(key: str) -> str:
        return str(meta.get(key, "")).strip().casefold()

    status = field("status")
    stage = field("artifact_stage") or field("stage")
    yes = {"true", "yes", "1"}
    no = {"false", "no", "0"}
    if (status in {"draft", "wip", "unpublished", "private", "scheduled", "withdrawn", "internal"}
            or field("draft") in yes or field("published") in no or field("publish") in no
            or (stage and stage != "published")):
        return False
    if field("published") in yes or status in {"published", "released", "shipped"} or stage == "published":
        return True
    try:
        url = urllib.parse.urlsplit(field("published_url"))
        if url.scheme in {"https", "http"} and url.hostname:
            return True
    except ValueError:
        pass
    stamp = parse_iso_to_ms(field("published_at").upper(), 0)
    return 0 < stamp <= now_ms()


def parse_iso_to_ms(value: Any, fallback_ms: Optional[int] = None) -> int:
    """Parse ISO-8601 / RFC3339 / YYYYMMDD / epoch seconds or ms into Unix milliseconds."""
    if value is None or value == "" or isinstance(value, bool):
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
    if s.isascii() and s.isdigit():
        if len(s) == 8:
            try:
                dt = datetime.strptime(s, "%Y%m%d").replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                pass
        num = int(s)
        if num > 10**11:
            return num
        if num > 10**8:
            return num * 1000
        return fallback_ms if fallback_ms is not None else now_ms()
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
    if path.is_symlink():
        raise RuntimeError("Refusing a linked connector state file")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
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


def run_cmd_safe(
    cmd: Sequence[str], timeout_s: float = 15.0, *, stdin_text: Optional[str] = None
) -> Tuple[int, str, str]:
    """Run an external CLI safely with a strict timeout; never hangs on dialogs."""
    try:
        proc = subprocess.run(
            list(cmd),
            input=stdin_text.encode("utf-8") if stdin_text is not None else None,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8-sig", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
    except UnicodeError:
        return 65, "", "invalid command encoding"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_s}s"
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", str(exc)


def iter_files_limited(root: Path, suffixes: Sequence[str], max_files: int = 500) -> Iterable[Path]:
    """Walk directory safely with suffix filtering, symlink/dataless skip, and hard cap."""
    suffix_set = {s.lower() for s in suffixes}
    count = 0
    if max_files <= 0 or root.is_symlink() or not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if p.suffix.lower() not in suffix_set:
                continue
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or is_cloud_dataless(st):
                continue
            yield p
            count += 1
            if count >= max_files:
                return
