"""Local owner tool. Prepare an in-memory plan before an explicitly confirmed insert.

Use prepare(root, start, end), inspect plan.summary(), then
apply(plan, hub, confirm=...) in the same process. An isolated rehearsal can
select another existing Hub directory with the same settings via target_root.
Raw provider responses and events are never serialized as part of a plan.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import github_reference as ref
from context_collectors.capture_audit import _read_index
from context_collectors.capture_chain_files import Archive
from context_eval.plugin_manager import PluginManager, load_builtin_modules_config
from context_hub.cloud_files import local_file_stat, safe_directory
from context_hub.context_changes import digest
from context_hub.models import RawEventIn

require = ref._require
SOURCE, CONNECTOR = ref.SOURCE, ref.CONNECTOR


def _driver():
    script = Path(__file__).resolve().parents[1] / "plugins" / CONNECTOR / "scripts" / "sync.py"
    spec = importlib.util.spec_from_file_location("_personal_driver", script)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    return driver


def _identity(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _scope(root):
    cfg, stamp = ref._selection(root)
    require(cfg.get("sync_commits", True) is True, "commits_disabled")
    manager = PluginManager(root)
    manifest = manager._load_manifest(manager._plugin_dir(CONNECTOR))
    state = manager._load_state(read_only=True)
    status, _, token = manager._capture_context(manifest, state)
    require(not status and token and manifest.id == CONNECTOR and manifest.source_namespace == SOURCE,
            "scope_unknown")
    db = root / "hub.sqlite3"
    st = local_file_stat(db)
    require(st and safe_directory(root / "raw"), "unsafe_store")
    modules, corrupt = load_builtin_modules_config(root, read_only=True)
    require(not corrupt, "scope_unknown")
    ranks = ("shareable", "redacted", "local_only")
    selected = [manager.get_effective_privacy(manifest, state=state)]
    for v in (cfg.get("default_privacy_override"), modules["modules"].get(SOURCE, {}).get("privacy_tier")):
        if v is not None:
            require(v in ranks, "invalid_privacy")
            selected.append(v)
    return cfg, (stamp, token, st.st_dev, st.st_ino), max(selected, key=ranks.index)


def _collect(cfg, start, end, get, reference=None):
    require(type(start) is int and type(end) is int and 0 <= end - start <= 30 * 86400000,
            "invalid_window")
    ref._window(start, end)
    scope = dict(source=SOURCE, connector=CONNECTOR, since_ms=start, through_ms=end)
    pin = cfg.get("expected_user_id", "")
    require(isinstance(pin, str) and (not pin or re.fullmatch(r"[1-9][0-9]{0,19}", pin.strip())), "invalid_pin")
    account = ref._account(get, pin.strip())
    prior = ranges = None
    known = None
    if reference is not None:
        if isinstance(reference, Path):
            from context_collectors.capture_manifest import _load
            reference, _ = _load(reference, ref.now_ms())
        require(reference["schema"] == "capture-reference-v1" and
                all(reference.get(k) == v for k, v in scope.items()), "reference_scope_mismatch")
        known = {r["key"]: r for r in reference["items"]}
        require(len(known) == len(reference["items"]), "reference_conflict")
    limits = set()
    for _ in range(2):
        rows = {}

        def capture(args, body=None):
            require(args[0] == "search/commits", "unexpected_endpoint")
            response = get(args, body)
            if isinstance(response, dict) and response.get("incomplete_results") is True:
                # Keep the split signal but never admit identities from an incomplete leaf,
                # even if its parent response already supplied a matching payload.
                return dict(response, items=[])
            if (isinstance(response, dict) and response.get("incomplete_results") is False
                    and type(response.get("total_count")) is int and 0 <= response["total_count"] <= 100000
                    and isinstance(response.get("items"), list) and len(response["items"]) <= 100):
                for row in response["items"]:
                    try:
                        item = ref._project("commits", row, account[0])
                        entry = ref._entry(scope, item)
                    except (KeyError, AttributeError, TypeError, ValueError, OverflowError):
                        raise ref.Blocked("invalid_response") from None
                    repo, sha = row["repository"]["full_name"], row["sha"]
                    require(all(p not in (".", "..") for p in repo.split("/")), "unsafe_repo")
                    # Only allow the canonical fields. Never copy URLs, alternate names or author email.
                    clean = {"repository": {"full_name": repo}, "sha": sha, "author": {"login": account[1]},
                             "commit": {"message": row["commit"]["message"],
                                        "committer": {"date": row["commit"]["committer"]["date"]}}}
                    require(rows.get(entry["key"], (entry, clean)) == (entry, clean), "conflict")
                    rows[entry["key"]] = (entry, clean)
            return response

        found, stats = ref._search("commits", scope, account, capture, [ref.MAX_SEARCH_REQUESTS], ranges)
        ranges = stats["leaves"]
        limits.update(stats["limits"])
        if found.keys() - rows.keys():
            limits.add("incomplete_inventory")
        rows = {k: rows[k] for k in found if k in rows}
        require(all(found[k][0] == v[0] for k, v in rows.items()), "incomplete_inventory")
        require(known is not None or (not limits and stats["total"] == len(rows)), "incomplete_inventory")
        require(ref._account(get, pin.strip()) == account, "account_changed")
        if prior is not None and prior != rows:
            require(known is not None, "unstable_inventory")
            limits.add("unstable")
            rows = {k: item for k, item in rows.items() if prior.get(k) == item}
        prior = rows
    if known is not None:
        rows = {k: item for k, item in rows.items() if known.get(k) == item[0]}
        if len(rows) != sum(v.get("kind") == "commit" for v in known.values()):
            limits.add("reference_partial")
    return rows, account, scope, sorted(limits)


def _events(rows, cfg, scope, privacy):
    driver = _driver()

    class RecoveryRuntime(driver.PluginRuntime):
        # No constructor reads from the environment, source config or checkpoint.
        def __init__(self):
            self.plugin_id, self.source_namespace = CONNECTOR, SOURCE
            self.default_privacy = self.privacy_override = privacy
            self.max_body_chars = 120000
            self._capture_truncated = 0

    rt = RecoveryRuntime()
    out = {}
    pmap = driver.parse_project_map(cfg.get("project_map"))
    for key, (entry, row) in rows.items():
        built = driver.build_commit_events(rt, [row], project_map=pmap)
        require(len(built) == 1 and not rt._capture_truncated, "projection_unverified")
        event = built[0]
        item = dict(source_id=event["provenance"]["source_id"], kind=event["kind"],
                    t_start=event["t_start"], title=event["content"]["title"], body=event["content"]["text"])
        require(ref._entry(scope, item) == entry and event["privacy"]["tier"] in (privacy, "local_only"),
                "projection_mismatch")
        event["privacy"]["device_bound"] = True
        RawEventIn.model_validate(event)
        out[key] = event
    return out


def _missing(root, db, events, ensure):
    require(not db.execute("SELECT 1 FROM withdrawal_jobs LIMIT 1").fetchone(), "withdrawal_pending")
    archive = Archive(root, SOURCE, ensure)
    known = {ed.origin for ed in archive.latest(CONNECTOR).values()} | archive.revoked
    keys = set()
    for sid, in db.execute("SELECT source_id FROM raw_events WHERE source=?", (SOURCE,)):
        if sid:
            keys.add(sid.casefold())
    pending, old = {}, set()
    for key, event in events.items():
        ctx = event["context"]
        sha, repo = ctx["sha"], ctx["repo"]
        ids = {prefix + suffix for prefix in ("gh:commit:", f"gh:commit:{repo}:")
               for suffix in (sha[:7], sha[:12], sha)}
        if any(sid.casefold() in keys for sid in ids):
            continue
        fingerprints = {digest(SOURCE, CONNECTOR, sid) for sid in ids}
        if fingerprints & known or any(db.execute(
                "SELECT 1 FROM replay_tombstones WHERE key=? LIMIT 1", (fp,)).fetchone() for fp in fingerprints):
            continue
        sid = event["provenance"]["source_id"].casefold()
        require(sid not in old, "identity_conflict")
        old.add(sid)
        pending[key] = event
    require(archive.unchanged(), "archive_changed")
    return pending


class _Plan:
    def __repr__(self):
        return "<private in-memory recovery plan>"

    def _seal(self):
        return _identity([str(self.root), str(self.target), self.scope, self.account, self.stamps,
                          self.started, self.total, self.events, self.limits])

    def summary(self):
        return dict(since_ms=self.scope["since_ms"], through_ms=self.scope["through_ms"],
                    verified=self.total, excluded=self.total - len(self.events), missing=len(self.events),
                    confirmation=self.seal, limits=list(self.limits),
                    status="partial" if self.limits else "personal_snapshot")

    def ensure(self):
        require((_scope(self.root), _scope(self.target)) == self.stamps, "scope_changed")


def prepare(root, start, end, get=None, *, target_root=None, reference=None):
    plan = _Plan()
    plan.root = Path(root).absolute()
    plan.target = Path(target_root or root).absolute()
    plan.stamps = _scope(plan.root), _scope(plan.target)
    cfg = plan.stamps[0][0]
    require(cfg == plan.stamps[1][0] and plan.stamps[0][2] == plan.stamps[1][2], "scope_mismatch")
    plan.get = get or ref._PacedSearch(plan.ensure)
    rows, plan.account, plan.scope, plan.limits = _collect(cfg, start, end, plan.get, reference)
    plan.total = len(rows)
    events = _events(rows, cfg, plan.scope, plan.stamps[0][2])
    plan.ensure()
    with _read_index(plan.target) as db:
        db.execute("BEGIN")
        plan.events = _missing(plan.target, db, events, plan.ensure)
    plan.ensure()
    plan.started = time.monotonic()
    plan.seal = plan._seal()
    plan.consumed = False
    return plan


def apply(plan, hub, *, confirm):
    require(not plan.consumed and confirm == plan.seal == plan._seal(), "confirmation_required")
    require(not hub.read_only and not hub.in_memory and Path(hub.data_dir).resolve() == plan.target.resolve(),
            "wrong_target")
    plan.ensure()
    require(ref._account(plan.get, str(plan.account[0])) == plan.account, "account_changed")
    plan.ensure()
    require(0 <= time.monotonic() - plan.started < 180, "expired")
    plan.consumed = True
    # Do not hold the owner's sole SQLite writer for an entire busy month.
    # A pause or a concurrent delivery invalidates the remaining plan. A new
    # preview skips every previously committed item, including prior batches.
    events = copy.deepcopy(plan.events)
    keys = list(events)
    created = 0
    for start in range(0, len(keys), 16):
        batch = {k: events[k] for k in keys[start:start + 16]}
        plan.ensure()
        with hub.batch_write(), hub._tx() as db:
            pending = _missing(plan.target, db, batch, plan.ensure)
            require(pending == batch, "inventory_changed")
            plan.ensure()
            result = hub.ingest_batch(list(pending.values()))
            require(result["created"] == len(pending) and not result["updated"], "unexpected_existing")
            created += result["created"]
        if created < len(keys):
            time.sleep(0.05)
    return {"created": created, "updated": 0}
