"""Owner-only upstream audit. Run with the local Raw Memory Python outside sync.

Use GitHub REST directly. Do not call sync, read its checkpoints, enumerate the
Hub index, or request repository commit history. Nothing here is a plugin action.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from rm_plugin_sdk import build_capture_reference, now_ms, redact_inline_secrets

SOURCE = "dev.github"
CONNECTOR = "rawmemory-connector-github"
SEARCH = {
    "prs": ("type:pr author:", "updated", "issues"),
    "reviewed_prs": ("type:pr reviewed-by:", "updated", "issues"),
    "issues": ("type:issue author:", "updated", "issues"),
    "commits": ("author:", "committer-date", "commits"),
}
OTHERS = ("workflows", "releases", "stars")
MAX_SEARCH_REQUESTS = 48  # Per pass, with separate wall clock and rate limits.
REPO = r"[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9_.-]+"


class Blocked(Exception):
    """Only short, constant reasons may leave the command."""


def _require(condition, reason="invalid_response"):
    if not condition:
        raise Blocked(reason)


def _object(items):
    obj = dict(items)
    _require(len(obj) == len(items))
    return obj


def _positive(v):
    return type(v) is int and v > 0


def _stamp(raw):
    _require(isinstance(raw, str))
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    _require(parsed.tzinfo is not None)
    return int(parsed.timestamp() * 1000)


def _iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window(start, end):
    _require(type(start) is int and type(end) is int and 0 < start <= end <= now_ms()
             and end - start <= 90 * 86400_000, "invalid_window")
    # GitHub exposes second precision. Round inward, never widen the request.
    first, last = (start + 999) // 1000, end // 1000
    _require(first <= last, "empty_window")
    return _iso(first) + ".." + _iso(last)


def _selection(root):
    # Reuse host permission checks. No PluginRuntime, plugin process or writable Hub.
    from context_collectors.capture_audit import _Blocked
    from context_collectors.capture_integrity import _delivery
    from context_eval.plugin_manager import PluginManager
    from context_hub.atomic_io import read_regular_bytes_bounded
    from context_hub.cloud_files import local_file_stat, safe_directory
    _require(safe_directory(root), "unsafe_root")
    try:
        _delivery(root, SOURCE, CONNECTOR)
    except _Blocked:
        raise Blocked("disabled_or_paused") from None
    manager = PluginManager(root)
    installed = manager._plugin_dir(CONNECTOR) / "manifest.json"
    _require(local_file_stat(installed), "missing_plugin")
    manifest = manager._load_manifest(installed.parent)
    path = manager.resolve_config_path(manifest)
    _require(path == root / "plugin_configs" / (CONNECTOR + ".json"), "unknown_config")
    try:
        st = path.lstat()
    except FileNotFoundError:
        _require(manifest.version == "0.3.4", "unknown_defaults")
        cfg, stamp = {}, None
    else:
        _require(local_file_stat(path) and safe_directory(path.parent), "unsafe_config")
        raw, opened = read_regular_bytes_bounded(path, max_bytes=1024 * 1024)
        _require(os.path.samestat(st, opened), "scope_changed")
        cfg = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
        stamp = (opened.st_ino, opened.st_ctime_ns)
    _require(isinstance(cfg, dict), "invalid_config")
    info = installed.lstat()
    return cfg, (stamp, info.st_ino, info.st_ctime_ns, manifest.version)


def _request(args, body=None, capture_headers=None):
    env = {k: v for k, v in os.environ.items() if k in (
        "HOME", "PATH", "LANG", "LC_ALL", "USER", "TMPDIR", "XDG_CONFIG_HOME",
        "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
        "ALL_PROXY", "all_proxy",
    )}
    env.update(GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
    if capture_headers:
        args = ["--include", *args]
    try:
        r = subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "GET", *args],
                           input=(body or "").encode(), capture_output=True, check=False, timeout=20, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise Blocked("transport_unavailable") from None
    payload = r.stdout
    if capture_headers and payload.startswith(b"HTTP/"):
        pieces = re.split(br"\r?\n\r?\n", payload, maxsplit=1)
        _require(len(pieces) == 2)
        header, payload = pieces
        fields = {}
        for line in header.decode("latin-1").splitlines()[1:]:
            key, _, value = line.partition(":")
            fields[key.lower()] = value.strip()
        capture_headers(fields)
    if r.returncode:
        message = (r.stderr + payload[:2048]).lower()
        if b"rate limit" in message or b"429" in message:
            raise Blocked("rate_limited")
        if any(code in message for code in (b"401", b"403", b"404", b"422")):
            raise Blocked("access_unverified")
        raise Blocked("provider_unavailable")
    _require(len(payload) <= 32 * 1024 * 1024, "response_too_large")
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_object)
    except (ValueError, RecursionError):
        raise Blocked("invalid_response") from None


def _account(get, pin):
    obj = get(["user", "--jq", "{id:.id,login:.login}"])
    _require(isinstance(obj, dict) and _positive(obj.get("id"))
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", obj.get("login") or ""),
             "account_unverified")
    _require(not pin or pin == str(obj["id"]), "account_mismatch")
    return obj["id"], obj["login"]


def _fields(sid, kind, at, title, text):
    # Independent projection. Only share the SDK's privacy transformation and digest format.
    clean, _ = redact_inline_secrets(title.strip())
    body, _ = redact_inline_secrets(text.strip())
    return {"source_id": sid, "kind": kind, "t_start": at, "title": clean[:240], "body": body}


def _project(feed, row, user):
    _require(isinstance(row, dict))
    if feed != "reviewed_prs":
        author = row.get("author" if feed == "commits" else "user")
        _require(isinstance(author, dict) and _positive(author.get("id")) and author["id"] == user)
    if feed == "commits":
        repo = row["repository"]["full_name"]
        sha, commit = row["sha"], row["commit"]
        _require(re.fullmatch(REPO, repo) and re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", sha))
        at = _stamp(commit["committer"]["date"])
        lines = commit["message"].strip().splitlines()
        _require(lines)
        title, tail = lines[0].strip(), "\n".join(lines[1:]).strip()
        text = f"[{repo} commit {sha[:12]} · merged] {title}" + ("\n\n" + tail if tail else "")
        return _fields(f"gh:commit:{repo}:{sha[:12]}", "commit", at, f"Commit {sha[:7]}: {title}", text)
    prefix = "https://api.github.com/repos/"
    repo = row["repository_url"]
    _require(repo.startswith(prefix) and re.fullmatch(REPO, repo[len(prefix):]))
    repo = repo[len(prefix):]
    number, title, state = row["number"], row["title"].strip(), row["state"]
    _require(_positive(number) and title and state in ("open", "closed"))
    pr = feed != "issues"
    _require(("pull_request" in row) == pr)
    at = _stamp(row["updated_at"])
    sid = f"gh:{'pr' if pr else 'issue'}:{repo}#{number}"
    if state == "closed":
        # Matches the connector's immediate expiry of closed/merged work.
        return {"source_id": sid, "state": "expired", "t_start": at}
    _require("body" in row and (row["body"] is None or isinstance(row["body"], str)))
    body = (row["body"] or "").strip()
    if pr:
        _require(type(row.get("draft")) is bool)
    phase = "open/draft" if pr and row["draft"] else "open"
    lifecycle = "in_progress" if pr else "ticketed"
    text = f"[{repo} #{number} · {phase} · {lifecycle}] {title}" + ("\n\n" + body if body else "")
    return _fields(sid, "pull_request" if pr else "issue", at,
                   f"{'PR' if pr else 'Issue'} #{number}: {title}", text)


def _entry(scope, item):
    _require(scope["since_ms"] <= item["t_start"] <= scope["through_ms"], "outside_window")
    if item.get("state") == "expired":
        item = {"source_id": item["source_id"], "state": "expired"}
    entry = build_capture_reference(**scope, snapshot_ms=now_ms(), total=1, items=[item])["items"][0]
    return entry


def _search(feed, scope, account, get, budget, ranges=None):
    """Never advance unstable page offsets. Verify UTC-second partitions twice."""
    prefix, order, resource = SEARCH[feed]
    user, login = account
    first = (scope["since_ms"] + 999) // 1000
    last = scope["through_ms"] // 1000
    found, seen, limits, leaves = {}, set(), set(), []
    received = splits = 0

    def collect(low, high):
        nonlocal received, splits
        if not budget[0]:
            limits.add("budget")
            return None
        budget[0] -= 1
        query = prefix + login + " " + order + ":" + _iso(low) + ".." + _iso(high)
        try:
            result = get(["search/" + resource, "-F", "q=@-", "-f", "sort=" + order,
                          "-f", "order=desc", "-f", "per_page=100"], query)
        except Blocked as exc:
            if str(exc) not in {"transport_unavailable", "provider_unavailable", "access_unverified",
                                "rate_limited", "invalid_response", "response_too_large"}:
                raise
            limits.add(str(exc))
            return None
        if (not isinstance(result, dict) or type(result.get("total_count")) is not int
                or result["total_count"] < 0 or type(result.get("incomplete_results")) is not bool
                or not isinstance(result.get("items"), list) or len(result["items"]) > 100):
            limits.add("invalid_page")
            return None
        total, rows = result["total_count"], result["items"]
        incomplete = result["incomplete_results"]
        stamps = []
        for row in rows:
            try:
                date = row["commit"]["committer"]["date"] if feed == "commits" else row["updated_at"]
                stamp = _stamp(date) // 1000
                _require(low <= stamp <= high)
                stamps.append(stamp)
            except (KeyError, AttributeError, ValueError, TypeError, Blocked, OverflowError):
                limits.add("invalid_item")
                return None

        # A full sorted first page gives a safe boundary. Exclude the entire
        # oldest second and fetch it afresh with the next interval. The second
        # pass checks the exact subwindow total and identities independently.
        cut = None
        if (not incomplete and total > 100 and len(rows) == 100
                and stamps == sorted(stamps, reverse=True) and stamps[0] > stamps[-1]):
            cut = stamps[-1]
            rows = rows[:stamps.index(cut)]
        elif low < high and (incomplete or total > 100):
            splits += 1
            mid = (low + high) // 2
            left, right = collect(low, mid), collect(mid + 1, high)
            if None in (left, right):
                return None
            if not incomplete and left + right != total:
                limits.add("changed_total")
            return left + right
        else:
            if incomplete:
                limits.add("incomplete_results")
            if total > 100:
                limits.add("single_second_cap")
            if len(rows) != total:
                limits.add("page_length")
        leaves.append((low if cut is None else cut + 1, high))
        received += len(rows)
        for row in rows:
            try:
                item = _project(feed, row, user)
                entry = _entry(scope, item)
                key = entry["key"]
                if key in seen:
                    limits.add("duplicate")
                    found.pop(key, None)
                    continue
                seen.add(key)
                if len(item.get("body", "")) > 120000:
                    limits.add("content_truncated")
                found[key] = (entry, item["t_start"])
            except (KeyError, AttributeError, ValueError, TypeError, Blocked, OverflowError):
                limits.add("invalid_item")
        if cut is not None:
            splits += 1
            rest = collect(low, cut)
            if rest is None:
                return None
            if len(rows) + rest != total:
                limits.add("changed_total")
        return total

    totals = [collect(a, b) for a, b in (ranges or [(first, last)])]
    total = None if None in totals else sum(totals)
    if len(found) != total:
        limits.add("unreconciled_total")
    return found, {"total": total, "received": received, "limits": sorted(limits),
                   "splits": splits, "leaves": leaves if total is not None else []}


def _slug(repo):
    _require(isinstance(repo, str) and re.fullmatch(REPO, repo) and repo.split("/")[1] not in (".", ".."),
             "unsafe_repository")
    return repo


def _repos(cfg, account, get, limit):
    n = str(cfg.get("max_repos", "8")).strip()
    _require(n.isdecimal() and 1 <= int(n) <= 25, "invalid_config")
    maximum = int(n)
    names = cfg.get("repos", [])
    if isinstance(names, str):
        names = names.split(",") if names.strip() else []
    _require(isinstance(names, list), "invalid_config")
    chosen = {}

    def add(repo):
        slug = _slug(repo)
        chosen.setdefault(slug.casefold(), slug)

    if names:
        for raw in names:
            _require(isinstance(raw, str), "invalid_config")
            add(raw.strip().removesuffix(".git"))
        return list(chosen.values())[:maximum], ["repository_cap"] if len(chosen) > maximum else []

    # Match the connector's current selection in priority order. A windowed
    # history search cannot authorize a workflow lookup on a different repo.
    for feed, (prefix, order, resource) in SEARCH.items():
        if not cfg.get("sync_" + feed.removeprefix("reviewed_"), True):
            continue
        page = get(["search/" + resource, "-F", "q=@-", "-f", f"sort={order}",
                    "-f", "order=desc", "-f", f"per_page={limit}"], prefix + account[1])
        _require(page["incomplete_results"] is False and isinstance(page["items"], list)
                 and len(page["items"]) == min(limit, page["total_count"]), "discovery_incomplete")
        for row in page["items"]:
            if feed != "reviewed_prs":
                author = row["author" if feed == "commits" else "user"]
                _require(author["id"] == account[0], "discovery_identity")
            if feed == "commits":
                add(row["repository"]["full_name"])
            else:
                base = "https://api.github.com/repos/"
                _require(row["repository_url"].startswith(base), "unsafe_repository")
                add(row["repository_url"][len(base):])
            if len(chosen) >= maximum:
                return list(chosen.values()), ["dynamic_selection"]
    rows = get([f"user/repos?per_page={maximum}&sort=pushed&direction=desc&affiliation=owner,collaborator,organization_member"])
    _require(isinstance(rows, list) and len(rows) <= maximum)
    for row in rows:
        add(row["full_name"])
        if len(chosen) >= maximum:
            break
    return list(chosen.values()), ["dynamic_selection"]


def _aux_item(feed, row, repo):
    if feed == "stars":
        at = _stamp(row["starred_at"])
        obj = row["repo"]
        name = _slug(obj["full_name"])
        lang = (obj.get("language") or "").strip()
        desc = (obj.get("description") or "").strip()
        text = name + (f" ({lang})" if lang else "") + ("\n\n" + desc if desc else "")
        return _fields("gh:star:" + name, "star", at, "Star: " + name, text)
    _require(_positive(row.get("id")))
    if row.get("repository") is not None:
        actual = _slug(row["repository"]["full_name"])
        _require(actual.casefold() == repo.casefold())
        repo = actual
    if feed == "releases":
        _require(type(row.get("draft")) is bool and type(row.get("prerelease")) is bool)
        at = _stamp(row.get("published_at") or row.get("updated_at") or row.get("created_at"))
        sid = f'gh:release:{repo}#{row["id"]}'
        if not (row["draft"] or row["prerelease"]):
            return {"source_id": sid, "state": "expired", "t_start": at}
        tag = (row.get("tag_name") or "").strip()
        name = (row.get("name") or tag).strip()
        _require(tag or name)
        title = f"Release {tag}: {name}" if tag and tag != name else f"Release {name}"
        mode = "draft" if row["draft"] else "prerelease"
        text = f"[{repo} release {tag or name} · {mode} · submitted_review] {name}"
        target = (row.get("target_commitish") or "").strip()
        meta = [f"target={target}"] if target else []
        if row.get("assets"):
            meta.append("assets=" + str(len(row["assets"])))
        body = (row["body"] or "").strip()
        text += ("\n" + " · ".join(meta) if meta else "") + ("\n\n" + body if body else "")
        return _fields(sid, "release", at, title, text)

    at = _stamp(row.get("updated_at") or row.get("created_at"))
    sid = f'gh:workflow_run:{repo}#{row["id"]}'
    name = (row.get("name") or "Workflow").strip()
    display = (row.get("display_title") or name).strip()
    number = f' #{row["run_number"]}' if row.get("run_number") is not None else ""
    detail, lifecycle = row["status"], "in_progress"
    if detail == "completed":
        detail = row["conclusion"]
        _require(detail)
        if detail not in {"failure", "timed_out", "startup_failure", "action_required"} or at + 72 * 3600_000 <= now_ms():
            return {"source_id": sid, "state": "expired", "t_start": at}
        lifecycle = "blocked"
    title = f"CI {name}{number} ({detail}): {display}"
    text = f"[{repo} CI · {detail} · {lifecycle}] {name}{number}: {display}"
    meta = [k + "=" + v for k, v in (("branch", (row.get("head_branch") or "").strip()),
            ("commit", (row.get("head_sha") or "").strip().lower()[:7]),
            ("trigger", (row.get("event") or "").strip())) if v]
    return _fields(sid, "workflow_run", at, title, text + ("\n" + " · ".join(meta) if meta else ""))


def _aux_pass(feed, repos, get, scope, limit, scope_limits):
    # These feeds use the connector's bounded top-N endpoints. Never treat the
    # selection or a full response page as an exhaustive history.
    found, limits, seen, fetched = {}, set(scope_limits), set(), 0
    cap = limit if feed == "stars" else min(limit, 10)
    for repo in repos:
        try:
            if feed == "stars":
                rows = get([f"user/starred?per_page={cap}&sort=created&direction=desc",
                            "-H", "Accept: application/vnd.github.star+json"])
            elif feed == "releases":
                rows = get([f"repos/{repo}/releases?per_page={cap}"])
            else:
                response = get([f"repos/{repo}/actions/runs?per_page={cap}"])
                rows = response["workflow_runs"]
                _require(type(response["total_count"]) is int and len(rows) == min(response["total_count"], cap))
            _require(isinstance(rows, list) and len(rows) <= cap)
        except Blocked as exc:
            if str(exc) in {"scope_changed", "disabled_or_paused", "timeout"}:
                raise
            limits.add(str(exc))
            continue
        except (AttributeError, TypeError, KeyError):
            limits.add("invalid_page")
            continue
        if len(rows) == cap:
            limits.add("source_cap")
        fetched += len(rows)
        for row in rows:
            try:
                item = _aux_item(feed, row, repo)
                if not scope["since_ms"] <= item["t_start"] <= scope["through_ms"]:
                    continue
                entry = _entry(scope, item)
                key = entry["key"]
                if key in seen:
                    limits.add("duplicate")
                    found.pop(key, None)
                    continue
                seen.add(key)
                if len(item.get("body", "")) > 120000:
                    limits.add("content_truncated")
                found[key] = (entry, item["t_start"])
            except (AttributeError, ValueError, TypeError, KeyError, OverflowError, Blocked):
                limits.add("invalid_item")
    return found, {"total": len(found), "received": fetched, "limits": sorted(limits), "splits": 0}


def inventory(cfg, start, end, get, mode="personal"):
    _window(start, end)
    scope = {"source": SOURCE, "connector": CONNECTOR, "since_ms": start, "through_ms": end}
    for option in ("prs", "issues", "commits", *OTHERS):
        _require(type(cfg.get("sync_" + option, True)) is bool, "invalid_config")
    feeds = [f for f in SEARCH if cfg.get("sync_" + f.removeprefix("reviewed_"), True)]
    missing = [k for k in OTHERS if cfg.get("sync_" + k, True)]
    aux = [] if mode == "personal" else missing[:]
    if mode != "personal":
        missing = []
    if mode == "auxiliary":
        missing = feeds
        feeds = []
    selected = cfg.get("commit_repos", [])
    _require(isinstance(selected, list) and len(selected) <= 8 and all(
        isinstance(item, str) and re.fullmatch(REPO, item) and not item.casefold().endswith(".git")
        for item in selected), "invalid_config")
    if selected:
        missing.append("repository_history")
    _require(feeds or aux, "no_selected_feed")
    pin = cfg.get("expected_user_id", "")
    _require(isinstance(pin, str) and (not pin or re.fullmatch("[1-9][0-9]{0,19}", pin.strip())), "invalid_pin")
    limit = str(cfg.get("limit_per_kind", "30")).strip()
    _require(re.fullmatch("[0-9]{1,3}", limit) and 1 <= int(limit) <= 100, "invalid_limit")
    account = _account(get, pin.strip())
    passes = [{}, {}]
    budgets = [[MAX_SEARCH_REQUESTS], [MAX_SEARCH_REQUESTS]]
    for f in feeds:
        ranges = None
        for i in range(2):
            passes[i][f] = _search(f, scope, account, get, budgets[i], ranges)
            ranges = passes[i][f][1]["leaves"]
            _require(_account(get, pin.strip()) == account, "account_changed")
    selection = None
    if aux:
        for i in range(2):
            repos, issues = [], []
            if "workflows" in aux or "releases" in aux:
                repos, issues = _repos(cfg, account, get, int(limit))
                _require(selection is None or repos == selection, "repository_selection_changed")
                selection = repos
            for f in aux:
                passes[i][f] = _aux_pass(f, [""] if f == "stars" else repos, get, scope, int(limit),
                                         [] if f == "stars" else issues)
            _require(_account(get, pin.strip()) == account, "account_changed")
    feeds = feeds + aux
    by_feed, entries, conflicts = {}, {}, set()
    for feed in feeds:
        first, stats = passes[0][feed]
        second, other = passes[1][feed]
        limits = set(stats["limits"] + other["limits"])
        if first != second or stats["total"] != other["total"]:
            limits.add("unstable")
        stable = {key: value for key, value in first.items() if second.get(key) == value}
        by_feed[feed] = {"first": stats["total"], "second": other["total"], "stable": len(stable),
                             "beyond_sync_limit": max(0, len(stable) - int(limit)), "limits": sorted(limits),
                             "splits": stats["splits"] + other["splits"]}
        if feed in aux:
            by_feed[feed].pop("beyond_sync_limit")
            by_feed[feed].update(read_first=stats["received"], read_second=other["received"],
                                 repositories=len(selection or []) if feed != "stars" else None)
        for key, value in stable.items():
            if key in entries and value != entries[key]:
                conflicts.add(key)
            entries[key] = value
    for key in conflicts:
        del entries[key]
    complete = bool(entries) and not missing and not conflicts and all(not row["limits"] for row in by_feed.values())
    doc = build_capture_reference(**scope, snapshot_ms=now_ms(), total=len(entries), items=[])
    doc.update(complete=complete, items=[entries[k][0] for k in sorted(entries)])
    summary = {"status": "visible_snapshot" if complete and entries else "partial", "feeds": by_feed,
                   "unverified": missing, "conflicts": len(conflicts), "unique": len(entries),
                   "expired": sum(item.get("state") == "expired" for item in doc["items"])}
    return doc, summary


class _PacedSearch:
    """Keep each GET inside the search budget. Revalidate the scope during waits."""

    def __init__(self, check):
        self.check = check
        self.deadline = time.monotonic() + 390
        self.resume = 0
        self.waited = self.requests = 0

    def _get(self, *args):
        self.check()
        _require(time.monotonic() < self.deadline, "timeout")
        result = _request(*args)
        self.check()
        return result

    def _headers(self, headers):
        try:
            server = parsedate_to_datetime(headers["date"]).timestamp()
            remaining = int(headers["x-ratelimit-remaining"])
            seconds = int(headers["x-ratelimit-reset"]) - server
            if remaining == 0:
                self.resume = time.monotonic() + max(1, seconds + 1)
        except (KeyError, TypeError, ValueError, OverflowError):
            pass
        if headers.get("retry-after", "").isdigit():
            self.resume = max(self.resume, time.monotonic() + int(headers["retry-after"]))

    def __call__(self, args, body=None):
        if not args[0].startswith("search/"):
            return self._get(args, body)
        for attempt in range(3):
            delay = max(0, math.ceil(self.resume - time.monotonic()))
            for _ in range(delay):
                self.check()
                _require(time.monotonic() < self.deadline, "timeout")
                time.sleep(1)
                self.waited += 1
            self.resume = 0
            self.requests += 1
            try:
                return self._get(args, body, self._headers)
            except Blocked as exc:
                if str(exc) != "rate_limited" or attempt == 2:
                    raise
                if not self.resume:
                    self.resume = time.monotonic() + 60 * (attempt + 1)
        raise Blocked("rate_limited")


def audit(root, start, end, path, mode="personal"):
    from context_hub.cloud_files import safe_directory
    _window(start, end)
    _require(path.is_absolute() and safe_directory(path.parent) and not path.exists()
             and not path.is_symlink() and root.resolve() not in path.resolve().parents, "unsafe_output")
    cfg, stamp = _selection(root)

    def check():
        _require(_selection(root) == (cfg, stamp), "scope_changed")

    read = _PacedSearch(check)
    doc, summary = inventory(cfg, start, end, read, mode)
    summary.update(search_requests=read.requests, wait_seconds=read.waited)
    check()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fp:
        tmp = Path(fp.name)
        try:
            fp.write(json.dumps(doc, separators=(",", ":")).encode())
            fp.flush()
            os.fsync(fp.fileno())
            check()
            os.link(tmp, path)
        finally:
            tmp.unlink()
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--since-ms", type=int, required=True)
    parser.add_argument("--through-ms", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=["personal", "auxiliary", "all"], default="personal")
    args = parser.parse_args()
    try:
        summary = audit(args.data_dir, args.since_ms, args.through_ms, args.output, args.mode)
    except Blocked as exc:
        summary = {"status": "blocked", "reason": str(exc)}
    except (AttributeError, RuntimeError, ImportError, ValueError, TypeError, KeyError, OSError, OverflowError):
        summary = {"status": "blocked", "reason": "audit_failed"}
    print(json.dumps(summary, sort_keys=True))
    return {"visible_snapshot": 0, "partial": 1}.get(summary["status"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
