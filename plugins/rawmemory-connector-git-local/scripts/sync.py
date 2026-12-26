#!/usr/bin/env python3
"""Read-only local Git repository, worktree, commit & tag connector (`dev.git`).

v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 168`):
  - Uses `git --no-optional-locks` exclusively so background sync NEVER acquires
    `.git/index.lock` or interferes with active developer/agent sessions.
  - Scans ONLY explicitly configured `repo_paths` / `scan_roots` (skipping symlinks,
    `$HOME/.git`, and toolchain directories).
  - Never leaks raw personal `/Users/<name>/` home paths into event payloads or checkpoints.
  - Optionally enriches worktrees with read-only `orca worktree list --json` links
    (`linkedLinearIssue`, `linkedPR`, `workspaceStatus`) to bridge Local Git <-> Linear <-> GitHub.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    is_low_signal_empty,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-git-local"
SOURCE_NS = "dev.git"
DEFAULT_PRIVACY = "local_only"
TTL_7D_MS = 168 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
TTL_30D_MS = 30 * 86400 * 1000
REV_LIST_MAX_COUNT = 2000

_SKIP_SCAN_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache"})
_ISSUE_KEY_RE = re.compile(r"\b([A-Z]{2,8}-\d{1,6})\b")
_BRANCH_ISSUE_RE = re.compile(r"(?:^|[/_\-\s])([a-zA-Z]{2,8}-\d{1,6})(?:$|[/_\-\s])")
_NON_ISSUE_BRANCH_PREFIXES = frozenset(
    {
        "UTF", "HTTP", "HTTPS", "NODE", "SHA", "MD", "RC", "BETA", "ALPHA",
        "PHASE", "STEP", "PR", "PY", "ISO", "RFC", "API", "UI", "UX", "CI",
        "CD", "OS", "DB", "SQL", "CSS", "HTML", "JSON", "YAML", "XML", "TLS",
        "SSL", "SSH", "TCP", "UDP", "DNS", "IP", "IPV", "MAC", "IOS", "ARM",
    }
)
_SUPPORTED_REMOTE_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"})
_REMOTE_SLUG_RE = re.compile(
    r"(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$",
    re.I,
)
_PRERELEASE_RE = re.compile(r"(?:[-._+])(?:alpha|beta|rc|pre|preview|dev|canary)(?:\b|[0-9._-])", re.I)
_STAT_FILES_RE = re.compile(r"(\d+)\s+files?\s+changed")
_STAT_INS_RE = re.compile(r"(\d+)\s+insertions?\(\+\)")
_STAT_DEL_RE = re.compile(r"(\d+)\s+deletions?\(-\)")
_DEFAULT_BRANCH_NAMES = frozenset({"main", "master", "trunk", "develop"})


def parse_project_map(raw: Any) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            ks = str(k or "").strip().lower()
            vs = str(v or "").strip()
            if ks and vs:
                mapping[ks] = vs
        return mapping
    for entry in parse_csv_list(raw):
        if "=" in entry:
            k, v = entry.split("=", 1)
            ks = k.strip().lower()
            vs = v.strip()
            if ks and vs:
                mapping[ks] = vs
    return mapping


def parse_remote_repo(raw_url: str) -> Tuple[str, str]:
    """Extract credential-free `(host, owner/repo)` from HTTPS or SSH git remote URL."""
    s = str(raw_url or "").strip()
    if not s:
        return "", ""
    # Strip any embedded userinfo (https://user:pass@host/...)
    s = re.sub(r"^(https?://)[^/@\s]+@", r"\1", s)
    match = _REMOTE_SLUG_RE.search(s)
    if match:
        return match.group(1).lower(), match.group(2).removesuffix(".git")
    return "", ""


def normalize_remote_repo(raw_url: str) -> str:
    """Extract credential-free `owner/repo` from HTTPS or SSH git remote URL."""
    return parse_remote_repo(raw_url)[1]


def _build_remote_locator(remote_host: str, remote_repo: str, kind: str, ref: str) -> Optional[str]:
    """Build a host-accurate web locator for GitHub, GitLab, Bitbucket, or Codeberg remotes."""
    repo = str(remote_repo or "").strip()
    clean_ref = str(ref or "").strip()
    if not repo or not clean_ref:
        return None
    host = str(remote_host or "github.com").strip().lower()
    if host not in _SUPPORTED_REMOTE_HOSTS:
        return None
    enc_ref = urllib.parse.quote(clean_ref, safe="/")
    if host == "gitlab.com":
        if kind == "tree":
            return f"https://gitlab.com/{repo}/-/tree/{enc_ref}"
        if kind == "commit":
            return f"https://gitlab.com/{repo}/-/commit/{enc_ref}"
        if kind == "tag":
            return f"https://gitlab.com/{repo}/-/tags/{enc_ref}"
    elif host == "bitbucket.org":
        if kind == "tree":
            return f"https://bitbucket.org/{repo}/src/{enc_ref}"
        if kind == "commit":
            return f"https://bitbucket.org/{repo}/commits/{enc_ref}"
        if kind == "tag":
            return f"https://bitbucket.org/{repo}/src/{enc_ref}"
    elif host == "codeberg.org":
        if kind == "tree":
            return f"https://codeberg.org/{repo}/src/branch/{enc_ref}"
        if kind == "commit":
            return f"https://codeberg.org/{repo}/commit/{enc_ref}"
        if kind == "tag":
            return f"https://codeberg.org/{repo}/releases/tag/{enc_ref}"
    else:
        if kind == "tree":
            return f"https://github.com/{repo}/tree/{enc_ref}"
        if kind == "commit":
            return f"https://github.com/{repo}/commit/{enc_ref}"
        if kind == "tag":
            return f"https://github.com/{repo}/releases/tag/{enc_ref}"
    return None


def _resolve_project_hint(project_map: Dict[str, str], *, remote_repo: str, repo_name: str) -> str:
    short_remote = remote_repo.split("/")[-1] if "/" in remote_repo else remote_repo
    for cand in (remote_repo, short_remote, repo_name):
        low = str(cand or "").strip().lower()
        if low and low in project_map:
            return project_map[low]
    return remote_repo or repo_name


def _extract_issue_anchors(*texts: str, branch: str = "", explicit_keys: Sequence[str] = ()) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()

    def _add(k: str) -> None:
        clean = str(k or "").strip().upper()
        if clean and re.match(r"^[A-Z][A-Z0-9]{0,9}-\d{1,6}$", clean):
            anc = f"issue:{clean}"
            if anc not in seen:
                seen.add(anc)
                out.append(anc)

    for key in explicit_keys:
        _add(key)
    for text in texts:
        if text:
            for m in _ISSUE_KEY_RE.finditer(text):
                _add(m.group(1))
    if branch:
        for m in _BRANCH_ISSUE_RE.finditer(branch):
            raw_key = m.group(1).upper()
            if raw_key.split("-", 1)[0] not in _NON_ISSUE_BRANCH_PREFIXES:
                _add(raw_key)
    return out[:12]


def _git(repo_dir: Path, args: Sequence[str], timeout_s: float = 5.0) -> Tuple[int, str, str]:
    return run_cmd_safe(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo_dir), *args],
        timeout_s=timeout_s,
    )


def _is_home_dir(path: Path) -> bool:
    try:
        resolved = path.resolve()
        if resolved == Path.home().resolve():
            return True
    except OSError:
        pass
    parts = [p for p in path.parts if p not in ("/", "\\")]
    return len(parts) <= 1 or (len(parts) == 2 and parts[0].lower() in ("users", "home"))


def _repo_common_key(repo_dir: Path) -> Tuple[str, Path]:
    """Resolve git common-dir so linked sibling worktrees deduplicate into one repository."""
    rc, out, _ = _git(repo_dir, ["rev-parse", "--git-common-dir"])
    if rc == 0 and out.strip():
        raw_common = Path(out.strip())
        common_path = raw_common if raw_common.is_absolute() else (repo_dir / raw_common)
        try:
            common_resolved = common_path.resolve()
            return str(common_resolved), common_resolved
        except OSError:
            pass
    resolved = repo_dir.resolve()
    return str(resolved), resolved


def discover_local_repos(repo_paths: Sequence[str], scan_roots: Sequence[str], max_repos: int = 30) -> Tuple[List[Path], List[str]]:
    """Resolve user-configured repo paths & bounded 2-level scan_roots without following symlinks."""
    found: List[Path] = []
    seen_common: Set[str] = set()
    notes: List[str] = []

    def _register(candidate: Path) -> None:
        if len(found) >= max_repos:
            return
        if candidate.is_symlink() or not candidate.is_dir():
            return
        if _is_home_dir(candidate):
            return
        dot_git = candidate / ".git"
        if not dot_git.exists():
            return
        try:
            real_dir = candidate.resolve()
        except OSError:
            return
        common_key, _ = _repo_common_key(real_dir)
        if common_key in seen_common:
            return
        seen_common.add(common_key)
        found.append(real_dir)

    for raw in repo_paths:
        p = Path(raw).expanduser()
        if p.is_symlink() or not p.is_dir() or not (p / ".git").exists():
            notes.append("repo_unavailable")
            continue
        _register(p)

    for raw_root in scan_roots:
        root = Path(raw_root).expanduser()
        if root.is_symlink() or not root.is_dir():
            notes.append("scan_root_unavailable")
            continue
        if (root / ".git").exists():
            _register(root)
            continue
        try:
            level1 = sorted(root.iterdir(), key=lambda x: x.name)
        except OSError:
            notes.append("scan_root_unreadable")
            continue
        for child in level1:
            if len(found) >= max_repos:
                break
            if child.is_symlink() or not child.is_dir() or child.name in _SKIP_SCAN_DIRS or child.name.startswith("."):
                continue
            if (child / ".git").exists():
                _register(child)
                continue
            try:
                level2 = sorted(child.iterdir(), key=lambda x: x.name)
            except OSError:
                continue
            for grand in level2:
                if len(found) >= max_repos:
                    break
                if grand.is_symlink() or not grand.is_dir() or grand.name in _SKIP_SCAN_DIRS or grand.name.startswith("."):
                    continue
                if (grand / ".git").exists():
                    _register(grand)

    return found, sorted(set(notes))


def query_orca_worktrees(timeout_s: float = 8.0) -> Tuple[Dict[str, Dict[str, Any]], Optional[str]]:
    """Read-only lookup of Orca worktrees keyed by resolved absolute path (in RAM only)."""
    if not shutil.which("orca"):
        return {}, None
    rc, out, _err = run_cmd_safe(["orca", "worktree", "list", "--limit", "200", "--json"], timeout_s=timeout_s)
    if rc != 0:
        return {}, "orca_unavailable"
    try:
        parsed = json.loads(out)
    except ValueError:
        return {}, "orca_invalid_response"
    if not isinstance(parsed, dict) or parsed.get("ok") is False:
        return {}, "orca_unavailable"
    result = parsed.get("result")
    items = result.get("worktrees") if isinstance(result, dict) else []
    by_path: Dict[str, Dict[str, Any]] = {}
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_path = str(item.get("path") or "").strip()
            if not raw_path:
                continue
            try:
                norm_path = str(Path(raw_path).expanduser().resolve())
            except OSError:
                norm_path = raw_path
            by_path[norm_path] = item
    return by_path, None


def _detect_default_branch(repo_dir: Path) -> str:
    rc, out, _ = _git(repo_dir, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc == 0 and out.strip():
        ref = out.strip()
        return ref.split("/", 1)[1] if "/" in ref else ref
    for cand in ("main", "master"):
        rc2, _, _ = _git(repo_dir, ["show-ref", "--verify", "--quiet", f"refs/heads/{cand}"])
        if rc2 == 0:
            return cand
    return "main"


def _parse_porcelain_counts(status_out: str) -> Tuple[int, int, int]:
    staged = 0
    modified = 0
    untracked = 0
    for line in status_out.splitlines():
        if len(line) < 2:
            continue
        x, y = line[0], line[1]
        if x == "?" and y == "?":
            untracked += 1
        else:
            if x not in (" ", "?"):
                staged += 1
            if y not in (" ", "?"):
                modified += 1
    return staged, modified, untracked


def _ahead_behind(repo_dir: Path, default_branch: str) -> Tuple[int, int, str]:
    for ref in ("@{u}", f"origin/{default_branch}"):
        rc, out, _ = _git(repo_dir, ["rev-list", "--left-right", "--count", f"{ref}...HEAD"])
        if rc == 0 and out.strip():
            parts = out.strip().split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                return int(parts[1]), int(parts[0]), ref
    return 0, 0, ""


def inspect_local_repo(
    repo_dir: Path,
    *,
    days_back: int = 14,
    max_commits: int = 20,
    max_tags: int = 10,
    max_worktrees: int = 64,
    sync_worktrees: bool = True,
    sync_commits: bool = True,
    sync_tags: bool = True,
    orca_by_path: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Inspect a single local Git repository strictly read-only."""
    rc_top, top_out, _ = _git(repo_dir, ["rev-parse", "--show-toplevel"])
    if rc_top != 0 or not top_out.strip():
        return None
    top_path = Path(top_out.strip()).resolve()
    _, common_path = _repo_common_key(top_path)
    repo_name = common_path.parent.name if common_path.name == ".git" else top_path.name
    inspect_notes: List[str] = []

    rc_rem, rem_out, _ = _git(top_path, ["remote", "get-url", "origin"])
    remote_host, remote_repo = parse_remote_repo(rem_out.strip()) if rc_rem == 0 else ("", "")
    default_branch = _detect_default_branch(top_path)

    orca_map = orca_by_path or {}
    worktrees: List[Dict[str, Any]] = []
    if sync_worktrees:
        rc_wt, wt_out, _ = _git(top_path, ["worktree", "list", "--porcelain"])
        wt_paths: List[Tuple[Path, str, str, bool]] = []
        if rc_wt == 0 and wt_out.strip():
            cur_path: Optional[Path] = None
            cur_head = ""
            cur_branch = ""
            cur_bare = False
            for line in [*wt_out.splitlines(), ""]:
                if not line.strip():
                    if cur_path is not None and not cur_bare:
                        wt_paths.append((cur_path, cur_head, cur_branch, len(wt_paths) == 0))
                    cur_path, cur_head, cur_branch, cur_bare = None, "", "", False
                elif line.startswith("worktree "):
                    cur_path = Path(line[len("worktree ") :].strip())
                elif line.startswith("HEAD "):
                    cur_head = line[len("HEAD ") :].strip()
                elif line.startswith("branch "):
                    ref = line[len("branch ") :].strip()
                    cur_branch = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
                elif line.strip() == "bare":
                    cur_bare = True
        else:
            rc_br, br_out, _ = _git(top_path, ["rev-parse", "--abbrev-ref", "HEAD"])
            rc_hd, hd_out, _ = _git(top_path, ["rev-parse", "HEAD"])
            wt_paths.append((top_path, hd_out.strip() if rc_hd == 0 else "", br_out.strip() if rc_br == 0 else "HEAD", True))

        if len(wt_paths) > max_worktrees:
            inspect_notes.append(f"worktrees_truncated:{len(wt_paths) - max_worktrees}")

        for wt_path, head_sha, branch, is_main in wt_paths[:max_worktrees]:
            if wt_path.is_symlink() or not wt_path.is_dir():
                continue
            rc_st, st_out, _ = _git(wt_path, ["status", "--porcelain=v1", "-unormal"])
            status_unknown = rc_st != 0
            if status_unknown:
                staged, modified, untracked = 0, 0, 0
                if "worktree_status_unavailable" not in inspect_notes:
                    inspect_notes.append("worktree_status_unavailable")
            else:
                staged, modified, untracked = _parse_porcelain_counts(st_out)
            ahead, behind, upstream_ref = _ahead_behind(wt_path, default_branch)
            rc_sub, sub_out, _ = _git(wt_path, ["log", "-1", "--format=%cI\x1f%s"])
            head_date = ""
            head_subject = ""
            if rc_sub == 0 and "\x1f" in sub_out:
                head_date, head_subject = sub_out.strip().split("\x1f", 1)
            try:
                wt_resolved = str(wt_path.resolve())
            except OSError:
                wt_resolved = str(wt_path)
            orca_info = orca_map.get(wt_resolved) or {}
            linked_linear = ""
            raw_lin = orca_info.get("linkedLinearIssue")
            if isinstance(raw_lin, dict):
                linked_linear = str(raw_lin.get("identifier") or raw_lin.get("key") or "").strip()
            elif isinstance(raw_lin, str):
                linked_linear = raw_lin.strip()
            linked_pr = orca_info.get("linkedPR") if isinstance(orca_info.get("linkedPR"), dict) else None
            worktrees.append(
                {
                    "worktree_name": wt_path.name,
                    "is_main_worktree": is_main,
                    "branch": branch or "detached",
                    "head_sha": head_sha,
                    "head_subject": head_subject.strip(),
                    "head_date": head_date.strip(),
                    "staged": staged,
                    "modified": modified,
                    "untracked": untracked,
                    "status_unknown": status_unknown,
                    "ahead": ahead,
                    "behind": behind,
                    "upstream_ref": upstream_ref,
                    "workspace_status": str(orca_info.get("workspaceStatus") or "").strip(),
                    "is_archived": bool(orca_info.get("isArchived")),
                    "linked_linear_issue": linked_linear,
                    "linked_pr_number": linked_pr.get("number") if linked_pr else None,
                    "linked_pr_url": str(linked_pr.get("url") or "").strip() if linked_pr else "",
                }
            )

    # Compute exact unpushed commit SHAs and remote default-branch containment once
    has_remote_refs = False
    unpushed_checked = False
    unpushed_shas: Set[str] = set()
    default_branch_checked = False
    not_on_default_shas: Set[str] = set()
    if sync_commits or sync_tags:
        rc_rem_refs, rem_refs_out, _ = _git(top_path, ["for-each-ref", "--count=1", "refs/remotes/origin"])
        has_remote_refs = rc_rem_refs == 0 and bool(rem_refs_out.strip())
        if has_remote_refs:
            rev_cap = max(REV_LIST_MAX_COUNT, max_commits * 20)
            rc_unp, unp_out, _ = _git(
                top_path,
                ["rev-list", f"--max-count={rev_cap + 1}", "--branches", "--tags", "--not", "--remotes=origin"],
            )
            if rc_unp == 0:
                unp_lines = [ln.strip() for ln in unp_out.splitlines() if ln.strip()]
                if len(unp_lines) <= rev_cap:
                    unpushed_checked = True
                    unpushed_shas = set(unp_lines)
            remote_default_ref = f"refs/remotes/origin/{default_branch}"
            rc_def_ref, _, _ = _git(top_path, ["show-ref", "--verify", "--quiet", remote_default_ref])
            if rc_def_ref == 0:
                rc_non_def, non_def_out, _ = _git(
                    top_path,
                    ["rev-list", f"--max-count={rev_cap + 1}", "--branches", "--tags", "--not", remote_default_ref],
                )
                if rc_non_def == 0:
                    non_def_lines = [ln.strip() for ln in non_def_out.splitlines() if ln.strip()]
                    if len(non_def_lines) <= rev_cap:
                        default_branch_checked = True
                        not_on_default_shas = set(non_def_lines)

    commits: List[Dict[str, Any]] = []
    if sync_commits:
        rc_log, log_out, _ = _git(
            top_path,
            [
                "log",
                "--branches",
                f"-n{max_commits}",
                f"--since={days_back}.days",
                "--date=iso-strict",
                "--shortstat",
                "--format=__RM_COMMIT__\x1f%H\x1f%an\x1f%aI\x1f%cI\x1f%D\x1f%s",
            ],
        )
        if rc_log == 0 and log_out.strip():
            cur: Optional[Dict[str, Any]] = None
            for line in log_out.splitlines():
                if line.startswith("__RM_COMMIT__\x1f"):
                    if cur is not None:
                        commits.append(cur)
                    parts = line.split("\x1f", 6)
                    if len(parts) == 7:
                        sha = parts[1].strip()
                        cur = {
                            "sha": sha,
                            "author_name": parts[2].strip(),
                            "author_date": parts[3].strip(),
                            "committer_date": parts[4].strip(),
                            "refs": parts[5].strip(),
                            "subject": parts[6].strip(),
                            "files_changed": 0,
                            "insertions": 0,
                            "deletions": 0,
                            "pushed_to_origin": (has_remote_refs and unpushed_checked and sha not in unpushed_shas),
                            "on_default_branch": (default_branch_checked and sha not in not_on_default_shas),
                        }
                    else:
                        cur = None
                elif cur is not None and "changed" in line:
                    fm = _STAT_FILES_RE.search(line)
                    im = _STAT_INS_RE.search(line)
                    dm = _STAT_DEL_RE.search(line)
                    if fm:
                        cur["files_changed"] = int(fm.group(1))
                    if im:
                        cur["insertions"] = int(im.group(1))
                    if dm:
                        cur["deletions"] = int(dm.group(1))
            if cur is not None:
                commits.append(cur)

    tags: List[Dict[str, Any]] = []
    if sync_tags:
        rc_tag, tag_out, _ = _git(
            top_path,
            [
                "for-each-ref",
                "--sort=-creatordate",
                f"--count={max_tags}",
                "--format=%(refname:short)\x1f%(objectname)\x1f%(*objectname)\x1f%(creatordate:iso-strict)\x1f%(contents:subject)",
                "refs/tags",
            ],
        )
        if rc_tag == 0 and tag_out.strip():
            for line in tag_out.splitlines():
                parts = line.split("\x1f", 4)
                if len(parts) >= 4 and parts[0].strip():
                    obj_sha = parts[1].strip()
                    deref_sha = parts[2].strip() or obj_sha
                    pushed_tag = bool(has_remote_refs and unpushed_checked and deref_sha and deref_sha not in unpushed_shas)
                    tags.append(
                        {
                            "tag": parts[0].strip(),
                            "sha": deref_sha[:12],
                            "full_sha": deref_sha,
                            "date": parts[3].strip(),
                            "subject": parts[4].strip() if len(parts) > 4 else "",
                            "pushed_to_origin": pushed_tag,
                        }
                    )

    return {
        "repo_name": repo_name,
        "remote_host": remote_host,
        "remote_repo": remote_repo,
        "default_branch": default_branch,
        "worktrees": worktrees,
        "commits": commits,
        "tags": tags,
        "notes": inspect_notes,
    }


def build_repo_events(
    rt: PluginRuntime,
    repo_snapshot: Dict[str, Any],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    events: List[Dict[str, Any]] = []
    counts = {"worktrees": 0, "commits": 0, "tags": 0}
    now = now_override if now_override is not None else now_ms()
    pmap = project_map or {}

    repo_name = str(repo_snapshot.get("repo_name") or "").strip()
    remote_host = str(repo_snapshot.get("remote_host") or "").strip().lower()
    remote_repo = str(repo_snapshot.get("remote_repo") or "").strip()
    default_branch = str(repo_snapshot.get("default_branch") or "main").strip()
    if not repo_name and not remote_repo:
        return events, counts

    repo_id = (remote_repo or repo_name).lower()
    proj_hint = _resolve_project_hint(pmap, remote_repo=remote_repo, repo_name=repo_name)
    base_repo_anchors = [f"repo:{remote_repo.lower()}"] if remote_repo else []

    # 1. Worktrees / active branches
    for wt in repo_snapshot.get("worktrees") or []:
        if not isinstance(wt, dict):
            continue
        branch = str(wt.get("branch") or "HEAD").strip()
        wt_name = str(wt.get("worktree_name") or repo_name).strip()
        head_sha = str(wt.get("head_sha") or "").strip()
        short_sha = head_sha[:12].lower() if head_sha else ""
        head_subject = str(wt.get("head_subject") or "").strip()
        staged = int(wt.get("staged") or 0)
        modified = int(wt.get("modified") or 0)
        untracked = int(wt.get("untracked") or 0)
        ahead = int(wt.get("ahead") or 0)
        behind = int(wt.get("behind") or 0)
        is_archived = bool(wt.get("is_archived"))
        ws_status = str(wt.get("workspace_status") or "").strip()
        linked_linear = str(wt.get("linked_linear_issue") or "").strip().upper()
        linked_pr_num = wt.get("linked_pr_number")
        linked_pr_url = str(wt.get("linked_pr_url") or "").strip()

        dirty_total = staged + modified + untracked
        is_default = branch in _DEFAULT_BRANCH_NAMES or branch == default_branch
        sid = f"git:worktree:{repo_id}:{branch}" if wt.get("is_main_worktree") else f"git:worktree:{repo_id}:{wt_name}:{branch}"
        t_start = parse_iso_to_ms(wt.get("head_date"), 0) or rt.first_seen_ms(sid, now)

        if is_archived:
            state = "archived"
            work_lifecycle = "closed"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low"
        elif wt.get("status_unknown") or dirty_total > 0 or ahead > 0 or not is_default:
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_7D_MS
            signal_hint = "high"
        else:
            state = "merged"
            work_lifecycle = "merged"
            valid_until = min(t_start, now - 1000)
            signal_hint = "normal"

        bits = [f"branch={branch}", f"lifecycle={work_lifecycle}"]
        if wt.get("status_unknown"):
            bits.append("status=unknown")
        elif dirty_total > 0:
            bits.append(f"dirty={dirty_total} (staged={staged}, modified={modified}, untracked={untracked})")
        else:
            bits.append("clean")
        if ahead or behind:
            bits.append(f"ahead={ahead}/behind={behind}")
        if linked_linear:
            bits.append(f"issue={linked_linear}")
        if linked_pr_num is not None:
            bits.append(f"pr=#{linked_pr_num}")
        if ws_status:
            bits.append(f"workspace={ws_status}")
        if short_sha:
            bits.append(f"head={short_sha[:7]}")
        text = f"[Local Git · {remote_repo or repo_name}] {' · '.join(bits)}"
        if head_subject:
            text += f"\nHEAD: {head_subject}"

        anchors = [
            *base_repo_anchors,
            f"branch:{repo_id}@{branch}",
            *_extract_issue_anchors(head_subject, branch=branch, explicit_keys=[linked_linear] if linked_linear else []),
        ]
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        events.append(
            rt.make_event(
                kind="worktree",
                t_start=t_start,
                source_id=sid,
                title=f"Git [{repo_name}]: {branch} ({state})",
                text=text,
                project=proj_hint,
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["git", "worktree", state, work_lifecycle, *(["dirty"] if dirty_total > 0 else [])],
                context={
                    "repo": remote_repo or repo_name,
                    "repo_name": repo_name,
                    "worktree_name": wt_name,
                    "branch": branch,
                    "default_branch": default_branch,
                    "head_sha": head_sha,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "staged_count": staged,
                    "modified_count": modified,
                    "untracked_count": untracked,
                    "has_uncommitted": dirty_total > 0,
                    "ahead": ahead,
                    "behind": behind,
                    "has_unpushed": ahead > 0,
                    "is_main_worktree": bool(wt.get("is_main_worktree")),
                    "workspace_status": ws_status or None,
                    "linked_issue": linked_linear or None,
                    "linked_pr_number": linked_pr_num,
                    "linked_pr_url": linked_pr_url or None,
                },
                anchors=anchors,
                locator=linked_pr_url or _build_remote_locator(remote_host, remote_repo, "tree", branch),
                content_hash_extra={
                    "branch": branch,
                    "head_sha": short_sha,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "dirty": (staged, modified, untracked),
                    "ahead": ahead,
                    "behind": behind,
                    "ws_status": ws_status,
                    "linked_linear": linked_linear,
                    "linked_pr_num": linked_pr_num,
                },
            )
        )
        counts["worktrees"] += 1

    # 2. Recent local commits (durable history, never enters live_state)
    for cm in repo_snapshot.get("commits") or []:
        if not isinstance(cm, dict):
            continue
        sha = str(cm.get("sha") or "").strip()
        subject = str(cm.get("subject") or "").strip()
        if not sha or not subject:
            continue
        short_sha = sha[:12].lower()
        pushed = bool(cm.get("pushed_to_origin"))
        on_default_branch = bool(cm.get("on_default_branch"))
        merged_to_default = pushed and on_default_branch
        files_changed = int(cm.get("files_changed") or 0)
        insertions = int(cm.get("insertions") or 0)
        deletions = int(cm.get("deletions") or 0)
        author_name = str(cm.get("author_name") or "unknown").strip() or "unknown"
        refs = str(cm.get("refs") or "").strip()
        work_lifecycle = "merged" if merged_to_default else "in_progress"
        sid = f"git:commit:{repo_id}:{short_sha}"
        t_start = (
            parse_iso_to_ms(cm.get("committer_date") or cm.get("author_date"), 0)
            or rt.first_seen_ms(sid, now)
        )
        stat_str = f"{files_changed} files (+{insertions}/-{deletions})" if files_changed else ""
        if merged_to_default:
            sync_label = "pushed/merged"
        elif pushed:
            sync_label = "pushed-branch"
        else:
            sync_label = "local-only"
        text = f"[Local Commit · {remote_repo or repo_name} · {short_sha[:7]} · {sync_label}] {subject}"
        if stat_str:
            text += f"\ndiffstat: {stat_str}"
        if refs:
            text += f"\nrefs: {refs}"
        if is_low_signal_empty(subject, text):
            continue

        anchors = [
            *base_repo_anchors,
            f"commit:{short_sha}",
            *_extract_issue_anchors(subject, branch=refs),
        ]
        events.append(
            rt.make_event(
                kind="commit",
                t_start=t_start,
                source_id=sid,
                title=f"Local Commit {short_sha[:7]} ({repo_name}): {subject}",
                text=text,
                actor=author_name,
                project=proj_hint,
                project_hint=proj_hint,
                signal_hint="high" if not pushed else "normal",
                tags=["git", "commit", work_lifecycle, *(["unpushed"] if not pushed else ["pushed"])],
                context={
                    "repo": remote_repo or repo_name,
                    "repo_name": repo_name,
                    "commit_sha": sha,
                    "short_sha": short_sha,
                    "work_lifecycle": work_lifecycle,
                    "pushed_to_origin": pushed,
                    "on_default_branch": on_default_branch,
                    "files_changed": files_changed,
                    "insertions": insertions,
                    "deletions": deletions,
                    "refs": refs,
                },
                anchors=anchors,
                locator=_build_remote_locator(remote_host, remote_repo, "commit", sha) if pushed else None,
                content_hash_extra={
                    "sha": short_sha,
                    "pushed": pushed,
                    "on_default_branch": on_default_branch,
                    "work_lifecycle": work_lifecycle,
                    "stat": (files_changed, insertions, deletions),
                },
            )
        )
        counts["commits"] += 1

    # 3. Local Git tags (local git tags alone never prove production release)
    for tg in repo_snapshot.get("tags") or []:
        if not isinstance(tg, dict):
            continue
        tag = str(tg.get("tag") or "").strip()
        if not tag:
            continue
        sha = str(tg.get("sha") or "").strip()
        short_sha = sha[:12].lower() if sha else ""
        subject = str(tg.get("subject") or "").strip()
        pushed = bool(tg.get("pushed_to_origin"))
        sid = f"git:tag:{repo_id}:{tag}"
        t_start = parse_iso_to_ms(tg.get("date"), 0) or rt.first_seen_ms(sid, now)
        is_pre = bool(_PRERELEASE_RE.search(tag))
        if is_pre and pushed:
            state = "prerelease"
            work_lifecycle = "submitted_review"
            valid_until = (max(t_start, now) + TTL_14D_MS) if (now - t_start) <= TTL_30D_MS else min(t_start, now - 1000)
        elif is_pre:
            state = "local_tag"
            work_lifecycle = "in_progress"
            valid_until = t_start + TTL_7D_MS
        else:
            # Stable local tags record a tagged commit (`merged`), NEVER claiming `released` without remote release proof.
            state = "tagged" if pushed else "local_tag"
            work_lifecycle = "merged"
            valid_until = min(t_start, now - 1000)

        sync_tag_lbl = "pushed" if pushed else "local-only"
        text = f"[Local Tag · {remote_repo or repo_name}@{tag} · {sync_tag_lbl} · {work_lifecycle}]" + (
            f" {subject}" if subject else ""
        )
        anchors = [
            *base_repo_anchors,
            f"release:{repo_id}@{tag}",
            *_extract_issue_anchors(subject),
        ]
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        events.append(
            rt.make_event(
                kind="release_tag",
                t_start=t_start,
                source_id=sid,
                title=f"Git Tag {tag} ({repo_name})",
                text=text,
                project=proj_hint,
                project_hint=proj_hint,
                signal_hint="high" if pushed else "normal",
                valid_until=valid_until,
                tags=["git", "tag", state, work_lifecycle, *(["pushed"] if pushed else ["local_only"])],
                context={
                    "repo": remote_repo or repo_name,
                    "repo_name": repo_name,
                    "tag_name": tag,
                    "release_tag": tag,
                    "commit_sha": sha,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "is_prerelease": is_pre,
                    "pushed_to_origin": pushed,
                    "local_tag_only": True,
                },
                anchors=anchors,
                locator=_build_remote_locator(remote_host, remote_repo, "tag", tag) if pushed else None,
                content_hash_extra={
                    "tag": tag,
                    "sha": short_sha,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "pushed": pushed,
                },
            )
        )
        counts["tags"] += 1

    return events, counts


def build_closed_worktree_event(
    rt: PluginRuntime,
    prior: Dict[str, Any],
    *,
    now_override: Optional[int] = None,
) -> Dict[str, Any]:
    """Emit a terminal closure event when a previously live worktree/branch switches or is removed."""
    now = now_override if now_override is not None else now_ms()
    sid = str(prior.get("sid") or "")
    repo = str(prior.get("repo") or "").strip()
    repo_name = str(prior.get("repo_name") or repo or "repo").strip()
    branch = str(prior.get("branch") or "HEAD").strip()
    proj = str(prior.get("project") or repo or repo_name).strip()
    repo_id = repo.lower() if repo else repo_name.lower()
    anchors = [f"branch:{repo_id}@{branch}"]
    if "/" in repo:
        anchors.append(f"repo:{repo.lower()}")
    return rt.make_event(
        kind="worktree",
        t_start=now,
        source_id=sid,
        title=f"Git [{repo_name}]: {branch} (closed)",
        text=f"[Local Git · {repo or repo_name}] branch={branch} · lifecycle=closed · worktree switched or removed",
        project=proj,
        project_hint=proj,
        signal_hint="low",
        valid_until=now - 1000,
        tags=["git", "worktree", "closed"],
        context={
            "repo": repo or repo_name,
            "repo_name": repo_name,
            "branch": branch,
            "state": "closed",
            "work_lifecycle": "closed",
            "has_uncommitted": False,
            "has_unpushed": False,
        },
        anchors=anchors,
        content_hash_extra={"branch": branch, "state": "closed", "work_lifecycle": "closed"},
    )


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "repo_paths": [],
            "scan_roots": [],
            "sync_worktrees": True,
            "sync_commits": True,
            "sync_tags": True,
            "sync_orca_worktrees": True,
            "project_map": [],
            "days_back": "14",
            "max_commits_per_repo": "20",
            "max_tags_per_repo": "10",
            "max_worktrees_per_repo": "64",
        }
    )
    pmap = parse_project_map(cfg.get("project_map"))

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "git_local_sample.json").read_text(encoding="utf-8"))
        events: List[Dict[str, Any]] = []
        for repo_snap in sample.get("repos") or []:
            evs, _ = build_repo_events(rt, repo_snap, project_map=pmap)
            events.extend(evs)
        ingest = rt.post_events(events[: rt.rate_cap])
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    if not shutil.which("git"):
        rt.emit_summary(
            status="cli_missing",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["未检测到 git CLI。"],
        )
        return 0

    repo_paths = parse_csv_list(cfg.get("repo_paths"))
    scan_roots = parse_csv_list(cfg.get("scan_roots"))
    if not repo_paths and not scan_roots:
        rt.emit_summary(
            status="degraded",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=["no_repos_configured"],
        )
        return 0

    try:
        days_back = max(1, min(90, int(str(cfg.get("days_back") or "14").strip())))
    except ValueError:
        days_back = 14
    try:
        max_commits = max(1, min(100, int(str(cfg.get("max_commits_per_repo") or "20").strip())))
    except ValueError:
        max_commits = 20
    try:
        max_tags = max(1, min(50, int(str(cfg.get("max_tags_per_repo") or "10").strip())))
    except ValueError:
        max_tags = 10
    try:
        max_worktrees = max(1, min(200, int(str(cfg.get("max_worktrees_per_repo") or "64").strip())))
    except ValueError:
        max_worktrees = 64

    repos, notes = discover_local_repos(repo_paths, scan_roots)
    if not repos:
        rt.emit_summary(
            status="degraded",
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=notes or ["no_accessible_repos"],
        )
        return 0

    orca_by_path: Dict[str, Dict[str, Any]] = {}
    if cfg.get("sync_orca_worktrees") is True:
        orca_by_path, orca_note = query_orca_worktrees()
        if orca_note:
            notes.append(orca_note)

    checkpoint = rt.load_checkpoint()
    raw_prev_wt = checkpoint.get("active_worktrees")
    next_active_wt: Dict[str, Dict[str, Dict[str, Any]]] = (
        {
            str(rk): {str(sk): dict(sv) for sk, sv in rv.items() if isinstance(sv, dict)}
            for rk, rv in raw_prev_wt.items()
            if isinstance(rv, dict)
        }
        if isinstance(raw_prev_wt, dict)
        else {}
    )
    previous = dict(next_active_wt)
    want_worktrees = cfg.get("sync_worktrees") is True

    events = []
    totals = {"repos": 0, "worktrees": 0, "commits": 0, "tags": 0, "closed_worktrees": 0}
    run_now = now_ms()
    for repo_dir in repos:
        snap = inspect_local_repo(
            repo_dir,
            days_back=days_back,
            max_commits=max_commits,
            max_tags=max_tags,
            max_worktrees=max_worktrees,
            sync_worktrees=want_worktrees,
            sync_commits=cfg.get("sync_commits") is True,
            sync_tags=cfg.get("sync_tags") is True,
            orca_by_path=orca_by_path,
        )
        if snap is None:
            notes.append("repo_inspect_failed")
            continue
        snap_notes = snap.get("notes") or []
        for n_item in snap_notes:
            if n_item not in notes:
                notes.append(n_item)
        evs, c = build_repo_events(rt, snap, project_map=pmap, now_override=run_now)
        events.extend(evs)
        totals["repos"] += 1
        totals["worktrees"] += c["worktrees"]
        totals["commits"] += c["commits"]
        totals["tags"] += c["tags"]

        # Reconcile previously live worktrees for this repo so switched/removed branches expire immediately.
        if want_worktrees and not any(str(n).startswith("worktrees_truncated:") for n in snap_notes):
            repo_key = (str(snap.get("remote_repo") or snap.get("repo_name") or "")).lower()
            if repo_key:
                curr_live: Dict[str, Dict[str, Any]] = {}
                curr_all_wt_sids: Set[str] = set()
                for ev in evs:
                    if ev.get("kind") != "worktree":
                        continue
                    sid = str((ev.get("provenance") or {}).get("source_id") or "")
                    if not sid:
                        continue
                    curr_all_wt_sids.add(sid)
                    ev_ctx = ev.get("context") or {}
                    if ev_ctx.get("work_lifecycle") == "in_progress":
                        curr_live[sid] = {
                            "sid": sid,
                            "repo": str(ev_ctx.get("repo") or ""),
                            "repo_name": str(ev_ctx.get("repo_name") or ""),
                            "branch": str(ev_ctx.get("branch") or ""),
                            "project": str(ev.get("project") or ""),
                        }
                prev_for_repo = next_active_wt.get(repo_key) or {}
                for old_sid, prior_meta in prev_for_repo.items():
                    if old_sid not in curr_all_wt_sids:
                        events.append(build_closed_worktree_event(rt, prior_meta, now_override=run_now))
                        totals["closed_worktrees"] += 1
                next_active_wt[repo_key] = curr_live

    submitted_events, page_after = rt.bounded_page(events, checkpoint)
    truncated_count = 0
    if len(events) > rt.rate_cap:
        truncated_count = len(events) - rt.rate_cap
        notes.append(f"rate_cap_truncated:{truncated_count}")
        sub_totals = {"repos": totals["repos"], "worktrees": 0, "commits": 0, "tags": 0, "closed_worktrees": 0}
        for ev in submitted_events:
            k = ev.get("kind")
            if k == "worktree":
                if (ev.get("context") or {}).get("state") == "closed":
                    sub_totals["closed_worktrees"] += 1
                else:
                    sub_totals["worktrees"] += 1
            elif k == "commit":
                sub_totals["commits"] += 1
            elif k == "release_tag":
                sub_totals["tags"] += 1
        totals = sub_totals

    hard_notes = [n for n in notes if not n.startswith(("rate_cap_truncated:", "worktrees_truncated:"))]
    if page_after:
        sent = {ev["provenance"]["source_id"] for ev in submitted_events if ev["kind"] == "worktree"}
        for repo_key, target in next_active_wt.items():
            prior = previous.get(repo_key, {})
            next_active_wt[repo_key] = {
                **{sid: meta for sid, meta in prior.items() if sid not in sent},
                **{sid: meta for sid, meta in target.items() if sid in sent},
            }
    ingest = rt.post_events(submitted_events)
    rt.save_checkpoint(
        {
            "page_after": page_after,
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if hard_notes or page_after else now_ms(),
            "counts": totals,
            "active_worktrees": next_active_wt,
        }
    )
    extra: Dict[str, Any] = {"counts": totals}
    if truncated_count > 0:
        extra["truncated_count"] = truncated_count
    rt.emit_summary(status="degraded" if hard_notes else "ok", ingest=ingest, notes=notes, extra=extra)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
