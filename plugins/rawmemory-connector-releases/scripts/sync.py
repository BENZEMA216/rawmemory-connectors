#!/usr/bin/env python3
"""Deployment, store review & release lifecycle connector (`dev.releases`).

v2 Context Contract (`consumption_mode: hybrid`, `default_ttl_hours: 336`):
  - Answers the final mile of "Is this actually shipped and live for users?" across:
      1. GitHub Deployments & Environment Statuses (`gh api`)
      2. Vercel Deployments (`vercel ls --format json`)
      3. App Store Connect / TestFlight Review & Release Status (`asc` CLI)
      4. Local Release Manifests / Pipeline Receipts (`*.json`)
  - Zero hardcoded tokens: relies strictly on user-authenticated official CLIs or
    local manifest files. Missing or unauthenticated optional CLIs degrade cleanly
    without blocking other enabled release sources.
  - Clearly distinguishes `in_progress`, `blocked` (failed/rejected), `submitted_review`
    (TestFlight / App Store review / prerelease), `deployed_preview` (preview only),
    `deployed` (target unknown) and `released` (verified production target).
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rm_plugin_sdk import (  # noqa: E402
    PluginRuntime,
    _read_regular,
    iter_files_limited,
    now_ms,
    parse_csv_list,
    parse_iso_to_ms,
    run_cmd_safe,
    sha256_text,
)

PLUGIN_ID = "rawmemory-connector-releases"
SOURCE_NS = "dev.releases"
DEFAULT_PRIVACY = "local_only"
MAX_LOCAL_MANIFEST_BYTES = 4 * 1024 * 1024  # 4 MiB
# Include both attribution and mapping in the update fingerprint. Older
# syncs labeled status reports as owner events, even with identical text.
_REPORTER = "automation"
TTL_24H_MS = 24 * 3600 * 1000
TTL_72H_MS = 72 * 3600 * 1000
TTL_14D_MS = 336 * 3600 * 1000
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
_DEPLOY_ID_RE = re.compile(r"^[0-9]{1,20}$")
_VERCEL_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ASC_APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ISSUE_KEY_RE = re.compile(r"\b([A-Z]{2,8}-\d{1,6})\b")

_ASC_READY_STATES = frozenset({"READY_FOR_SALE", "READY_FOR_DISTRIBUTION"})
_ASC_REVIEW_STATES = frozenset(
    {
        "WAITING_FOR_REVIEW",
        "IN_REVIEW",
        "WAITING_FOR_BETA_REVIEW",
        "IN_BETA_REVIEW",
    }
)
_ASC_BLOCKED_STATES = frozenset(
    {
        "REJECTED",
        "METADATA_REJECTED",
        "DEVELOPER_REJECTED",
        "INVALID_BINARY",
        "INVALID",
        "FAILED",
        "PROCESSING_EXCEPTION",
        "BETA_REJECTED",
        "MISSING_COMPLIANCE",
        "MISSING_EXPORT_COMPLIANCE",
    }
)
_ASC_CLOSED_STATES = frozenset({"REMOVED_FROM_SALE", "DEVELOPER_REMOVED_FROM_SALE", "EXPIRED", "COMPLETED", "REPLACED_WITH_NEW_VERSION"})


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


def _resolve_project_hint(project_map: Dict[str, str], *candidates: str) -> Optional[str]:
    for cand in candidates:
        low = str(cand or "").strip().lower()
        if low and low in project_map:
            return project_map[low]
        if "/" in low:
            short = low.split("/")[-1]
            if short in project_map:
                return project_map[short]
    for cand in candidates:
        clean = str(cand or "").strip()
        if clean:
            return clean
    return None


def _extract_issue_anchors(*texts: str) -> List[str]:
    found: List[str] = []
    seen = set()
    for text in texts:
        for m in _ISSUE_KEY_RE.finditer(text or ""):
            key = f"issue:{m.group(1).upper()}"
            if key not in seen:
                seen.add(key)
                found.append(key)
    return found[:12]


_PRODUCTION = {"production", "prod", "live"}
_PREVIEW = {"preview", "staging", "stage", "qa", "test", "testing", "sandbox", "dev", "development",
            "local", "uat", "beta", "canary", "review", "preprod", "pre-prod"}


def _successful_deployment(environment: str, *, release: bool = True) -> str:
    """Success proves deployment. Only a known target proves preview or production."""
    name = environment.strip().casefold()
    if name in _PREVIEW:
        return "deployed_preview"
    return "released" if name in _PRODUCTION and release else "deployed"


def build_github_deployment_events(
    rt: PluginRuntime,
    items: Sequence[Dict[str, Any]],
    *,
    repo_override: str = "",
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    pmap = project_map or {}

    for it in items:
        if not isinstance(it, dict):
            continue
        repo = str(it.get("repo") or it.get("repository") or repo_override or "").strip()
        dep_id = it.get("id")
        env = str(it.get("environment") or "").strip() or "unknown"
        ref = str(it.get("ref") or "").strip()
        sha = str(it.get("sha") or "").strip()
        short_sha = sha[:12].lower() if sha else ""
        raw_state = str(it.get("state") or it.get("status") or "pending").strip().lower()
        desc = str(it.get("description") or "").strip()
        env_url = str(it.get("environment_url") or it.get("target_url") or it.get("url") or "").strip()
        sid = (
            f"release:gh_deploy:{repo}#{dep_id}"
            if repo and dep_id is not None
            else f"release:gh_deploy:{sha256_text(f'{repo}:{env}:{sha or ref}')[:20]}"
        )
        t_start = (
            parse_iso_to_ms(it.get("updated_at") or it.get("created_at"), 0)
            or rt.first_seen_ms(sid, now)
        )
        is_prod = env.lower() in _PRODUCTION

        if raw_state in {"success", "active", "deployed"}:
            state = work_lifecycle = _successful_deployment(env)
            valid_until = min(t_start, now - 1000)
            signal_hint = "high" if is_prod else "normal"
        elif raw_state in {"failure", "failed", "error"}:
            state = "failed"
            work_lifecycle = "blocked"
            # Point-in-time deployment failure expires 72h after the attempt rather than renewing forever.
            valid_until = t_start + TTL_72H_MS
            signal_hint = "high"
        elif raw_state in {"inactive"}:
            state = "closed"
            work_lifecycle = "closed"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low"
        else:
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_24H_MS
            signal_hint = "normal"

        proj_hint = _resolve_project_hint(pmap, repo)
        title = f"Deploy {repo or 'app'} -> {env} ({state})"
        bits = [f"provider=github", f"env={env}", f"state={raw_state}", f"lifecycle={work_lifecycle}"]
        if ref:
            bits.append(f"ref={ref}")
        if short_sha:
            bits.append(f"commit={short_sha[:7]}")
        if env_url:
            bits.append(f"url={env_url}")
        text = f"[Deployment · {repo or 'app'}] {' · '.join(bits)}" + (f"\n\n{desc}" if desc else "")

        anchors = [f"deploy:{env.lower()}:{(proj_hint or repo or 'app').lower()}", *_extract_issue_anchors(desc, ref)]
        if repo and _REPO_SLUG_RE.match(repo):
            anchors.append(f"repo:{repo.lower()}")
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        out.append(
            rt.make_event(
                actor=_REPORTER,
                kind="deployment",
                t_start=t_start,
                source_id=sid,
                title=title,
                text=text,
                project=proj_hint or "releases",
                project_hint=proj_hint,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["release", "deployment", "github", env.lower(), work_lifecycle],
                context={
                    "provider": "github",
                    "repo": repo,
                    "deployment_id": dep_id,
                    "environment": env,
                    "is_production": is_prod,
                    "ref": ref,
                    "commit_sha": sha,
                    "state": state,
                    "raw_state": raw_state,
                    "work_lifecycle": work_lifecycle,
                    "environment_url": env_url,
                },
                anchors=anchors,
                locator=env_url or None,
                content_hash_extra={
                    "actor": _REPORTER,
                    "project_hint": proj_hint,
                    "env": env,
                    "raw_state": raw_state,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "sha": short_sha,
                    "env_url": env_url,
                },
            )
        )
    return out


def build_vercel_deployment_events(
    rt: PluginRuntime,
    items: Sequence[Dict[str, Any]],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    pmap = project_map or {}

    for it in items:
        if not isinstance(it, dict):
            continue
        uid = str(it.get("uid") or it.get("id") or "").strip()
        name = str(it.get("name") or it.get("project") or "").strip()
        url_raw = str(it.get("url") or "").strip()
        url = url_raw if url_raw.startswith(("http://", "https://")) else (f"https://{url_raw}" if url_raw else "")
        if not name and not uid and not url:
            continue
        custom = it.get("customEnvironment") or it.get("custom_environment")
        if isinstance(custom, dict):
            custom = custom.get("slug") or custom.get("name")
        target = str(it.get("target") or custom or it.get("environment") or "").strip().lower() or "unknown"
        raw_state = str(it.get("readyState") or it.get("state") or "UNKNOWN").strip().upper()
        meta = it.get("meta") if isinstance(it.get("meta"), dict) else {}
        git_org = str(meta.get("githubCommitOrg") or "").strip()
        git_repo = str(meta.get("githubCommitRepo") or "").strip()
        repo = f"{git_org}/{git_repo}" if git_org and git_repo else str(it.get("repo") or "").strip()
        branch = str(meta.get("githubCommitRef") or it.get("branch") or "").strip()
        sha = str(meta.get("githubCommitSha") or it.get("sha") or "").strip()
        short_sha = sha[:12].lower() if sha else ""
        commit_msg = str(meta.get("githubCommitMessage") or it.get("commitMessage") or "").strip()

        sid = f"release:vercel:{uid or sha256_text(f'{name}:{url}:{short_sha}')[:20]}"
        t_start = (
            parse_iso_to_ms(it.get("ready") or it.get("createdAt") or it.get("created"), 0)
            or rt.first_seen_ms(sid, now)
        )
        is_prod = target in _PRODUCTION

        if raw_state == "READY":
            state = work_lifecycle = _successful_deployment(target)
            valid_until = min(t_start, now - 1000)
            signal_hint = "high" if is_prod else "normal"
        elif raw_state in {"ERROR", "FAILED"}:
            state = "failed"
            work_lifecycle = "blocked"
            # Point-in-time build/deploy error expires 72h after occurrence.
            valid_until = t_start + TTL_72H_MS
            signal_hint = "high"
        elif raw_state in {"CANCELED", "CANCELLED"}:
            state = "canceled"
            work_lifecycle = "canceled"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low"
        else:
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_24H_MS
            signal_hint = "normal"

        proj_hint = _resolve_project_hint(pmap, name, repo)
        title = f"Vercel [{name or proj_hint}] {target} ({state})"
        bits = [f"provider=vercel", f"env={target}", f"state={raw_state}", f"lifecycle={work_lifecycle}"]
        if branch:
            bits.append(f"branch={branch}")
        if short_sha:
            bits.append(f"commit={short_sha[:7]}")
        if url:
            bits.append(f"url={url}")
        text = f"[Vercel Deployment · {name or proj_hint}] {' · '.join(bits)}"
        if commit_msg:
            text += f"\n\n{commit_msg}"

        anchors = [f"deploy:{target}:{(proj_hint or name).lower()}", *_extract_issue_anchors(commit_msg, branch)]
        if repo and _REPO_SLUG_RE.match(repo):
            anchors.append(f"repo:{repo.lower()}")
        if branch:
            anchors.append(f"branch:{repo.lower()}@{branch}" if repo else f"branch:{branch}")
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        out.append(
            rt.make_event(
                actor=_REPORTER,
                kind="deployment",
                t_start=t_start,
                source_id=sid,
                title=title,
                text=text,
                project=proj_hint or name or "releases",
                project_hint=proj_hint or name,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["release", "deployment", "vercel", target, work_lifecycle],
                context={
                    "provider": "vercel",
                    "deployment_id": uid,
                    "vercel_project": name,
                    "repo": repo,
                    "branch": branch,
                    "commit_sha": sha,
                    "environment": target,
                    "is_production": is_prod,
                    "state": state,
                    "raw_state": raw_state,
                    "work_lifecycle": work_lifecycle,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "actor": _REPORTER,
                    "project_hint": proj_hint,
                    "target": target,
                    "raw_state": raw_state,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "sha": short_sha,
                    "url": url,
                },
            )
        )
    return out


def build_appstore_events(
    rt: PluginRuntime,
    items: Sequence[Dict[str, Any]],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    pmap = project_map or {}

    for it in items:
        if not isinstance(it, dict):
            continue
        app_name = str(it.get("app_name") or it.get("appName") or it.get("name") or "").strip()
        bundle_id = str(it.get("bundle_id") or it.get("bundleId") or "").strip()
        app_id = str(it.get("app_id") or it.get("appId") or "").strip()
        platform = str(it.get("platform") or "IOS").strip().upper()
        version = str(it.get("version") or it.get("versionString") or "").strip()
        build_num = str(it.get("build") or it.get("buildNumber") or "").strip()
        channel = str(it.get("channel") or "app_store").strip().lower()
        raw_state = str(it.get("state") or it.get("appStoreState") or it.get("processingState") or "").strip().upper()
        facet = str(it.get("facet") or ("upload" if channel == "testflight" else "version"))
        record_id = str(it.get("upstream_id") or "").strip()
        independent = facet in {"internal", "external", "review", "beta_review", "submission"}
        if not (app_name or bundle_id or app_id) or not (version or build_num or record_id):
            continue

        key_app = bundle_id or app_id or app_name.lower()
        ver_key = f"{version}({build_num})" if (version and build_num and channel == "testflight") else (version or build_num)
        if independent or not ver_key:
            ver_key = f"{facet}:{sha256_text(record_id or ver_key)[:24]}"
        sid = f"release:asc:{key_app}:{platform.lower()}:{channel}:{ver_key}"
        t_start = (
            parse_iso_to_ms(it.get("updated_at") or it.get("updatedAt") or it.get("created_at") or it.get("createdDate"), 0)
            or rt.first_seen_ms(sid, now)
        )

        expired = it.get("expired") is True
        if expired:
            state, work_lifecycle = "expired", "closed"
            valid_until, signal_hint = min(t_start, now - 1000), "low"
        elif raw_state in _ASC_READY_STATES:
            # The dashboard has no region-level availability receipt.
            state, work_lifecycle = "ready_for_distribution", "in_progress"
            valid_until, signal_hint = max(t_start, now) + TTL_14D_MS, "normal"
        elif raw_state in _ASC_BLOCKED_STATES:
            state = "rejected"
            work_lifecycle = "blocked"
            valid_until = t_start + TTL_72H_MS
            signal_hint = "high"
        elif raw_state in _ASC_REVIEW_STATES:
            state = "waiting_for_review" if "WAITING" in raw_state else "in_review"
            work_lifecycle = "submitted_review"
            valid_until = max(t_start, now) + TTL_14D_MS
            signal_hint = "high"
        elif raw_state in _ASC_CLOSED_STATES:
            state = "closed"
            work_lifecycle = "closed"
            valid_until = min(t_start, now - 1000)
            signal_hint = "low"
        else:
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_14D_MS
            signal_hint = "normal"

        proj_hint = _resolve_project_hint(pmap, bundle_id, app_name, app_id)
        notes_text = str(it.get("release_notes") or it.get("whatsNew") or "").strip()
        repo = str(it.get("repo") or "").strip()
        display = f"v{version}" if version else (f"build {build_num}" if build_num else facet)
        title = f"App Store [{app_name or bundle_id or app_id}] {display} ({state if expired else raw_state or state})"
        bits = [
            f"provider=app_store_connect",
            f"channel={channel}",
            f"facet={facet}",
            f"platform={platform}",
            f"version={version or '-'}",
            f"build={build_num or '-'}",
            f"state={raw_state or state}",
            f"lifecycle={work_lifecycle}",
        ]
        if bundle_id:
            bits.append(f"bundle={bundle_id}")
        text = f"[Store Release · {app_name or bundle_id}] {' · '.join(bits)}" + (f"\n\n{notes_text}" if notes_text else "")

        anchors = [
            *([f"release:{(proj_hint or key_app).lower()}@{version}"] if version else []),
            *_extract_issue_anchors(notes_text),
        ]
        if bundle_id:
            anchors.append(f"bundle:{bundle_id.lower()}")
        if repo and _REPO_SLUG_RE.match(repo):
            anchors.append(f"repo:{repo.lower()}")

        out.append(
            rt.make_event(
                actor=_REPORTER,
                kind="release",
                t_start=t_start,
                source_id=sid,
                title=title,
                text=text,
                project=proj_hint or app_name or "releases",
                project_hint=proj_hint or app_name,
                signal_hint=signal_hint,
                valid_until=valid_until,
                tags=["release", "app_store", channel, platform.lower(), work_lifecycle],
                context={
                    "provider": "app_store_connect",
                    "channel": channel,
                    "facet": facet,
                    "upstream_id": record_id,
                    "build_id": str(it.get("build_id") or "").strip(),
                    "expired": expired,
                    "distribution_ready": raw_state in _ASC_READY_STATES and not expired,
                    "availability_verified": False,
                    "app_name": app_name,
                    "app_id": app_id,
                    "bundle_id": bundle_id,
                    "platform": platform,
                    "version": version,
                    "release_tag": f"v{version}" if version and not version.startswith("v") else version,
                    "build_number": build_num,
                    "environment": channel,
                    "state": state,
                    "raw_state": raw_state,
                    "work_lifecycle": work_lifecycle,
                    "repo": repo,
                },
                anchors=anchors,
                locator=str(it.get("url") or "").strip() or None,
                content_hash_extra={
                    "actor": _REPORTER,
                    "project_hint": proj_hint,
                    "raw_state": raw_state,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "build": build_num,
                    "version": version,
                    "channel": channel,
                    "facet": facet,
                    "upstream_id": record_id,
                    "build_id": str(it.get("build_id") or "").strip(),
                    "expired": expired,
                },
            )
        )
    return out


def build_manifest_release_events(
    rt: PluginRuntime,
    items: Sequence[Dict[str, Any]],
    *,
    project_map: Optional[Dict[str, str]] = None,
    now_override: Optional[int] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = now_override if now_override is not None else now_ms()
    pmap = project_map or {}

    for it in items:
        if not isinstance(it, dict):
            continue
        version = str(it.get("version") or it.get("tag") or it.get("tag_name") or "").strip()
        project_raw = str(it.get("project") or it.get("name") or it.get("repo") or "").strip()
        if not version or not project_raw:
            continue
        repo = str(it.get("repo") or "").strip()
        env = str(it.get("environment") or "").strip() or "unknown"
        sha = str(it.get("commit_sha") or it.get("sha") or it.get("commit") or "").strip()
        short_sha = sha[:12].lower() if sha else ""
        raw_status = str(it.get("status") or it.get("state") or "unknown").strip().lower()
        notes = str(it.get("notes") or it.get("summary") or "").strip()
        url = str(it.get("url") or it.get("release_url") or "").strip()
        artifacts = it.get("artifacts") if isinstance(it.get("artifacts"), list) else []

        sid = f"release:manifest:{project_raw.lower()}:{version}"
        t_start = (
            parse_iso_to_ms(it.get("published_at") or it.get("created_at") or it.get("timestamp"), 0)
            or rt.first_seen_ms(sid, now)
        )

        is_prod = env.lower() in _PRODUCTION

        if raw_status in {"released", "published", "live", "ready_for_sale"}:
            state = work_lifecycle = _successful_deployment(env)
            valid_until = min(t_start, now - 1000)
        elif raw_status in {"deployed", "ready", "active"}:
            state = work_lifecycle = _successful_deployment(env, release=False)
            valid_until = min(t_start, now - 1000)
        elif raw_status in {"deployed_preview", "staged"}:
            state = "deployed_preview"
            work_lifecycle = "deployed_preview"
            valid_until = min(t_start, now - 1000)
        elif raw_status in {"submitted_review", "prerelease", "draft", "in_review", "waiting_for_review"}:
            state = raw_status
            work_lifecycle = "submitted_review"
            valid_until = max(t_start, now) + TTL_14D_MS
        elif raw_status in {"failed", "error", "rejected", "blocked"}:
            state = "failed"
            work_lifecycle = "blocked"
            valid_until = t_start + TTL_72H_MS
        else:
            state = "in_progress"
            work_lifecycle = "in_progress"
            valid_until = max(t_start, now) + TTL_72H_MS

        proj_hint = _resolve_project_hint(pmap, project_raw, repo)
        title = f"Release {project_raw} {version} ({state})"
        bits = [f"provider=manifest", f"env={env}", f"version={version}", f"state={raw_status}", f"lifecycle={work_lifecycle}"]
        if short_sha:
            bits.append(f"commit={short_sha[:7]}")
        if artifacts:
            bits.append(f"artifacts={len(artifacts)}")
        text = f"[Release Manifest · {project_raw}] {' · '.join(bits)}" + (f"\n\n{notes}" if notes else "")

        anchors = [
            f"release:{(proj_hint or project_raw).lower()}@{version}",
            *_extract_issue_anchors(notes),
        ]
        if repo and _REPO_SLUG_RE.match(repo):
            anchors.append(f"repo:{repo.lower()}")
        if short_sha:
            anchors.append(f"commit:{short_sha}")

        out.append(
            rt.make_event(
                actor=_REPORTER,
                kind="release",
                t_start=t_start,
                source_id=sid,
                title=title,
                text=text,
                project=proj_hint or project_raw,
                project_hint=proj_hint or project_raw,
                signal_hint="high",
                valid_until=valid_until,
                tags=["release", "manifest", env.lower(), work_lifecycle],
                context={
                    "provider": "release_manifest",
                    "repo": repo,
                    "environment": env,
                    "is_production": is_prod,
                    "version": version,
                    "release_tag": version,
                    "commit_sha": sha,
                    "artifacts_count": len(artifacts),
                    "state": state,
                    "raw_state": raw_status,
                    "work_lifecycle": work_lifecycle,
                    "url": url,
                },
                anchors=anchors,
                locator=url or None,
                content_hash_extra={
                    "actor": _REPORTER,
                    "project_hint": proj_hint,
                    "version": version,
                    "raw_status": raw_status,
                    "state": state,
                    "work_lifecycle": work_lifecycle,
                    "sha": short_sha,
                    "artifacts_count": len(artifacts),
                },
            )
        )
    return out


def _classify_error(rc: int, out: str, err: str) -> str:
    combined = f"{err}\n{out}".lower()
    if rc == 124:
        return "timeout"
    if "rate limit" in combined or "429" in combined:
        return "rate_limited"
    if any(
        tok in combined
        for tok in ("not logged", "login", "unauthorized", "401", "no credentials", "authentication", "bad credentials")
    ):
        return "auth_required"
    if "403" in combined or "forbidden" in combined:
        return "permission_denied"
    return "unavailable"


def _query_github_deployments(repos: Sequence[str], max_repos: int) -> Tuple[List[Dict[str, Any]], List[str]]:
    if not shutil.which("gh"):
        return [], ["github_cli_missing"]
    target_repos: List[str] = [r for r in repos if _REPO_SLUG_RE.match(r)][:max_repos]
    notes: List[str] = []
    if not target_repos:
        rc, out, err = run_cmd_safe(
            ["gh", "api", f"user/repos?per_page={max_repos}&sort=pushed&direction=desc&affiliation=owner,collaborator,organization_member"],
            timeout_s=15.0,
        )
        if rc != 0:
            return [], [f"github_{_classify_error(rc, out, err)}"]
        try:
            rows = json.loads(out)
            if isinstance(rows, list):
                for row in rows:
                    fn = str((row or {}).get("full_name") or "").strip()
                    if fn and _REPO_SLUG_RE.match(fn):
                        target_repos.append(fn)
        except ValueError:
            return [], ["github_invalid_response"]

    def _fetch_repo_deployments(repo: str) -> Tuple[List[Dict[str, Any]], List[str]]:
        local_items: List[Dict[str, Any]] = []
        local_notes: List[str] = []
        rc, out, err = run_cmd_safe(["gh", "api", f"repos/{repo}/deployments?per_page=5"], timeout_s=12.0)
        if rc != 0:
            if "http 404" in err.lower():
                return [], []
            return [], [f"github_deployments_{_classify_error(rc, out, err)}"]
        try:
            deps = json.loads(out)
        except ValueError:
            return [], ["github_deployments_invalid_response"]
        if not isinstance(deps, list):
            return [], []
        for dep in deps[:5]:
            if not isinstance(dep, dict) or dep.get("id") is None:
                continue
            dep_id = dep["id"]
            dep_id_str = str(dep_id).strip()
            if not _DEPLOY_ID_RE.match(dep_id_str):
                if "github_deployment_invalid_id" not in local_notes:
                    local_notes.append("github_deployment_invalid_id")
                continue
            rc_st, out_st, err_st = run_cmd_safe(
                ["gh", "api", f"repos/{repo}/deployments/{dep_id_str}/statuses?per_page=1"],
                timeout_s=10.0,
            )
            if rc_st != 0:
                code = f"github_deployment_status_{_classify_error(rc_st, out_st, err_st)}"
                if code not in local_notes:
                    local_notes.append(code)
                continue
            try:
                statuses = json.loads(out_st)
            except ValueError:
                if "github_deployment_status_invalid_response" not in local_notes:
                    local_notes.append("github_deployment_status_invalid_response")
                continue
            st_state = "pending"
            env_url = ""
            st_desc = str(dep.get("description") or "")
            st_updated = dep.get("updated_at") or dep.get("created_at")
            if isinstance(statuses, list) and statuses and isinstance(statuses[0], dict):
                top = statuses[0]
                st_state = str(top.get("state") or st_state)
                env_url = str(top.get("environment_url") or top.get("target_url") or "")
                st_desc = str(top.get("description") or st_desc)
                st_updated = top.get("updated_at") or top.get("created_at") or st_updated
            local_items.append(
                {
                    "id": dep_id,
                    "repo": repo,
                    "environment": str(dep.get("environment") or "").strip() or "unknown",
                    "ref": dep.get("ref") or "",
                    "sha": dep.get("sha") or "",
                    "state": st_state,
                    "description": st_desc,
                    "environment_url": env_url,
                    "updated_at": st_updated,
                    "created_at": dep.get("created_at"),
                }
            )
        return local_items, local_notes

    items: List[Dict[str, Any]] = []
    capped = target_repos[:max_repos]
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(capped) or 1))) as pool:
        futs: List[Future] = [pool.submit(_fetch_repo_deployments, repo) for repo in capped]
        for fut in futs:
            r_items, r_notes = fut.result()
            items.extend(r_items)
            for n_code in r_notes:
                if n_code not in notes:
                    notes.append(n_code)
    return items, notes


def _query_vercel_deployments(projects: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[str]]:
    if not shutil.which("vercel"):
        return [], ["vercel_cli_not_installed"]

    raw_targets = [str(p).strip() for p in projects if str(p).strip()][:10]
    targets: List[str] = []
    notes: List[str] = []
    for proj in raw_targets:
        if not _VERCEL_PROJECT_RE.match(proj) or ".." in proj:
            if "vercel_invalid_project" not in notes:
                notes.append("vercel_invalid_project")
            continue
        targets.append(proj)
    if raw_targets and not targets:
        return [], notes
    cmd_batches = (
        [["vercel", "ls", proj, "--format", "json", "--non-interactive"] for proj in targets]
        if targets
        else [["vercel", "ls", "--format", "json", "--non-interactive"]]
    )
    items: List[Dict[str, Any]] = []
    for cmd in cmd_batches:
        rc, out, err = run_cmd_safe(cmd, timeout_s=15.0)
        if rc != 0:
            low = f"{err}\n{out}".lower()
            if "not linked" in low or "missing project" in low or "specify a project" in low:
                code = "vercel_project_not_linked"
            else:
                code = f"vercel_{_classify_error(rc, out, err)}"
            if code not in notes:
                notes.append(code)
            continue
        try:
            parsed = json.loads(out)
        except ValueError:
            if "vercel_invalid_response" not in notes:
                notes.append("vercel_invalid_response")
            continue
        rows = parsed.get("deployments") if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
        if isinstance(rows, list):
            items.extend(r for r in rows if isinstance(r, dict))
    return items[:30], notes


def _as_dict_list(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def parse_asc_status_payload(
    payload: Any,
    *,
    fallback_app_id: str = "",
    fallback_app_name: str = "",
    fallback_bundle_id: str = "",
) -> List[Dict[str, Any]]:
    """Parse `asc status --include app,appstore,builds,testflight,submission,review --output json` payloads."""
    if isinstance(payload, list):
        out_multi: List[Dict[str, Any]] = []
        for entry in payload:
            out_multi.extend(
                parse_asc_status_payload(
                    entry,
                    fallback_app_id=fallback_app_id,
                    fallback_app_name=fallback_app_name,
                    fallback_bundle_id=fallback_bundle_id,
                )
            )
        return out_multi
    if not isinstance(payload, dict):
        return []
    # Support `--all-apps` wrappers (`{"apps": [...]}` or `{"rows": [...]}`)
    for wrap_key in ("apps", "rows"):
        if isinstance(payload.get(wrap_key), list):
            return parse_asc_status_payload(
                payload[wrap_key],
                fallback_app_id=fallback_app_id,
                fallback_app_name=fallback_app_name,
                fallback_bundle_id=fallback_bundle_id,
            )

    app_sec = payload.get("app") if isinstance(payload.get("app"), dict) else {}
    app_id = str(app_sec.get("id") or payload.get("appId") or payload.get("id") or fallback_app_id or "").strip()
    app_name = str(app_sec.get("name") or payload.get("appName") or payload.get("name") or fallback_app_name or "").strip()
    bundle_id = str(
        app_sec.get("bundleId") or app_sec.get("bundle_id") or payload.get("bundleId") or fallback_bundle_id or ""
    ).strip()
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    default_platform = str(payload.get("platform") or summary.get("platform") or app_sec.get("platform") or "IOS").strip().upper()

    results: List[Dict[str, Any]] = []
    seen_keys = set()

    def _emit(item: Dict[str, Any]) -> None:
        ver = str(item.get("version") or "").strip()
        bld = str(item.get("build") or "").strip()
        st = str(item.get("state") or "").strip().upper()
        ch = str(item.get("channel") or "app_store").strip().lower()
        plat = str(item.get("platform") or default_platform).strip().upper()
        facet = str(item.get("facet") or ("upload" if ch == "testflight" else "version"))
        upstream = str(item.get("upstream_id") or "").strip()
        if not (ver or bld or upstream) or not st:
            return
        identity = (upstream,) if facet in {"internal", "external", "beta_review", "review", "submission"} and upstream else (ver, bld)
        dedup = (app_id or bundle_id or app_name, ch, plat, facet, identity, st)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
        results.append(
            {
                "app_id": app_id,
                "app_name": app_name,
                "bundle_id": bundle_id,
                "channel": ch,
                "facet": facet,
                "upstream_id": upstream,
                "build_id": str(item.get("build_id") or "").strip(),
                "expired": item.get("expired") is True,
                "platform": plat,
                "version": ver,
                "build": bld,
                "state": st,
                "updated_at": item.get("updated_at"),
            }
        )

    # 1. `appstore` section (dict with liveVersion/editVersion/latestVersion/versions/openVersions or flat)
    appstore_sec = payload.get("appstore")
    appstore_candidates: List[Dict[str, Any]] = []
    if isinstance(appstore_sec, dict):
        for sub_key in ("versions", "openVersions", "appStoreVersions"):
            appstore_candidates.extend(_as_dict_list(appstore_sec.get(sub_key)))
        for single_key in ("liveVersion", "editVersion", "latestVersion", "currentVersion", "version"):
            if isinstance(appstore_sec.get(single_key), dict):
                appstore_candidates.append(appstore_sec[single_key])
        if appstore_sec.get("versionString") or appstore_sec.get("appStoreState") or (
            isinstance(appstore_sec.get("version"), str) and appstore_sec.get("state")
        ):
            appstore_candidates.append(appstore_sec)
    elif isinstance(appstore_sec, list):
        appstore_candidates.extend(_as_dict_list(appstore_sec))

    # Also support flat `versions` / `appStoreVersions`
    for flat_key in ("versions", "appStoreVersions", "liveVersion", "nextVersion"):
        appstore_candidates.extend(_as_dict_list(payload.get(flat_key)))

    for v in appstore_candidates:
        attrs = v.get("attributes") if isinstance(v.get("attributes"), dict) else v
        _emit(
            {
                "channel": "app_store",
                "upstream_id": v.get("versionId") or v.get("id"),
                "platform": attrs.get("platform") or v.get("platform") or default_platform,
                "version": attrs.get("versionString") or attrs.get("version") or v.get("versionString") or v.get("version") or "",
                "build": attrs.get("buildNumber") or attrs.get("build") or "",
                "state": attrs.get("appStoreState") or attrs.get("state") or v.get("appStoreState") or v.get("state") or "",
                "updated_at": attrs.get("updatedAt") or attrs.get("createdDate") or v.get("updatedAt") or v.get("createdDate"),
            }
        )

    # 2. `submission` / `review` sections
    for sec_key in ("submission", "review", "reviewSubmission"):
        sec = payload.get(sec_key)
        sub_candidates: List[Dict[str, Any]] = []
        if isinstance(sec, dict):
            for list_k in ("items", "submissions", "reviewSubmissions"):
                sub_candidates.extend(_as_dict_list(sec.get(list_k)))
            for single_k in ("latest", "openSubmission", "current"):
                if isinstance(sec.get(single_k), dict):
                    sub_candidates.append(sec[single_k])
            if sec.get("state") or sec.get("submissionState"):
                sub_candidates.append(sec)
        elif isinstance(sec, list):
            sub_candidates.extend(_as_dict_list(sec))
        for sub in sub_candidates:
            attrs = sub.get("attributes") if isinstance(sub.get("attributes"), dict) else sub
            _emit(
                {
                    "channel": "app_store",
                    "platform": attrs.get("platform") or default_platform,
                    "facet": "submission" if sec_key == "submission" else "review",
                    "upstream_id": sub.get("latestSubmissionId") or sub.get("id") or attrs.get("submissionId"),
                    "version": attrs.get("versionString") or attrs.get("version") or "",
                    "build": attrs.get("buildNumber") or "",
                    "state": attrs.get("state") or attrs.get("submissionState") or attrs.get("reviewState") or "",
                    "updated_at": attrs.get("submittedDate") or attrs.get("updatedAt") or attrs.get("createdDate"),
                }
            )

    # Current status dashboards can describe three different builds.
    # Never inherit a version from a neighboring section or a different ID.
    builds = payload.get("builds")
    latest = builds.get("latest") if isinstance(builds, dict) else None
    latest = latest if isinstance(latest, dict) else {}
    flight = payload.get("testflight")
    if isinstance(flight, dict):
        latest_id = str(latest.get("id") or "").strip()
        distributed_id = str(flight.get("latestDistributedBuildId") or "").strip()
        for facet, target, field in (
            ("internal", latest_id, "internalBuildState"),
            ("external", distributed_id, "externalBuildState"),
        ):
            if not target or not flight.get(field):
                continue
            owner = latest if target == latest_id else {}
            _emit({
                "channel": "testflight", "facet": facet, "upstream_id": target, "build_id": target,
                "platform": owner.get("platform"), "version": owner.get("version"),
                "build": owner.get("buildNumber"), "state": flight[field],
                "expired": owner.get("expired") is True,
            })
        submission = flight.get("betaReviewSubmission")
        if isinstance(submission, dict) and submission.get("id"):
            review_build = submission.get("build")
            review_build = review_build if isinstance(review_build, dict) else {}
            build_id = str(review_build.get("id") or "").strip()
            _emit({
                "channel": "testflight", "facet": "beta_review", "upstream_id": submission["id"],
                "build_id": build_id, "platform": review_build.get("platform"),
                "version": review_build.get("version"), "build": review_build.get("buildNumber"),
                "state": submission.get("state") or flight.get("betaReviewState"),
                "updated_at": submission.get("submittedDate"),
                "expired": bool(build_id and build_id == latest_id and latest.get("expired") is True),
            })

    # 3. `builds` & `testflight` sections
    tf_candidates: List[Dict[str, Any]] = _as_dict_list(payload.get("latestBuild"))
    for sec_key in ("builds", "testflight", "testflightBuilds"):
        sec = payload.get(sec_key)
        if isinstance(sec, dict):
            for list_k in ("items", "builds", "recent"):
                tf_candidates.extend(_as_dict_list(sec.get(list_k)))
            for single_k in ("latest", "latestBuild", "current"):
                if isinstance(sec.get(single_k), dict):
                    tf_candidates.append(sec[single_k])
            if sec.get("version") or sec.get("buildNumber") or sec.get("processingState") or sec.get("internalState"):
                tf_candidates.append(sec)
        elif isinstance(sec, list):
            tf_candidates.extend(_as_dict_list(sec))

    for b in tf_candidates[:8]:
        attrs = b.get("attributes") if isinstance(b.get("attributes"), dict) else b
        raw_st = (
            attrs.get("betaReviewState")
            or attrs.get("internalState")
            or attrs.get("externalState")
            or attrs.get("betaAppReviewState")
            or attrs.get("processingState")
            or attrs.get("state")
            or ""
        )
        _emit(
            {
                "channel": "testflight",
                "upstream_id": b.get("id"),
                "build_id": b.get("id"),
                "expired": attrs.get("expired") is True,
                "platform": attrs.get("platform") or default_platform,
                "version": attrs.get("version") or attrs.get("appVersion") or "",
                "build": attrs.get("buildNumber") or attrs.get("build") or "",
                "state": raw_st,
                "updated_at": attrs.get("uploadedDate") or attrs.get("updatedAt") or attrs.get("createdDate"),
            }
        )

    return results


def _query_appstore_connect(explicit_apps: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[str]]:
    if not shutil.which("asc"):
        return [], ["asc_cli_not_installed"]

    app_targets: List[Tuple[str, str, str]] = []
    notes: List[str] = []
    cleaned_explicit = [str(a).strip() for a in explicit_apps if str(a).strip()][:10]
    if cleaned_explicit:
        for app_ref in cleaned_explicit:
            app_targets.append((app_ref, "", app_ref if "." in app_ref else ""))
    else:
        rc, out, err = run_cmd_safe(["asc", "apps", "list", "--output", "json"], timeout_s=15.0)
        if rc != 0:
            return [], [f"asc_{_classify_error(rc, out, err)}"]
        try:
            parsed = json.loads(out)
        except ValueError:
            return [], ["asc_invalid_response"]
        apps = parsed.get("data") if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
        if not isinstance(apps, list):
            return [], []
        for app in apps[:10]:
            if not isinstance(app, dict):
                continue
            app_id = str(app.get("id") or "").strip()
            attrs = app.get("attributes") if isinstance(app.get("attributes"), dict) else app
            app_name = str(attrs.get("name") or "").strip()
            bundle_id = str(attrs.get("bundleId") or attrs.get("bundle_id") or "").strip()
            if app_id:
                app_targets.append((app_id, app_name, bundle_id))

    results: List[Dict[str, Any]] = []
    for app_id, app_name, bundle_id in app_targets:
        clean_app_id = str(app_id or "").strip()
        if not _ASC_APP_ID_RE.match(clean_app_id) or ".." in clean_app_id:
            if "asc_invalid_app_id" not in notes:
                notes.append("asc_invalid_app_id")
            continue
        rc_s, out_s, err_s = run_cmd_safe(
            [
                "asc",
                "status",
                "--app",
                clean_app_id,
                "--include",
                "app,appstore,builds,testflight,submission,review",
                "--output",
                "json",
            ],
            timeout_s=15.0,
        )
        if rc_s != 0:
            code = f"asc_status_{_classify_error(rc_s, out_s, err_s)}"
            if code not in notes:
                notes.append(code)
            continue
        try:
            st = json.loads(out_s)
        except ValueError:
            if "asc_invalid_response" not in notes:
                notes.append("asc_invalid_response")
            continue
        results.extend(
            parse_asc_status_payload(
                st,
                fallback_app_id=app_id,
                fallback_app_name=app_name,
                fallback_bundle_id=bundle_id,
            )
        )
    return results, notes


def _load_local_manifests(dirs: Sequence[Path]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    gh_deps: List[Dict[str, Any]] = []
    vercel_deps: List[Dict[str, Any]] = []
    asc_items: List[Dict[str, Any]] = []
    manifests: List[Dict[str, Any]] = []
    notes: List[str] = []
    for root in dirs:
        if root.is_symlink() or not root.is_dir():
            continue
        for fp in iter_files_limited(root, (".json",), max_files=60):
            try:
                raw_bytes = _read_regular(fp, max_bytes=MAX_LOCAL_MANIFEST_BYTES)
                if raw_bytes is None:
                    continue
                raw = json.loads(raw_bytes.decode("utf-8"))
            except (OSError, ValueError, RuntimeError):
                notes.append("manifest_invalid_json")
                continue
            if isinstance(raw, list):
                manifests.extend(x for x in raw if isinstance(x, dict))
            elif isinstance(raw, dict):
                matched = False
                if isinstance(raw.get("github_deployments"), list):
                    gh_deps.extend(x for x in raw["github_deployments"] if isinstance(x, dict))
                    matched = True
                if isinstance(raw.get("vercel_deployments"), list):
                    vercel_deps.extend(x for x in raw["vercel_deployments"] if isinstance(x, dict))
                    matched = True
                if isinstance(raw.get("appstore_versions"), list):
                    asc_items.extend(x for x in raw["appstore_versions"] if isinstance(x, dict))
                    matched = True
                if isinstance(raw.get("releases"), list):
                    manifests.extend(x for x in raw["releases"] if isinstance(x, dict))
                    matched = True
                if not matched and (raw.get("version") or raw.get("tag") or raw.get("tag_name")):
                    manifests.append(raw)
    return gh_deps, vercel_deps, asc_items, manifests, notes


def main() -> int:
    rt = PluginRuntime(PLUGIN_ID, SOURCE_NS, DEFAULT_PRIVACY)
    cfg = rt.load_config(
        {
            "sync_github_deployments": True,
            "sync_vercel": True,
            "sync_appstore_connect": True,
            "sync_release_manifests": True,
            "repos": [],
            "vercel_projects": [],
            "asc_apps": [],
            "manifest_dirs": [],
            "project_map": [],
            "max_repos": "8",
        }
    )
    pmap = parse_project_map(cfg.get("project_map"))

    if rt.is_fixture_mode:
        sample = json.loads((rt.fixture_dir / "releases_sample.json").read_text(encoding="utf-8"))
        events: List[Dict[str, Any]] = []
        events.extend(build_github_deployment_events(rt, sample.get("github_deployments") or [], project_map=pmap))
        events.extend(build_vercel_deployment_events(rt, sample.get("vercel_deployments") or [], project_map=pmap))
        events.extend(build_appstore_events(rt, sample.get("appstore_versions") or [], project_map=pmap))
        events.extend(build_manifest_release_events(rt, sample.get("releases") or [], project_map=pmap))
        ingest = rt.post_events(events[: rt.rate_cap])
        rt.emit_summary(status="ok", ingest=ingest)
        return 0

    try:
        max_repos = max(1, min(20, int(str(cfg.get("max_repos") or "8").strip())))
    except ValueError:
        max_repos = 8

    configured_repos = parse_csv_list(cfg.get("repos"))
    vercel_projects = parse_csv_list(cfg.get("vercel_projects"))
    asc_apps = parse_csv_list(cfg.get("asc_apps"))
    manifest_roots = [Path(p).expanduser() for p in parse_csv_list(cfg.get("manifest_dirs"))]
    default_inbox = rt.data_dir / "inbox" / "releases"
    if default_inbox.is_dir():
        manifest_roots.append(default_inbox)

    gh_deps: List[Dict[str, Any]] = []
    vercel_deps: List[Dict[str, Any]] = []
    asc_items: List[Dict[str, Any]] = []
    manifests: List[Dict[str, Any]] = []
    hard_notes: List[str] = []
    info_notes: List[str] = []
    attempted_ok = 0

    _OPTIONAL_SKIP_SUFFIXES = ("_cli_not_installed", "_cli_missing", "_auth_required", "_project_not_linked")

    if cfg.get("sync_github_deployments") is True:
        items, n = _query_github_deployments(configured_repos, max_repos)
        gh_deps.extend(items)
        hard_notes.extend(n)
        if not n:
            attempted_ok += 1

    if cfg.get("sync_vercel") is True:
        items, n = _query_vercel_deployments(vercel_projects)
        vercel_deps.extend(items)
        if not n:
            attempted_ok += 1
        elif not vercel_projects and all(code.endswith(_OPTIONAL_SKIP_SUFFIXES) for code in n):
            # Optional CLI not configured on this host: report info note without blocking healthy syncs.
            info_notes.extend(n)
        else:
            hard_notes.extend(n)

    if cfg.get("sync_appstore_connect") is True:
        items, n = _query_appstore_connect(asc_apps)
        asc_items.extend(items)
        if not n:
            attempted_ok += 1
        elif not asc_apps and all(code.endswith(_OPTIONAL_SKIP_SUFFIXES) for code in n):
            info_notes.extend(n)
        else:
            hard_notes.extend(n)

    if cfg.get("sync_release_manifests") is True and manifest_roots:
        m_gh, m_vc, m_asc, m_rel, n = _load_local_manifests(manifest_roots)
        gh_deps.extend(m_gh)
        vercel_deps.extend(m_vc)
        asc_items.extend(m_asc)
        manifests.extend(m_rel)
        hard_notes.extend(n)
        if not n:
            attempted_ok += 1

    checkpoint = rt.load_checkpoint()

    events = []
    ev_gh = build_github_deployment_events(rt, gh_deps, project_map=pmap)
    ev_vc = build_vercel_deployment_events(rt, vercel_deps, project_map=pmap)
    ev_asc = build_appstore_events(rt, asc_items, project_map=pmap)
    ev_man = build_manifest_release_events(rt, manifests, project_map=pmap)
    events.extend(ev_gh)
    events.extend(ev_vc)
    events.extend(ev_asc)
    events.extend(ev_man)

    counts = {
        "github_deployments": len(ev_gh),
        "vercel_deployments": len(ev_vc),
        "appstore_versions": len(ev_asc),
        "manifests": len(ev_man),
    }

    submitted_events, page_after = rt.bounded_page(events, checkpoint)
    truncated_count = 0
    if len(events) > rt.rate_cap:
        truncated_count = len(events) - rt.rate_cap
        info_notes.append(f"rate_cap_truncated:{truncated_count}")
        sub_counts = {k: 0 for k in counts}
        for ev in submitted_events:
            prov = str((ev.get("context") or {}).get("provider") or "")
            if prov == "github":
                sub_counts["github_deployments"] += 1
            elif prov == "vercel":
                sub_counts["vercel_deployments"] += 1
            elif prov == "app_store_connect":
                sub_counts["appstore_versions"] += 1
            else:
                sub_counts["manifests"] += 1
        counts = sub_counts

    all_notes = [*hard_notes, *info_notes]

    if not submitted_events and attempted_ok == 0 and all_notes:
        status = (
            "cli_missing"
            if all(n.endswith(("_cli_missing", "_cli_not_installed")) for n in all_notes)
            else "degraded"
        )
        rt.emit_summary(
            status=status,
            ingest={"submitted": 0, "created": 0, "updated": 0, "existing": 0},
            notes=all_notes,
            extra={"counts": counts},
        )
        return 0

    ingest = rt.post_events(submitted_events)
    rt.save_checkpoint(
        {
            "page_after": page_after,
            "last_sync_ms": checkpoint.get("last_sync_ms", 0) if hard_notes or page_after else now_ms(),
            "counts": counts,
        }
    )
    extra: Dict[str, Any] = {"counts": counts}
    if truncated_count > 0:
        extra["truncated_count"] = truncated_count
    rt.emit_summary(status="degraded" if hard_notes else "ok", ingest=ingest, notes=all_notes, extra=extra)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
