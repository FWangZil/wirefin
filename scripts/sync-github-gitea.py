#!/usr/bin/env python3
"""Bi-directional GitHub <-> Gitea sync for Issues, Pull Requests, and Comments.

Design goals:
- Gitea stays the single source of truth for maintainer triage, code review, and merging.
- GitHub acts as the public intake & release surface (no webhook / public Gitea port needed).
- Zero third-party Python dependencies (Python 3.8+ stdlib + git CLI).
- Loop-proof via invisible HTML sync markers and 3-way state tracking.
- Never prints or embeds tokens in command output or git remote URLs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

GITHUB_ED25519_HOST_KEY = (
    "github.com ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
)
TRANSIENT_HTTP_CODES = {429, 500, 502, 503, 504}

ISSUE_MARKER_RE = re.compile(r"<!--\s*gh-sync:issue:(\d+)\s*-->")
PR_MARKER_RE = re.compile(r"<!--\s*gh-sync:pr:(\d+)\s*-->")
STATE_MARKER_RE = re.compile(r"<!--\s*gh-sync:state:(open|closed)\s*-->")
HEAD_SHA_MARKER_RE = re.compile(r"<!--\s*gh-sync:head-sha:([0-9a-fA-F]{7,40})\s*-->")
BODY_SHA_MARKER_RE = re.compile(r"<!--\s*gh-sync:body-sha:([0-9a-fA-F]{8,64})\s*-->")
GH_COMMENT_MARKER_RE = re.compile(r"<!--\s*gh-sync:gh-comment:(\d+)\s*-->")
GH_REVIEW_MARKER_RE = re.compile(r"<!--\s*gh-sync:gh-review:(\d+)\s*-->")
GH_REVIEW_COMMENT_MARKER_RE = re.compile(r"<!--\s*gh-sync:gh-review-comment:(\d+)\s*-->")
GT_COMMENT_MARKER_RE = re.compile(r"<!--\s*gh-sync:gt-comment:(\d+)\s*-->")
SYSTEM_MARKER_RE = re.compile(r"<!--\s*gh-sync:system\s*-->")
LOCAL_ONLY_RE = re.compile(r"(?i)(?:^\s*\[internal\]|<!--\s*local-only\s*-->)")
DEFAULT_IGNORED_BOTS = {"dependabot[bot]", "renovate[bot]"}


def is_ignored_bot_author(item: Dict[str, Any], include_bots: bool = False) -> bool:
    if include_bots:
        return False
    login = ((item.get("user") or {}).get("login") or "").strip().lower()
    return login in DEFAULT_IGNORED_BOTS


def sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def parse_marker(pattern: re.Pattern[str], text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    m = pattern.search(text)
    return m.group(1) if m else None


def parse_int_marker(pattern: re.Pattern[str], text: Optional[str]) -> Optional[int]:
    raw = parse_marker(pattern, text)
    return int(raw) if raw is not None else None


def is_synced_from_github(comment_body: str) -> bool:
    return bool(
        GH_COMMENT_MARKER_RE.search(comment_body)
        or GH_REVIEW_MARKER_RE.search(comment_body)
        or GH_REVIEW_COMMENT_MARKER_RE.search(comment_body)
        or SYSTEM_MARKER_RE.search(comment_body)
    )


def is_synced_from_gitea(comment_body: str) -> bool:
    return bool(GT_COMMENT_MARKER_RE.search(comment_body) or SYSTEM_MARKER_RE.search(comment_body))


def is_local_only_comment(comment_body: str) -> bool:
    return bool(LOCAL_ONLY_RE.search(comment_body or ""))


def build_synced_issue_body(gh_issue: Dict[str, Any], recorded_state: str) -> str:
    number = gh_issue["number"]
    author = (gh_issue.get("user") or {}).get("login") or "unknown"
    html_url = gh_issue.get("html_url") or ""
    raw_body = (gh_issue.get("body") or "").strip()
    body_hash = sha12(raw_body)
    header = (
        f"> **Synced from GitHub Issue [#{number}]({html_url})** · Author: `@{author}`\n"
        f"> Replies here sync back to GitHub automatically (prefix with `[internal]` to keep a note local to Gitea).\n"
    )
    content = raw_body if raw_body else "_(No description provided.)_"
    markers = (
        f"<!-- gh-sync:issue:{number} -->\n"
        f"<!-- gh-sync:state:{recorded_state} -->\n"
        f"<!-- gh-sync:body-sha:{body_hash} -->"
    )
    return f"{header}\n{content}\n\n{markers}\n"


def build_synced_pr_body(gh_pr: Dict[str, Any], recorded_state: str) -> str:
    number = gh_pr["number"]
    author = (gh_pr.get("user") or {}).get("login") or "unknown"
    html_url = gh_pr.get("html_url") or ""
    head_label = (gh_pr.get("head") or {}).get("label") or ""
    head_sha = (gh_pr.get("head") or {}).get("sha") or ""
    base_ref = (gh_pr.get("base") or {}).get("ref") or "main"
    raw_body = (gh_pr.get("body") or "").strip()
    body_hash = sha12(raw_body)
    header = (
        f"> **Synced from GitHub PR [#{number}]({html_url})** · Author: `@{author}`\n"
        f"> Source: `{head_label}` (`{head_sha[:8]}`) → `{base_ref}`\n"
        f"> Tip: Merge with **Create a merge commit** (`--no-ff`) on Gitea so Push Mirror lets GitHub auto-mark PR #{number} as **Merged**.\n"
        f"> Replies here sync back to GitHub automatically (prefix with `[internal]` to keep a note local to Gitea).\n"
    )
    content = raw_body if raw_body else "_(No description provided.)_"
    markers = (
        f"<!-- gh-sync:pr:{number} -->\n"
        f"<!-- gh-sync:state:{recorded_state} -->\n"
        f"<!-- gh-sync:head-sha:{head_sha} -->\n"
        f"<!-- gh-sync:body-sha:{body_hash} -->"
    )
    return f"{header}\n{content}\n\n{markers}\n"


def format_gh_comment_for_gitea(comment: Dict[str, Any], marker_kind: str = "gh-comment") -> str:
    cid = comment["id"]
    author = (comment.get("user") or {}).get("login") or "unknown"
    html_url = comment.get("html_url") or ""
    body = (comment.get("body") or "").strip()
    if marker_kind == "gh-review-comment":
        path = comment.get("path") or ""
        line = comment.get("line") or comment.get("original_line") or ""
        loc = f"`{path}:{line}`" if line else f"`{path}`"
        header = f"> **GitHub Review Comment by `@{author}`** on {loc} ([view]({html_url}))\n"
    elif marker_kind == "gh-review":
        state = comment.get("state") or "COMMENTED"
        header = f"> **GitHub Review (`{state}`) by `@{author}`** ([view]({html_url}))\n"
    else:
        header = f"> **GitHub `@{author}`** ([comment]({html_url}))\n"
    return f"{header}\n{body}\n\n<!-- gh-sync:{marker_kind}:{cid} -->\n"


def format_gt_comment_for_github(comment: Dict[str, Any]) -> str:
    cid = comment["id"]
    body = (comment.get("body") or "").strip()
    return f"{body}\n\n<!-- gh-sync:gt-comment:{cid} -->\n"


def reconcile_state(
    recorded_state: Optional[str],
    gitea_state: str,
    github_state: str,
) -> Tuple[str, str]:
    """Deterministic 3-way state reconciliation between Gitea (maintainer) and GitHub (external).

    Returns `(action, new_recorded_state)` where `action` is one of:
    - `"none"`: already in sync
    - `"push_to_github"`: maintainer changed state on Gitea -> update GitHub to `gitea_state`
    - `"pull_to_gitea"`: external user changed state on GitHub -> update Gitea to `github_state`
    """
    if gitea_state == github_state:
        return ("none", gitea_state)
    if recorded_state is None:
        # First observation without a marker: prefer Gitea maintainer state if closed, else GitHub.
        return ("push_to_github", gitea_state) if gitea_state == "closed" else ("pull_to_gitea", github_state)
    if gitea_state != recorded_state:
        return ("push_to_github", gitea_state)
    if github_state != recorded_state:
        return ("pull_to_gitea", github_state)
    return ("none", recorded_state)


def decide_pr_github_close(
    gitea_pr: Dict[str, Any],
    gh_pr: Dict[str, Any],
    recorded_state: Optional[str],
    head_sha_in_gitea_base: bool,
    merge_sha_in_github_base: bool,
) -> Tuple[str, str]:
    """Determines how to reflect a Gitea PR close/merge back onto GitHub.

    Returns `(action, reason)`:
    - `"none"`: no GitHub state change needed
    - `"wait_for_mirror"`: merged with `--no-ff` preserving `head.sha`; do NOT manually close on
      GitHub so Gitea Push Mirror lets GitHub auto-transition the PR to purple `Merged`.
    - `"close_with_merge_note"`: merged via squash/rebase (rewritten SHA) and the merge commit has
      already reached GitHub's base branch -> post thank-you note referencing SHA and close.
    - `"close_unmerged"`: maintainer closed PR on Gitea without merging -> close on GitHub.
    - `"reopen_github"`: maintainer reopened PR on Gitea -> reopen on GitHub.
    - `"pull_close_to_gitea"`: author closed/merged PR on GitHub -> close on Gitea.
    """
    gt_state = gitea_pr.get("state", "open")
    gh_state = gh_pr.get("state", "open")
    gt_merged = bool(gitea_pr.get("merged"))
    gh_merged = bool(gh_pr.get("merged") or gh_pr.get("merged_at"))

    if gh_merged:
        return ("pull_close_to_gitea", "merged_on_github") if gt_state == "open" else ("none", "already_merged")

    if gt_merged and gh_state == "open":
        if head_sha_in_gitea_base:
            return ("wait_for_mirror", "preserved_head_sha")
        if merge_sha_in_github_base:
            return ("close_with_merge_note", "rewritten_merge_pushed")
        return ("wait_for_mirror", "waiting_for_push_mirror")

    action, _ = reconcile_state(recorded_state, gt_state, gh_state)
    if action == "push_to_github":
        if gt_state == "closed":
            return ("close_unmerged", "closed_on_gitea")
        return ("reopen_github", "reopened_on_gitea")
    if action == "pull_to_gitea":
        return ("pull_close_to_gitea", "updated_on_github")
    return ("none", "in_sync")


class HttpClient:
    """Minimal JSON REST client using Python stdlib with pagination support."""

    def __init__(self, base_url: str, headers: Dict[str, str], timeout: int = 25):
        self.base_url = base_url.rstrip("/")
        self.headers = dict(headers)
        self.timeout = timeout
        cafile = os.environ.get("SSL_CERT_FILE") or None
        self.ssl_ctx = ssl.create_default_context(cafile=cafile)

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        allow_404: bool = False,
        max_attempts: int = 3,
    ) -> Any:
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        data = None
        req_headers = dict(self.headers)
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        last_err: Optional[Exception] = None
        for attempt in range(1, max_attempts + 1):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=self.timeout) as resp:
                    raw = resp.read()
                    if not raw:
                        return None
                    return json.loads(raw.decode("utf-8"))
            except urllib.error.HTTPError as e:
                if allow_404 and e.code == 404:
                    return None
                detail = ""
                try:
                    detail = e.read().decode("utf-8", errors="replace")[:400]
                except Exception:
                    pass
                last_err = RuntimeError(f"{method} {url} -> HTTP {e.code}: {detail}")
                if e.code in TRANSIENT_HTTP_CODES and attempt < max_attempts:
                    time.sleep(attempt * 2)
                    continue
                raise last_err from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = RuntimeError(f"{method} {url} -> network error: {e}")
                if attempt < max_attempts:
                    time.sleep(attempt * 2)
                    continue
                raise last_err from None
        raise last_err or RuntimeError(f"{method} {url} failed")

    def get_paginated(self, path: str, max_pages: int = 10) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        seen_ids: Set[Any] = set()
        sep = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            chunk = self.request("GET", f"{path}{sep}page={page}")
            if not chunk:
                break
            added = 0
            for item in chunk:
                key = item.get("id") or item.get("number")
                if key is not None:
                    if key in seen_ids:
                        continue
                    seen_ids.add(key)
                results.append(item)
                added += 1
            if added == 0:
                break
        return results


class GitBridge:
    """Fetches GitHub PR refs (preferring SSH deploy key) and pushes `gh-pr-<N>` branches into Gitea."""

    def __init__(
        self,
        gh_repo: str,
        gitea_url: str,
        gitea_repo: str,
        gitea_token: str,
        dry_run: bool = False,
        gh_ssh_key_content: str = "",
        gh_ssh_key_file: str = "",
    ):
        self.gh_https_url = f"https://github.com/{gh_repo}.git"
        self.gh_ssh_url = f"git@github.com:{gh_repo}.git"
        self.gitea_url = f"{gitea_url.rstrip('/')}/{gitea_repo}.git"
        self.gitea_token = gitea_token
        self.dry_run = dry_run
        self._gh_ssh_key_content = gh_ssh_key_content.strip()
        self._gh_ssh_key_file = gh_ssh_key_file.strip()
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._ssh_key_path: Optional[str] = None
        self._known_hosts_path: Optional[str] = None

    def _auth_header_args(self) -> List[str]:
        if not self.gitea_token:
            return []
        encoded = base64.b64encode(f"x-access-token:{self.gitea_token}".encode("utf-8")).decode("ascii")
        return ["-c", f"http.extraheader=Authorization: Basic {encoded}"]

    def _workdir(self) -> str:
        if self._tmpdir is None:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="wirefin-gh-sync-")
            subprocess.run(
                ["git", "init", "--bare", self._tmpdir.name],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            if self._gh_ssh_key_content:
                key_path = os.path.join(self._tmpdir.name, "gh_deploy_key")
                with open(key_path, "w", encoding="utf-8") as f:
                    f.write(self._gh_ssh_key_content + "\n")
                os.chmod(key_path, 0o600)
                self._ssh_key_path = key_path
            elif self._gh_ssh_key_file and os.access(self._gh_ssh_key_file, os.R_OK):
                self._ssh_key_path = self._gh_ssh_key_file
            if self._ssh_key_path:
                kh = os.path.join(self._tmpdir.name, "known_hosts")
                with open(kh, "w", encoding="utf-8") as f:
                    f.write(GITHUB_ED25519_HOST_KEY + "\n")
                self._known_hosts_path = kh
        return self._tmpdir.name

    def _github_fetch_url_and_env(self) -> Tuple[str, Optional[Dict[str, str]]]:
        if self._ssh_key_path and self._known_hosts_path:
            env = dict(os.environ)
            env["GIT_SSH_COMMAND"] = (
                f"ssh -i {self._ssh_key_path} -o IdentitiesOnly=yes "
                f"-o UserKnownHostsFile={self._known_hosts_path} "
                f"-o StrictHostKeyChecking=yes -o ConnectTimeout=15"
            )
            return self.gh_ssh_url, env
        return self.gh_https_url, None

    def cleanup(self) -> None:
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None
            self._ssh_key_path = None
            self._known_hosts_path = None

    def _run_git_retry(self, cmd: List[str], env: Optional[Dict[str, str]] = None, attempts: int = 3) -> subprocess.CompletedProcess[str]:
        res: Optional[subprocess.CompletedProcess[str]] = None
        for i in range(1, attempts + 1):
            res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env, timeout=45)
            if res.returncode == 0:
                return res
            if i < attempts:
                time.sleep(i * 2)
        assert res is not None
        return res

    def push_pr_branch(self, pr_number: int, expected_sha: str, existing_branch_sha: Optional[str]) -> bool:
        if existing_branch_sha == expected_sha:
            return False
        branch = f"gh-pr-{pr_number}"
        if self.dry_run:
            print(f"[dry-run] Would fetch GitHub pull/{pr_number}/head ({expected_sha[:8]}) -> Gitea {branch}")
            return True
        wd = self._workdir()
        gh_url, gh_env = self._github_fetch_url_and_env()
        fetch_cmd = ["git", "--git-dir", wd, "fetch", "--force", gh_url, f"refs/pull/{pr_number}/head:refs/heads/{branch}"]
        res = self._run_git_retry(fetch_cmd, env=gh_env)
        if res.returncode != 0 and gh_url == self.gh_ssh_url:
            # Fallback to HTTPS if SSH deploy key lacks access.
            fetch_https = ["git", "--git-dir", wd, "fetch", "--force", self.gh_https_url, f"refs/pull/{pr_number}/head:refs/heads/{branch}"]
            res = self._run_git_retry(fetch_https)
        if res.returncode != 0:
            raise RuntimeError(f"git fetch pull/{pr_number}/head failed: {res.stderr.strip()}")
        push_cmd = [
            "git",
            "--git-dir",
            wd,
            *self._auth_header_args(),
            "push",
            "--force",
            self.gitea_url,
            f"refs/heads/{branch}:refs/heads/{branch}",
        ]
        res2 = self._run_git_retry(push_cmd)
        if res2.returncode != 0:
            raise RuntimeError(f"git push {branch} to Gitea failed (exit {res2.returncode})")
        print(f"[sync] Pushed GitHub PR #{pr_number} ({expected_sha[:8]}) -> Gitea branch {branch}")
        return True

    def is_commit_ancestor_of_gitea_branch(self, commit_sha: str, base_branch: str) -> bool:
        if not commit_sha or self.dry_run:
            return False
        wd = self._workdir()
        fetch_base = [
            "git",
            "--git-dir",
            wd,
            *self._auth_header_args(),
            "fetch",
            "--depth=200",
            self.gitea_url,
            f"refs/heads/{base_branch}:refs/remotes/gitea/{base_branch}",
        ]
        r = subprocess.run(fetch_base, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode != 0:
            return False
        chk = subprocess.run(
            ["git", "--git-dir", wd, "merge-base", "--is-ancestor", commit_sha, f"refs/remotes/gitea/{base_branch}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return chk.returncode == 0


@dataclass
class SyncConfig:
    gh_repo: str
    gitea_url: str
    gitea_repo: str
    gh_token: str
    gitea_token: str
    dry_run: bool = False
    include_closed: bool = False
    include_bots: bool = False


class GitHubGiteaSyncer:
    def __init__(self, cfg: SyncConfig, gh: HttpClient, gt: HttpClient, git_bridge: GitBridge):
        self.cfg = cfg
        self.gh = gh
        self.gt = gt
        self.git = git_bridge
        self.can_write_github = bool(cfg.gh_token)

    def run(self) -> Dict[str, int]:
        stats = {
            "issues_created": 0,
            "prs_created": 0,
            "branches_updated": 0,
            "branches_deleted": 0,
            "comments_gh_to_gt": 0,
            "comments_gt_to_gh": 0,
            "states_synced": 0,
        }
        if not self.can_write_github:
            print("[sync] Note: GITHUB_TOKEN not set; running read-only GitHub -> Gitea intake only.")

        self._sync_issues(stats)
        self._sync_prs(stats)
        return stats

    def _sync_issues(self, stats: Dict[str, int]) -> None:
        gh_items = self.gh.get_paginated(
            f"/repos/{self.cfg.gh_repo}/issues?state=all&per_page=100&sort=updated&direction=desc"
        )
        gh_issues = [it for it in gh_items if "pull_request" not in it]
        gt_issues = self.gt.get_paginated(
            f"/api/v1/repos/{self.cfg.gitea_repo}/issues?type=issues&state=all&limit=50"
        )
        gt_by_gh_num: Dict[int, Dict[str, Any]] = {}
        for gti in gt_issues:
            num = parse_int_marker(ISSUE_MARKER_RE, gti.get("body"))
            if num is not None:
                gt_by_gh_num[num] = gti

        for ghi in gh_issues:
            gh_num = ghi["number"]
            gti = gt_by_gh_num.get(gh_num)
            if gti is None:
                if ghi["state"] != "open" and not self.cfg.include_closed:
                    continue
                title = f"[GH #{gh_num}] {ghi['title']}"
                body = build_synced_issue_body(ghi, ghi["state"])
                if self.cfg.dry_run:
                    print(f"[dry-run] Would create Gitea issue for GitHub #{gh_num}: {title}")
                    stats["issues_created"] += 1
                    continue
                gti = self.gt.request(
                    "POST",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/issues",
                    {"title": title, "body": body},
                )
                stats["issues_created"] += 1
                print(f"[sync] Created Gitea issue #{gti['number']} for GitHub #{gh_num}")
                if ghi["state"] == "closed":
                    self.gt.request(
                        "PATCH",
                        f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gti['number']}",
                        {"state": "closed"},
                    )
                    gti["state"] = "closed"

            self._sync_issue_comments(gh_num, gti["number"], stats, is_pr=False)
            self._sync_issue_body_and_state(ghi, gti, stats)

    def _sync_issue_body_and_state(
        self,
        ghi: Dict[str, Any],
        gti: Dict[str, Any],
        stats: Dict[str, int],
    ) -> None:
        gh_num = ghi["number"]
        gt_num = gti["number"]
        recorded_state = parse_marker(STATE_MARKER_RE, gti.get("body"))
        recorded_sha = parse_marker(BODY_SHA_MARKER_RE, gti.get("body"))
        current_sha = sha12((ghi.get("body") or "").strip())

        action, new_state = reconcile_state(recorded_state, gti["state"], ghi["state"])
        desired_title = f"[GH #{gh_num}] {ghi['title']}"
        body_changed = recorded_sha != current_sha or gti.get("title") != desired_title or recorded_state != new_state

        if action == "push_to_github":
            if self.can_write_github:
                if self.cfg.dry_run:
                    print(f"[dry-run] Would set GitHub issue #{gh_num} state={gti['state']}")
                else:
                    self.gh.request(
                        "PATCH",
                        f"/repos/{self.cfg.gh_repo}/issues/{gh_num}",
                        {"state": gti["state"]},
                    )
                    print(f"[sync] Synced Gitea state ({gti['state']}) -> GitHub issue #{gh_num}")
                stats["states_synced"] += 1
            else:
                new_state = ghi["state"]
        elif action == "pull_to_gitea":
            if self.cfg.dry_run:
                print(f"[dry-run] Would set Gitea issue #{gt_num} state={ghi['state']}")
            else:
                self.gt.request(
                    "PATCH",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}",
                    {"state": ghi["state"], "body": build_synced_issue_body(ghi, new_state), "title": desired_title},
                )
                print(f"[sync] Synced GitHub state ({ghi['state']}) -> Gitea issue #{gt_num}")
            stats["states_synced"] += 1
            return

        if body_changed and not self.cfg.dry_run:
            self.gt.request(
                "PATCH",
                f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}",
                {"title": desired_title, "body": build_synced_issue_body(ghi, new_state)},
            )

    def _sync_prs(self, stats: Dict[str, int]) -> None:
        gh_prs = self.gh.get_paginated(
            f"/repos/{self.cfg.gh_repo}/pulls?state=all&per_page=100&sort=updated&direction=desc"
        )
        gt_prs = self.gt.get_paginated(
            f"/api/v1/repos/{self.cfg.gitea_repo}/pulls?state=all&limit=50"
        )
        gt_by_gh_num: Dict[int, Dict[str, Any]] = {}
        for gtp in gt_prs:
            num = parse_int_marker(PR_MARKER_RE, gtp.get("body"))
            if num is None:
                ref = (gtp.get("head") or {}).get("ref") or ""
                if ref.startswith("gh-pr-") and ref[6:].isdigit():
                    num = int(ref[6:])
            if num is not None:
                gt_by_gh_num[num] = gtp

        for ghp in gh_prs:
            gh_num = ghp["number"]
            gtp = gt_by_gh_num.get(gh_num)
            if gtp is None:
                if ghp["state"] != "open" and not self.cfg.include_closed:
                    continue
                if is_ignored_bot_author(ghp, self.cfg.include_bots):
                    continue

            head_sha = (ghp.get("head") or {}).get("sha") or ""
            base_ref = (ghp.get("base") or {}).get("ref") or "main"

            # Keep gh-pr-<N> branch synced while PR is open on GitHub.
            if ghp["state"] == "open":
                existing_branch = self.gt.request(
                    "GET",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/branches/gh-pr-{gh_num}",
                    allow_404=True,
                )
                existing_sha = (existing_branch or {}).get("commit", {}).get("id")
                if self.git.push_pr_branch(gh_num, head_sha, existing_sha):
                    stats["branches_updated"] += 1

            if gtp is None:
                title = f"[GH PR #{gh_num}] {ghp['title']}"
                body = build_synced_pr_body(ghp, ghp["state"])
                if self.cfg.dry_run:
                    print(f"[dry-run] Would create Gitea PR for GitHub PR #{gh_num}: {title}")
                    stats["prs_created"] += 1
                    continue
                gtp = self.gt.request(
                    "POST",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/pulls",
                    {
                        "title": title,
                        "body": body,
                        "head": f"gh-pr-{gh_num}",
                        "base": base_ref,
                    },
                )
                stats["prs_created"] += 1
                print(f"[sync] Created Gitea PR #{gtp['number']} for GitHub PR #{gh_num}")

            self._sync_issue_comments(gh_num, gtp["number"], stats, is_pr=True)
            self._sync_pr_body_and_state(ghp, gtp, stats)

    def _cleanup_gitea_pr_branch(self, gh_num: int, stats: Dict[str, int]) -> None:
        branch = f"gh-pr-{gh_num}"
        existing = self.gt.request(
            "GET",
            f"/api/v1/repos/{self.cfg.gitea_repo}/branches/{branch}",
            allow_404=True,
        )
        if not existing:
            return
        if self.cfg.dry_run:
            print(f"[dry-run] Would delete closed Gitea sync branch {branch}")
            stats["branches_deleted"] += 1
            return
        self.gt.request(
            "DELETE",
            f"/api/v1/repos/{self.cfg.gitea_repo}/branches/{branch}",
            allow_404=True,
        )
        stats["branches_deleted"] += 1
        print(f"[sync] Deleted closed Gitea sync branch {branch}")

    def _sync_pr_body_and_state(
        self,
        ghp: Dict[str, Any],
        gtp: Dict[str, Any],
        stats: Dict[str, int],
    ) -> None:
        gh_num = ghp["number"]
        gt_num = gtp["number"]
        head_sha = (ghp.get("head") or {}).get("sha") or ""
        base_ref = (ghp.get("base") or {}).get("ref") or "main"
        recorded_state = parse_marker(STATE_MARKER_RE, gtp.get("body"))
        recorded_head = parse_marker(HEAD_SHA_MARKER_RE, gtp.get("body"))
        recorded_sha = parse_marker(BODY_SHA_MARKER_RE, gtp.get("body"))
        current_sha = sha12((ghp.get("body") or "").strip())

        head_in_gitea_base = False
        merge_in_github_base = False
        if gtp.get("merged") and ghp["state"] == "open":
            head_in_gitea_base = self.git.is_commit_ancestor_of_gitea_branch(head_sha, base_ref)
            merge_sha = gtp.get("merge_commit_sha") or ""
            if not head_in_gitea_base and merge_sha:
                cmp = self.gh.request(
                    "GET",
                    f"/repos/{self.cfg.gh_repo}/commits/{merge_sha}",
                    allow_404=True,
                )
                merge_in_github_base = cmp is not None

        action, reason = decide_pr_github_close(
            gtp,
            ghp,
            recorded_state,
            head_in_gitea_base,
            merge_in_github_base,
        )

        new_state = recorded_state or ghp["state"]
        if action == "wait_for_mirror":
            print(f"[sync] Gitea PR #{gt_num} merged ({reason}); waiting for Push Mirror to auto-mark GitHub PR #{gh_num} Merged.")
        elif action == "close_with_merge_note" and self.can_write_github:
            merge_sha = (gtp.get("merge_commit_sha") or "")[:10]
            note = (
                f"Merged upstream in `{merge_sha}` (via Gitea). Thank you for the contribution!\n\n"
                f"<!-- gh-sync:system -->\n"
            )
            if self.cfg.dry_run:
                print(f"[dry-run] Would post merge note and close GitHub PR #{gh_num}")
            else:
                self.gh.request("POST", f"/repos/{self.cfg.gh_repo}/issues/{gh_num}/comments", {"body": note})
                self.gh.request("PATCH", f"/repos/{self.cfg.gh_repo}/pulls/{gh_num}", {"state": "closed"})
                print(f"[sync] Closed GitHub PR #{gh_num} with upstream merge SHA {merge_sha}")
            new_state = "closed"
            stats["states_synced"] += 1
        elif action == "close_unmerged" and self.can_write_github:
            if self.cfg.dry_run:
                print(f"[dry-run] Would close GitHub PR #{gh_num} (closed on Gitea)")
            else:
                self.gh.request("PATCH", f"/repos/{self.cfg.gh_repo}/pulls/{gh_num}", {"state": "closed"})
                print(f"[sync] Closed GitHub PR #{gh_num} (closed on Gitea)")
            new_state = "closed"
            stats["states_synced"] += 1
        elif action == "reopen_github" and self.can_write_github:
            if self.cfg.dry_run:
                print(f"[dry-run] Would reopen GitHub PR #{gh_num}")
            else:
                self.gh.request("PATCH", f"/repos/{self.cfg.gh_repo}/pulls/{gh_num}", {"state": "open"})
                print(f"[sync] Reopened GitHub PR #{gh_num}")
            new_state = "open"
            stats["states_synced"] += 1
        elif action == "pull_close_to_gitea":
            if self.cfg.dry_run:
                print(f"[dry-run] Would close Gitea PR #{gt_num} ({reason})")
            else:
                self.gt.request(
                    "PATCH",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/pulls/{gt_num}",
                    {"state": "closed", "body": build_synced_pr_body(ghp, "closed")},
                )
                print(f"[sync] Closed Gitea PR #{gt_num} ({reason})")
            self._cleanup_gitea_pr_branch(gh_num, stats)
            stats["states_synced"] += 1
            return

        if ghp["state"] == "closed" and gtp.get("state") == "closed":
            self._cleanup_gitea_pr_branch(gh_num, stats)

        desired_title = f"[GH PR #{gh_num}] {ghp['title']}"
        if (
            not self.cfg.dry_run
            and (
                recorded_sha != current_sha
                or recorded_head != head_sha
                or recorded_state != new_state
                or gtp.get("title") != desired_title
            )
        ):
            self.gt.request(
                "PATCH",
                f"/api/v1/repos/{self.cfg.gitea_repo}/pulls/{gt_num}",
                {"title": desired_title, "body": build_synced_pr_body(ghp, new_state)},
            )

    def _sync_issue_comments(
        self,
        gh_num: int,
        gt_num: int,
        stats: Dict[str, int],
        is_pr: bool,
    ) -> None:
        gh_comments = self.gh.get_paginated(f"/repos/{self.cfg.gh_repo}/issues/{gh_num}/comments?per_page=100")
        gt_comments = self.gt.get_paginated(
            f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}/comments?limit=50"
        )

        synced_gh_comment_ids: Set[int] = set()
        synced_gh_review_ids: Set[int] = set()
        synced_gh_review_comment_ids: Set[int] = set()
        for c in gt_comments:
            body = c.get("body") or ""
            if (cid := parse_int_marker(GH_COMMENT_MARKER_RE, body)) is not None:
                synced_gh_comment_ids.add(cid)
            if (rid := parse_int_marker(GH_REVIEW_MARKER_RE, body)) is not None:
                synced_gh_review_ids.add(rid)
            if (rcid := parse_int_marker(GH_REVIEW_COMMENT_MARKER_RE, body)) is not None:
                synced_gh_review_comment_ids.add(rcid)

        synced_gt_comment_ids: Set[int] = set()
        for c in gh_comments:
            if (gid := parse_int_marker(GT_COMMENT_MARKER_RE, c.get("body"))) is not None:
                synced_gt_comment_ids.add(gid)

        # 1) GitHub -> Gitea regular comments
        for c in gh_comments:
            body = (c.get("body") or "").strip()
            if not body or is_synced_from_gitea(body) or c["id"] in synced_gh_comment_ids:
                continue
            formatted = format_gh_comment_for_gitea(c, "gh-comment")
            if self.cfg.dry_run:
                print(f"[dry-run] Would sync GitHub comment {c['id']} -> Gitea #{gt_num}")
            else:
                self.gt.request(
                    "POST",
                    f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}/comments",
                    {"body": formatted},
                )
                print(f"[sync] Synced GitHub comment {c['id']} -> Gitea #{gt_num}")
            stats["comments_gh_to_gt"] += 1

        # 2) GitHub PR reviews & inline review comments -> Gitea PR conversation
        if is_pr:
            gh_reviews = self.gh.get_paginated(f"/repos/{self.cfg.gh_repo}/pulls/{gh_num}/reviews?per_page=100")
            for rv in gh_reviews:
                body = (rv.get("body") or "").strip()
                if not body or is_synced_from_gitea(body) or rv["id"] in synced_gh_review_ids:
                    continue
                formatted = format_gh_comment_for_gitea(rv, "gh-review")
                if self.cfg.dry_run:
                    print(f"[dry-run] Would sync GitHub review {rv['id']} -> Gitea PR #{gt_num}")
                else:
                    self.gt.request(
                        "POST",
                        f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}/comments",
                        {"body": formatted},
                    )
                stats["comments_gh_to_gt"] += 1

            gh_rc = self.gh.get_paginated(f"/repos/{self.cfg.gh_repo}/pulls/{gh_num}/comments?per_page=100")
            for rc in gh_rc:
                body = (rc.get("body") or "").strip()
                if not body or is_synced_from_gitea(body) or rc["id"] in synced_gh_review_comment_ids:
                    continue
                formatted = format_gh_comment_for_gitea(rc, "gh-review-comment")
                if self.cfg.dry_run:
                    print(f"[dry-run] Would sync GitHub review comment {rc['id']} -> Gitea PR #{gt_num}")
                else:
                    self.gt.request(
                        "POST",
                        f"/api/v1/repos/{self.cfg.gitea_repo}/issues/{gt_num}/comments",
                        {"body": formatted},
                    )
                stats["comments_gh_to_gt"] += 1

        # 3) Gitea -> GitHub maintainer comments
        if not self.can_write_github:
            return
        for c in gt_comments:
            body = (c.get("body") or "").strip()
            if (
                not body
                or is_synced_from_github(body)
                or is_local_only_comment(body)
                or c["id"] in synced_gt_comment_ids
            ):
                continue
            formatted = format_gt_comment_for_github(c)
            if self.cfg.dry_run:
                print(f"[dry-run] Would sync Gitea comment {c['id']} -> GitHub #{gh_num}")
            else:
                self.gh.request(
                    "POST",
                    f"/repos/{self.cfg.gh_repo}/issues/{gh_num}/comments",
                    {"body": formatted},
                )
                print(f"[sync] Synced Gitea comment {c['id']} -> GitHub #{gh_num}")
            stats["comments_gt_to_gh"] += 1


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Bi-directional GitHub <-> Gitea Issues/PRs/Comments sync.")
    p.add_argument("--github-repo", default=os.environ.get("GITHUB_REPO", "yaheeai/wirefin"))
    p.add_argument("--gitea-url", default=os.environ.get("GITEA_URL", "https://git.yaheeai.com"))
    p.add_argument("--gitea-repo", default=os.environ.get("GITEA_REPO", "yaheeai/wirefin"))
    p.add_argument("--dry-run", action="store_true", help="Print planned actions without writing.")
    p.add_argument(
        "--include-closed",
        action="store_true",
        help="Also import historical closed GitHub issues/PRs not yet present in Gitea.",
    )
    p.add_argument(
        "--include-bots",
        action="store_true",
        help="Also import PRs authored by automated bots such as dependabot[bot].",
    )
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    gh_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    gitea_token = (os.environ.get("GITEA_TOKEN") or "").strip()
    if not gitea_token and not args.dry_run:
        print("error: GITEA_TOKEN environment variable is required", file=sys.stderr)
        return 2

    gh_headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "wirefin-gitea-sync",
    }
    if gh_token:
        gh_headers["Authorization"] = f"Bearer {gh_token}"

    gt_headers = {
        "Accept": "application/json",
        "User-Agent": "wirefin-gitea-sync",
    }
    if gitea_token:
        gt_headers["Authorization"] = f"token {gitea_token}"

    cfg = SyncConfig(
        gh_repo=args.github_repo,
        gitea_url=args.gitea_url,
        gitea_repo=args.gitea_repo,
        gh_token=gh_token,
        gitea_token=gitea_token,
        dry_run=args.dry_run,
        include_closed=args.include_closed,
        include_bots=args.include_bots,
    )
    gh_ssh_key_content = (os.environ.get("GH_SSH_DEPLOY_KEY") or "").strip()
    gh_ssh_key_file = (os.environ.get("GH_SSH_KEY_FILE") or "/root/.ssh/wirefin_github_deploy").strip()
    gh = HttpClient("https://api.github.com", gh_headers)
    gt = HttpClient(args.gitea_url, gt_headers)
    bridge = GitBridge(
        args.github_repo,
        args.gitea_url,
        args.gitea_repo,
        gitea_token,
        dry_run=args.dry_run,
        gh_ssh_key_content=gh_ssh_key_content,
        gh_ssh_key_file=gh_ssh_key_file,
    )
    try:
        stats = GitHubGiteaSyncer(cfg, gh, gt, bridge).run()
        print(f"[sync] Summary: {json.dumps(stats)}")
        return 0
    finally:
        bridge.cleanup()


if __name__ == "__main__":
    sys.exit(main())
