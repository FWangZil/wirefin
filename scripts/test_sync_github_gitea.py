#!/usr/bin/env python3
"""Unit tests for scripts/sync-github-gitea.py (pure stdlib, zero network)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_PATH = Path(__file__).with_name("sync-github-gitea.py")
SPEC = importlib.util.spec_from_file_location("sync_github_gitea", SCRIPT_PATH)
assert SPEC and SPEC.loader
sync_mod = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = sync_mod
SPEC.loader.exec_module(sync_mod)


class FakeHttp:
    def __init__(self) -> None:
        self.responses: Dict[str, Any] = {}
        self.calls: List[tuple[str, str, Optional[Dict[str, Any]]]] = []
        self._next_id = 100

    def request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None, allow_404: bool = False) -> Any:
        self.calls.append((method, path, payload))
        if method == "GET":
            if path in self.responses:
                return self.responses[path]
            if allow_404:
                return None
            return []
        if method == "POST":
            self._next_id += 1
            out = dict(payload or {})
            out.setdefault("number", self._next_id)
            out.setdefault("id", self._next_id)
            out.setdefault("state", "open")
            return out
        return payload or {}

    def get_paginated(self, path: str, max_pages: int = 10) -> List[Dict[str, Any]]:
        self.calls.append(("GET", path, None))
        return list(self.responses.get(path, []))


class FakeGitBridge:
    def __init__(self, ancestor: bool = False) -> None:
        self.pushed: List[tuple[int, str, Optional[str]]] = []
        self.ancestor = ancestor

    def push_pr_branch(self, pr_number: int, expected_sha: str, existing_branch_sha: Optional[str]) -> bool:
        if existing_branch_sha == expected_sha:
            return False
        self.pushed.append((pr_number, expected_sha, existing_branch_sha))
        return True

    def is_commit_ancestor_of_gitea_branch(self, commit_sha: str, base_branch: str) -> bool:
        return self.ancestor


class SyncLogicTests(unittest.TestCase):
    def test_markers_and_loop_guards(self) -> None:
        gh_comment = sync_mod.format_gh_comment_for_gitea(
            {"id": 42, "user": {"login": "alice"}, "html_url": "https://github.com/x/y#42", "body": "hello"}
        )
        self.assertTrue(sync_mod.is_synced_from_github(gh_comment))
        self.assertEqual(sync_mod.parse_int_marker(sync_mod.GH_COMMENT_MARKER_RE, gh_comment), 42)

        gt_comment = sync_mod.format_gt_comment_for_github({"id": 77, "body": "thanks!"})
        self.assertTrue(sync_mod.is_synced_from_gitea(gt_comment))
        self.assertEqual(sync_mod.parse_int_marker(sync_mod.GT_COMMENT_MARKER_RE, gt_comment), 77)

        self.assertTrue(sync_mod.is_local_only_comment("[internal] discuss with team"))
        self.assertTrue(sync_mod.is_local_only_comment("note <!-- local-only -->"))
        self.assertFalse(sync_mod.is_local_only_comment("LGTM, merging soon"))

    def test_three_way_state_reconciliation(self) -> None:
        self.assertEqual(sync_mod.reconcile_state("open", "open", "open"), ("none", "open"))
        self.assertEqual(sync_mod.reconcile_state("open", "closed", "open"), ("push_to_github", "closed"))
        self.assertEqual(sync_mod.reconcile_state("open", "open", "closed"), ("pull_to_gitea", "closed"))
        self.assertEqual(sync_mod.reconcile_state("closed", "open", "closed"), ("push_to_github", "open"))
        self.assertEqual(sync_mod.reconcile_state("closed", "closed", "open"), ("pull_to_gitea", "open"))

    def test_pr_merge_decision_preserves_noff_auto_merge(self) -> None:
        gt_merged = {"state": "closed", "merged": True, "merge_commit_sha": "abc1234567"}
        gh_open = {"state": "open", "merged": False}
        # --no-ff merge: head.sha is now in Gitea main -> MUST wait for Push Mirror so GitHub marks Merged!
        self.assertEqual(
            sync_mod.decide_pr_github_close(gt_merged, gh_open, "open", True, False)[0],
            "wait_for_mirror",
        )
        # Squash merge pushed to GitHub -> post note and close!
        self.assertEqual(
            sync_mod.decide_pr_github_close(gt_merged, gh_open, "open", False, True)[0],
            "close_with_merge_note",
        )
        # Closed without merge on Gitea -> close on GitHub!
        gt_closed = {"state": "closed", "merged": False}
        self.assertEqual(
            sync_mod.decide_pr_github_close(gt_closed, gh_open, "open", False, False)[0],
            "close_unmerged",
        )

    def test_end_to_end_bidirectional_sync_no_loops(self) -> None:
        gh = FakeHttp()
        gt = FakeHttp()
        bridge = FakeGitBridge()

        gh.responses["/repos/yaheeai/wirefin/issues?state=all&per_page=100&sort=updated&direction=desc"] = [
            {
                "number": 10,
                "title": "Crash on empty filter",
                "body": "Steps to reproduce",
                "state": "open",
                "user": {"login": "bob"},
                "html_url": "https://github.com/yaheeai/wirefin/issues/10",
            },
            # PR item in /issues must be ignored by _sync_issues
            {"number": 5, "title": "Security PR", "pull_request": {}, "state": "open"},
        ]
        gt_existing_body = sync_mod.build_synced_issue_body(
            gh.responses["/repos/yaheeai/wirefin/issues?state=all&per_page=100&sort=updated&direction=desc"][0],
            "open",
        )
        gt.responses["/api/v1/repos/yaheeai/wirefin/issues?type=issues&state=all&limit=50"] = [
            {"number": 1, "title": "[GH #10] Crash on empty filter", "body": gt_existing_body, "state": "open"}
        ]
        gh.responses["/repos/yaheeai/wirefin/issues/10/comments?per_page=100"] = [
            {"id": 501, "user": {"login": "bob"}, "html_url": "https://github.com/c/501", "body": "Any updates?"},
            {"id": 502, "user": {"login": "maint"}, "html_url": "https://github.com/c/502", "body": "Echoed\n<!-- gh-sync:gt-comment:901 -->"},
        ]
        gt.responses["/api/v1/repos/yaheeai/wirefin/issues/1/comments?limit=50"] = [
            {"id": 901, "body": "Already synced back"},
            {"id": 902, "body": "Fixed in main!"},
            {"id": 903, "body": "[internal] wait for QA"},
            {"id": 904, "body": "> GitHub\n<!-- gh-sync:gh-comment:500 -->"},
        ]
        gh.responses["/repos/yaheeai/wirefin/pulls?state=all&per_page=100&sort=updated&direction=desc"] = [
            {
                "number": 5,
                "title": "Harden MCP auth",
                "body": "PR description",
                "state": "open",
                "user": {"login": "contrib"},
                "html_url": "https://github.com/yaheeai/wirefin/pull/5",
                "head": {"label": "contrib:fix-mcp", "sha": "deadbeef1234"},
                "base": {"ref": "main"},
            }
        ]
        gt.responses["/api/v1/repos/yaheeai/wirefin/pulls?state=all&limit=50"] = []

        cfg = sync_mod.SyncConfig(
            gh_repo="yaheeai/wirefin",
            gitea_url="https://git.yaheeai.com",
            gitea_repo="yaheeai/wirefin",
            gh_token="gh-secret",
            gitea_token="gt-secret",
        )
        stats = sync_mod.GitHubGiteaSyncer(cfg, gh, gt, bridge).run()

        self.assertEqual(stats["issues_created"], 0)
        self.assertEqual(stats["prs_created"], 1)
        self.assertEqual(stats["branches_updated"], 1)
        self.assertEqual(stats["comments_gh_to_gt"], 1)  # Only 501; 502 skipped (gt-comment marker)
        self.assertEqual(stats["comments_gt_to_gh"], 1)  # Only 902; 901 already synced, 903 internal, 904 from GH
        self.assertEqual(bridge.pushed, [(5, "deadbeef1234", None)])

    def test_skips_bot_prs_and_deletes_closed_gitea_pr_branch(self) -> None:
        gh = FakeHttp()
        gt = FakeHttp()
        bridge = FakeGitBridge()

        gh.responses["/repos/yaheeai/wirefin/issues?state=all&per_page=100&sort=updated&direction=desc"] = []
        gt.responses["/api/v1/repos/yaheeai/wirefin/issues?type=issues&state=all&limit=50"] = []
        gh.responses["/repos/yaheeai/wirefin/pulls?state=all&per_page=100&sort=updated&direction=desc"] = [
            # Brand-new dependabot PR -> must be skipped by default
            {
                "number": 12,
                "title": "chore(deps): bump actions/checkout",
                "body": "bot bump",
                "state": "open",
                "user": {"login": "dependabot[bot]"},
                "html_url": "https://github.com/yaheeai/wirefin/pull/12",
                "head": {"label": "yaheeai:dependabot/x", "sha": "111111111111"},
                "base": {"ref": "main"},
            },
            # Previously synced PR #7 now closed on GitHub -> close on Gitea and delete gh-pr-7 branch
            {
                "number": 7,
                "title": "chore(deps): bump action-gh-release",
                "body": "bot bump",
                "state": "closed",
                "user": {"login": "dependabot[bot]"},
                "html_url": "https://github.com/yaheeai/wirefin/pull/7",
                "head": {"label": "yaheeai:dependabot/y", "sha": "222222222222"},
                "base": {"ref": "main"},
            },
        ]
        gt_body_7 = sync_mod.build_synced_pr_body(
            {
                "number": 7,
                "title": "chore(deps): bump action-gh-release",
                "body": "bot bump",
                "user": {"login": "dependabot[bot]"},
                "html_url": "https://github.com/yaheeai/wirefin/pull/7",
                "head": {"label": "yaheeai:dependabot/y", "sha": "222222222222"},
                "base": {"ref": "main"},
            },
            "open",
        )
        gt.responses["/api/v1/repos/yaheeai/wirefin/pulls?state=all&limit=50"] = [
            {"number": 5, "title": "[GH PR #7] chore(deps): bump action-gh-release", "body": gt_body_7, "state": "open", "merged": False}
        ]
        gt.responses["/api/v1/repos/yaheeai/wirefin/branches/gh-pr-7"] = {"name": "gh-pr-7", "commit": {"id": "222222222222"}}

        cfg = sync_mod.SyncConfig(
            gh_repo="yaheeai/wirefin",
            gitea_url="https://git.yaheeai.com",
            gitea_repo="yaheeai/wirefin",
            gh_token="gh-secret",
            gitea_token="gt-secret",
        )
        stats = sync_mod.GitHubGiteaSyncer(cfg, gh, gt, bridge).run()

        self.assertEqual(stats["prs_created"], 0)
        self.assertEqual(stats["branches_updated"], 0)
        self.assertEqual(stats["states_synced"], 1)
        self.assertEqual(stats["branches_deleted"], 1)
        self.assertTrue(
            any(m == "DELETE" and p == "/api/v1/repos/yaheeai/wirefin/branches/gh-pr-7" for m, p, _ in gt.calls)
        )

    def test_git_bridge_prefers_ssh_when_key_configured(self) -> None:
        bridge = sync_mod.GitBridge(
            "yaheeai/wirefin",
            "https://git.yaheeai.com",
            "yaheeai/wirefin",
            "gt-tok",
            gh_ssh_key_content="-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----",
        )
        try:
            bridge._workdir()
            url, env = bridge._github_fetch_url_and_env()
            self.assertEqual(url, "git@github.com:yaheeai/wirefin.git")
            self.assertIsNotNone(env)
            assert env is not None
            self.assertIn("IdentitiesOnly=yes", env["GIT_SSH_COMMAND"])
            self.assertIn("StrictHostKeyChecking=yes", env["GIT_SSH_COMMAND"])
        finally:
            bridge.cleanup()

        bridge_https = sync_mod.GitBridge(
            "yaheeai/wirefin",
            "https://git.yaheeai.com",
            "yaheeai/wirefin",
            "gt-tok",
            gh_ssh_key_file="/nonexistent/key/path",
        )
        try:
            bridge_https._workdir()
            url, env = bridge_https._github_fetch_url_and_env()
            self.assertEqual(url, "https://github.com/yaheeai/wirefin.git")
            self.assertIsNone(env)
        finally:
            bridge_https.cleanup()


if __name__ == "__main__":
    unittest.main()
