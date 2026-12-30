#!/usr/bin/env python3
"""Optional Git pre-commit and commit-msg hook. Never print matched content."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args])


RULES = {
    "private key": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "access key": r"\b(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|AIza|AKIA|ASIA)[\w-]{16,}",
    "bearer token": r"(?i)\bbearer\s+[a-z0-9._~+/-]{16,}",
    "embedded credentials": r"(?i)\b[a-z][a-z0-9+.-]{0,31}://[^/\s:@]+:[^/\s@]+@",
    "literal secret": (
        r"""(?i)\b(?:password|passwd|api[_-]?key|(?:access[_-]?|auth[_-]?)?token|"""
        r"""client[_-]?secret|secret[_-]?key)["']?\s*[:=]\s*["'][a-z0-9+_./=-]{8,}"""
    ),
    "unquoted credential": (
        r"(?im)^\s*(?:export\s+)?(?:[\w-]+[_-])?(?:password|passwd|api[_-]?key|token|secret)"
        r"\s*[:=]\s*[a-z0-9+_./=-]{8,}\s*$"
    ),
    "home directory": r"(?i)(?:/(?:Users|home)/|[a-z]:[\\/]+Users[\\/]+)[\w.-]+",
    "personal email": r"(?i)[\w.+-]{1,64}@(?!(?:users\.noreply\.github\.com|example\.(?:com|org|net))\b)[\w.-]+\.[a-z]{2,}",
}
PATTERNS = {label: re.compile(pattern) for label, pattern in RULES.items()}
SENSITIVE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\..+)?|id_(?:rsa|ed25519|ecdsa)|\.netrc|\.npmrc|"
    r"[^/]+\.(?:pcap(?:ng)?|wfr|keylog|pem|key|p12|pfx)(?:\.gz)?)$"
)


def check(text, location):
    # OpenSSH cipher identifiers in the protocol fixtures are not email addresses.
    text = re.sub(r"(?<![\w.+-])aes-gcm@openssh\.com(?![\w.-])", "", text)
    for label, pattern in PATTERNS.items():
        if (label != "personal email" or "@" in text) and pattern.search(text):
            sys.exit(f"Privacy check blocked {location}: possible {label}")


def main():
    if len(sys.argv) == 2:
        check(Path(sys.argv[1]).read_text(errors="replace"), "commit message")
        return
    for role in ("AUTHOR", "COMMITTER"):
        ident = git("var", f"GIT_{role}_IDENT").decode(errors="replace")
        if not re.search(r"<[^<> ]+@users\.noreply\.github\.com>", ident):
            sys.exit(f"Privacy check: use a GitHub noreply address for {role}")

    check_diff("--cached")


def check_diff(*revisions):
    diff = ("diff", *revisions, "--no-ext-diff", "--no-textconv", "--no-renames")
    paths = git(*diff, "--name-only", "-z", "--diff-filter=AMT").split(b"\0")
    for raw in filter(None, paths):
        path = raw.decode(errors="replace")
        check(path, "staged filename")
        if SENSITIVE.search(path) and Path(path).name not in (".env.example", ".env.sample"):
            # Only the exact public v0.1.12 synthetic fixture may enter the index.
            if path == "fixtures/demo-topology.pcapng" and "--cached" in revisions:
                digest = hashlib.sha256(git("show", ":" + path)).hexdigest()
                if digest == "cb1a4e427c04c72d89cadc882afc779b1b1afaac7e2934cba050f58cd4e53218":
                    continue
            sys.exit("Privacy check blocked a sensitive filename or capture")
    patch = git(*diff, "--unified=0", "--no-color", "--output-indicator-new=>")
    for i, line in enumerate(patch.split(b"\n"), 1):
        if line.startswith(b">"):
            check(line[1:].decode(errors="replace"), f"staged patch line {i}")


if __name__ == "__main__":
    main()
