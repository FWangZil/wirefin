#!/usr/bin/env bash
set -euo pipefail
report=$(mktemp)
trap 'rm -f "$report"' EXIT
status=0
cargo audit --json "$@" > "$report" || status=$?
# RustSec initially only listed 6.9.0. Upstream backported the same fix to
# 5.19.1 (zbus PR #2264). Remove this exact exception when the DB catches up.
python3 - "$report" "$status" <<'PY'
import json
import sys

with open(sys.argv[1]) as file:
    report = json.load(file)
status = int(sys.argv[2])
issues = report["vulnerabilities"]["list"]
if status not in (0, 1) or (status and not issues):
    sys.exit(status)
failed = False
for issue in issues:
    package = issue["package"]
    finding = (issue["advisory"]["id"], package["name"], package["version"])
    if finding == ("RUSTSEC-2026-0724", "zbus", "5.19.1"):
        print("Backported fix:", *finding)
    else:
        print("Unresolved advisory:", *finding)
        failed = True
for category, warnings in report["warnings"].items():
    for warning in warnings:
        print(category, warning["package"]["name"], warning["package"]["version"])
sys.exit(int(failed))
PY
