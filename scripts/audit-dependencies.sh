#!/usr/bin/env bash
set -euo pipefail
# Keep local and CI checks identical. Do not ignore advisories or DB failures.
cd "$(dirname "$0")/.."
exec cargo audit "$@"
