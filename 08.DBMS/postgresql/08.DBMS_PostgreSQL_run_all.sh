#!/bin/bash
# @Last Updated: 2026-12-21
set -euo pipefail
umask 077
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1
platform=PostgreSQL
items=()
for number in {1..26}; do items+=("$(printf 'D-%02d' "$number")"); done
source "$SCRIPT_DIR/lib/dbms_runner.sh"
