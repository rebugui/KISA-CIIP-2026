#!/bin/bash
# @Last Updated: 2026-12-21
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/tibero.sh" || exit 1
dbms_target
tibero_batch_collector=1
platform=Tibero
items=(D-01 D-02 D-03 D-04 D-05 D-06 D-08 D-09 D-10 D-11 D-17 D-18 D-20 D-21 D-25 D-26)
if [[ -n "$DBMS_TARGET" ]]; then dbms_validate_target_inputs "${items[@]}"; fi
source "$SCRIPT_DIR/lib/dbms_runner.sh"
