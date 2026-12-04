#!/bin/bash
set -euo pipefail
umask 077

# Optional CIIP_RUN_ALL_ARGUMENTS is a JSON object of item IDs to argument lists.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/../../lib/run_all_checks.py" "$SCRIPT_DIR" DBMS Altibase \
    D-01 D-02 D-03 D-04 D-05 D-06 D-07 D-09 \
    D-10 D-11 D-17 D-18 D-20 D-21 D-25 D-26
