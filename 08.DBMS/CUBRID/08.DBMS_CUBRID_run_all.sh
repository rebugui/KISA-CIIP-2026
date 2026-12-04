#!/bin/bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/../../lib/run_all_checks.py" "$SCRIPT_DIR" DBMS CUBRID \
    D-01 D-02 D-04 D-07 D-14 D-18 D-25
