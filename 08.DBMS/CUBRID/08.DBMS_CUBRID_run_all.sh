#!/bin/bash
# @Last Updated: 2026-12-21
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1
dbms_target
platform=CUBRID
items=(D-01 D-02 D-04 D-07 D-14 D-18 D-25)
source "$SCRIPT_DIR/lib/dbms_runner.sh"
