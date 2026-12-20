#!/bin/bash
# @Last Updated: 2026-12-21
set -euo pipefail
umask 077
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
platform="JEUS"
items=(WEB-01 WEB-02 WEB-03 WEB-04 WEB-07 WEB-08 WEB-09 WEB-10 WEB-11 WEB-12 WEB-13 WEB-14 WEB-15 WEB-16 WEB-22 WEB-24 WEB-25 WEB-26)
source "$SCRIPT_DIR/lib/vendor_web_runner.sh"
