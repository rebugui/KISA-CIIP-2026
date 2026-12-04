#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-17
# ============================================================================
# [점검 항목 상세]
# @ID          : All
# @Category    : Web Server (웹 서버)
# @Platform    : Apache HTTP Server
# @Severity    : 중
# @Title       : 모든 웹서버 점검 스크립트 실행
# @Description : 웹서버 모든 점검 항목을 실행하는 스크립트 (Unix 형식)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
set -euo pipefail
source "$SCRIPT_DIR/lib/results.sh" || exit 1
source "$SCRIPT_DIR/lib/web_runner.sh" || exit 1
PLATFORM="Apache"
CATEGORY="웹서버"
umask 077

runner_category="WS"
mode="WS_RUNALL_MODE"
item_prefix="WEB"

DIAGNOSIS_ITEMS=()
for number in {1..26}; do
    DIAGNOSIS_ITEMS+=("$(printf '%s-%02d' "$item_prefix" "$number")")
done

# ============================================================================
# 전체 진단 설정
# ============================================================================
TOTAL_ITEMS=26

# 결과 저장 배열
declare -a RESULTS_JSON=()
declare -a FAILED_ITEMS=()
declare -a PASSED_ITEMS=()

# ============================================================================

main "$@"
