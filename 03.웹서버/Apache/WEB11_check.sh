#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-11
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : 웹 서비스 경로 설정
# @Description : 웹 서비스 경로 설정 적절성 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1


ITEM_ID="WEB-11"
ITEM_NAME="웹 서비스 경로 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

summary="주 서버와 가상 호스트의 실제 문서 루트·별칭을 업무별 승인 경로와 대조하여 영역 분리와 불필요한 경로를 확인하세요."
evidence="- 주 DocumentRoot: 확인 불가 (실행 설정 조회 실패 또는 경로 불명확)"
options=(-t -D DUMP_RUN_CFG)
if [[ -n "${CIIP_APACHE_CONFIG:-}" ]]; then options+=(-f "$CIIP_APACHE_CONFIG"); fi
if executable=$(apache_inspection_executable) &&
    dump=$(apache_main_document_root "$executable" "${options[@]}" 2>/dev/null) &&
    root=$(printf '%s\n' "$dump" | sed -n 's/^Main DocumentRoot: "\(\/[^"[:cntrl:]]*\)"$/\1/p') &&
    [[ -n "$root" && "$root" != *$'\n'* ]]; then
    evidence="- 주 DocumentRoot: $root"
elif [[ -z "$executable" ]]; then
    evidence="- Apache 설정 조회 도구: 명령 없음"
fi
if count=$(scan_apache_directives '^[[:blank:]]*documentroot[[:blank:]]+'); then
    evidence+=$'\n'"- 포함 설정의 DocumentRoot 선언: ${count}건"
else
    evidence+=$'\n- 포함 설정의 DocumentRoot 선언: 확인 불가'
fi

save_dual_result "$ITEM_ID" "$ITEM_NAME" 수동진단 MANUAL "$summary" "$evidence" "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
