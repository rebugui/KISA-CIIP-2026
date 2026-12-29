#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-19
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : 웹 서비스 SSI(Server Side Includes)사용 제한
# @Description : SSI 모듈과 적용 설정 검토
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-19"
ITEM_NAME="웹 서비스 SSI(Server Side Includes)사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 내 SSI 사용을 제한하여 불법적인 데이터 접근을 차단하여 웹 서버의 보안을 강화하기 위함"
GUIDELINE_THREAT="웹 서비스 내 SSI 사용을 제한하지 않을 경우, 공격자가 SSI 기능을 이용하여 시스템 명령 실행 및 중요 파일 탈취 등 공격이 가능하며, 이를 통해 서버 시스템 침해, 데이터 유출 등이 발생할 위험이 존재함 SSI 공격 시 HTML 페이지에 스크립트를 삽입하거나 원격으로 코드를 실행하여 웹 서비스를 악용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 SSI 사용 설정이 비활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 SSI 사용 설정이 활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 불필요한 SSI 사용 제한 설정"

diagnose() {
    local result="MANUAL" status="수동진단" modules executable
    local evidence="- Apache 모듈 목록: 확인 불가 (조회 실패 또는 출력 형식 불일치)"
    local summary="Apache 모듈 목록을 확인할 수 없습니다."
    local config="${CIIP_APACHE_CONFIG:-}"
    local -a options=(-M)

    if [[ -n "$config" ]]; then
        if [[ "$config" == /* && -f "$config" && -r "$config" ]]; then
            options+=(-f "$config")
        else
            summary="CIIP_APACHE_CONFIG에 적용 중인 기본 설정 파일의 절대 경로를 지정하세요."
            options=()
            evidence="- Apache 설정 파일: 확인 불가 (절대 경로 또는 읽기 권한 확인 필요)"
        fi
    fi

    if (( ${#options[@]} )); then
        executable="$(apache_inspection_executable)" || executable=""
        if [[ -z "$executable" ]]; then evidence="- Apache 설정 조회 도구: 명령 없음"; fi
        if [[ -n "$executable" ]] &&
            modules="$(command_exec LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" &&
            grep -Eq '^Loaded Modules:[[:blank:]]*$' <<< "$modules" &&
            grep -Eq '^[[:blank:]]+core_module[[:blank:]]+\(static\)' <<< "$modules"; then
            if grep -Eq '^[[:blank:]]+include_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
                evidence="- include_module: 로드됨"
                summary="SSI 모듈이 로드돼 있습니다. 적용된 Options Includes 또는 IncludesNOEXEC와 INCLUDES 필터, 허용된 .htaccess 설정을 확인하세요."
            elif grep -Eq '^[[:blank:]]+proxy_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
                evidence="- include_module: 미로드
- proxy_module: 로드됨"
                summary="프록시 경로에서 백엔드가 SSI를 처리하는지 확인하세요."
            else
                result="GOOD"
                status="양호"
                evidence="- include_module: 미로드"
                summary="조회한 Apache 설정에서 SSI를 처리하는 include_module이 로드되지 않습니다."
            fi
        fi
    fi

    if [[ "$result" == GOOD ]] && apache_other_instance; then
        evidence+=$'\n- 확인 범위: 다른 Apache 인스턴스 확인 필요'
        result="MANUAL" status="수동진단"
        summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
