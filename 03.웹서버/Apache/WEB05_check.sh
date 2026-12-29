#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-05
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 지정하지 않은 CGI/ISAPI 실행 제한
# @Description : 웹서비스 CGI 실행 제한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-05"
ITEM_NAME="지정하지 않은 CGI/ISAPI 실행 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="CGI 스크립트를 정해진 디렉터리에서만 실행되도록하여 악의적인 파일의 업로드 및 실행을 방지하기 위함"
GUIDELINE_THREAT="게시판이나 자료실과 같이 업로드되는 파일이 저장되는 디렉터리에 CGI 스크립트가 실행 가능한 경우 악의적인 파일을 업로드하고 이를 실행하여 시스템의 중요 정보가 노출될 수 있으며 침해 사고의 경로로 이용될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="CGI 스크립트를 사용하지 않거나 CGI 스크립트가 실행 가능한 디렉터리를 제한한 경우"
GUIDELINE_CRITERIA_BAD="CGI 스크립트를 사용하고 CGI 스크립트가 실행 가능한 디렉터리를 제한하지 않은 경우"
GUIDELINE_REMEDIATION="CGI 스크립트를 정해진 디렉터리 내에서만 실행할 수 있도록 설정"

diagnose() {
    local config="${CIIP_APACHE_CONFIG:-}" executable modules
    local result="MANUAL" status="수동진단" evidence="- Apache 모듈 목록: 확인 불가 (조회 실패 또는 출력 형식 불일치)"
    local summary="실제 Apache 주 설정과 로드된 CGI 모듈을 확인하세요."
    local -a options=(-M)
    if [[ -n "$config" ]]; then
        [[ "$config" == /* && -f "$config" && -r "$config" ]] && options+=(-f "$config") || options=()
    fi
    if (( ${#options[@]} )); then
        executable="$(apache_inspection_executable)" || executable=""
        if [[ -z "$executable" ]]; then evidence="- Apache 설정 조회 도구: 명령 없음"; fi
        if [[ -n "$executable" ]] &&
            modules="$(command_exec LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" &&
            grep -Eq '^Loaded Modules:[[:blank:]]*$' <<< "$modules" &&
            grep -Eq '^[[:blank:]]+core_module[[:blank:]]+\(static\)' <<< "$modules"; then
            if grep -Eq '^[[:blank:]]+cgid?_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
                evidence="- CGI 모듈: 로드됨"
                summary="가상 호스트별 ScriptAlias, Options ExecCGI, CGI 핸들러와 .htaccess의 유효 설정을 승인 실행 경로와 대조하세요."
            elif grep -Eq '^[[:blank:]]+(proxy_fcgi|proxy_scgi|proxy_uwsgi|scgi|uwsgi|fcgid|fastcgi)_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
                evidence="- FastCGI·SCGI·uWSGI 게이트웨이 모듈: 로드됨"
                summary="게이트웨이 백엔드와 실행 경로가 승인 범위로 제한되는지 확인하세요."
            else
                result="GOOD"
                status="양호"
                evidence="- CGI·FastCGI 모듈: 미로드"
                summary="조회한 Apache 설정에서 CGI 또는 FastCGI 모듈이 로드되지 않습니다."
            fi
        fi
    else
        evidence="- Apache 설정 파일: 확인 불가 (절대 경로 또는 읽기 권한 확인 필요)"
    fi
    if [[ "$result" == GOOD ]] && apache_other_instance; then
        evidence+=$'\n- 확인 범위: 다른 Apache 인스턴스 확인 필요'
        result="MANUAL" status="수동진단"
        summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
