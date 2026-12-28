#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-18
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 웹 서비스 WebDAV 비활성화
# @Description : WebDAV 모듈 비활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/apache.sh" || exit 1


ITEM_ID="WEB-18"
ITEM_NAME="웹 서비스 WebDAV 비활성화"
SEVERITY="상"

GUIDELINE_PURPOSE="WebDAV 서비스를 비활성화하여,WebDAV에서 발견되는 다수의 인증 우회 취약점을 제거하고자함"
GUIDELINE_THREAT="WebDAV가 활성화되어 있는 경우 웹 서비스에 악의적으로 작성된 요청을 이용하여 인증을 우회함으로써 비밀번호로 보호된 WebDAV의 자원에 접근 (디렉터리 열람, 파일 다운로드 등)이 가능하며, WebDAV에 의해 호출된 일부 구성 요소에 매개 변수를 정확하게 점검하지 않는 결함이 존재하여, 이로 인해 버퍼 오버 런이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WebDAV 서비스를 비활성화하고 있는 경우"
GUIDELINE_CRITERIA_BAD="WebDAV 서비스를 활성화하고 있는 경우"
GUIDELINE_REMEDIATION="WebDAV 서비스 비활성화 설정"

result="MANUAL"
status="수동진단"
summary="Apache의 활성 설정과 대상 경로의 WebDAV 적용 여부를 확인하세요."
evidence=""
config="${CIIP_APACHE_CONFIG:-}"
options=(-M)
if [[ -n "$config" ]]; then
    if [[ "$config" == /* && -f "$config" && -r "$config" ]]; then
        options+=(-f "$config")
    else
        options=()
    fi
fi

if (( ${#options[@]} )); then
    executable="$(apache_inspection_executable)" || executable=""
    [[ -z "$executable" ]] || command_ran "$executable ${options[*]}"
    if [[ -n "$executable" ]] &&
        modules="$(LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" &&
        grep -Eq '^Loaded Modules:[[:blank:]]*$' <<< "$modules" &&
        grep -Eq '^[[:blank:]]+core_module[[:blank:]]+\(static\)' <<< "$modules"; then
        if grep -Eq '^[[:blank:]]+dav_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="dav_module 로드됨"
            summary="포함 설정과 대상 경로의 유효 DAV 설정을 확인하세요."
        elif grep -Eq '^[[:blank:]]+proxy_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="dav_module 미로드, proxy_module 로드됨"
            summary="프록시 경로와 백엔드의 WebDAV 적용 여부를 확인하세요."
        else
            result="GOOD"
            status="양호"
            evidence="dav_module 미로드"
            summary="조회한 Apache 설정에서 WebDAV 모듈이 로드되지 않습니다."
        fi
    fi
fi

# A positive local response also covers WebDAV exposed by a routed backend.
if [[ -n "${CIIP_APACHE_DAV_HOST:-}" && -n "${CIIP_APACHE_DAV_PATH:-}" ]] &&
    response="$(web_dav "$CIIP_APACHE_DAV_HOST" \
        "${CIIP_APACHE_DAV_PORT:-80}" "$CIIP_APACHE_DAV_PATH" "${CIIP_HTTP_LOOPBACK:-127.0.0.1}" 2>/dev/null)"; then
    if [[ "$response" == DAV ]]; then
        result="VULNERABLE"
        status="취약"
        evidence="HTTP OPTIONS 응답에서 DAV 헤더 확인"
        summary="선택한 로컬 경로에서 WebDAV가 활성화되어 있습니다."
    fi
fi

if [[ "$result" == GOOD ]] && apache_other_instance; then
    result="MANUAL" status="수동진단"
    summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "$(command_report 'Apache 실행 파일 또는 설정 조회 불가')" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
