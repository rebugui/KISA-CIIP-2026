#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-12
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 웹서비스링크사용금지
# @Description : 웹 서비스에서의 심볼릭 링크 사용 금지 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/command_validator.sh"
source "${LIB_DIR}/timeout_handler.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"
source "${LIB_DIR}/metadata_parser.sh"

ITEM_ID="WEB-12"
ITEM_NAME="웹서비스링크사용금지"
SEVERITY="중"

GUIDELINE_PURPOSE="무분별한 심볼 릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함"
GUIDELINE_THREAT="보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼 릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우"
GUIDELINE_REMEDIATION="웹 서비스 링크 사용 제한 설정"

diagnose() {
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}"

    local diagnosis_result="UNKNOWN"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local followsymlinks_found=false
    local followsymlinks_disabled=false

        # Process check
    if command -v pgrep >/dev/null; then
        if ! pgrep -x "httpd" > /dev/null && ! pgrep -x "apache2" > /dev/null; then
            diagnosis_result="N/A"
            status="N/A"
            inspection_summary="Apache \xec\x9b\xb9 \xec\x84\x9c\xeb\xb2\x84\xea\xb0\x80 \xec\x8b\xa4\xed\x96\x89 \xec\xa4\x91\xec\x9d\xb4 \xec\x95\x84\xeb\x8b\x99\xeb\x8b\x88\xeb\x8b\xa4."
            command_result="Apache process not found"
            command_executed="pgrep -x httpd; pgrep -x apache2"
            # Run-all 모드 확인

            # Run-all 모드 확인
            save_dual_result \
                "${ITEM_ID}" \
                "${ITEM_NAME}" \
                "${status}" \
                "${diagnosis_result}" \
                "${inspection_summary}" \
                "${command_result}" \
                "${command_executed}" \
                "${GUIDELINE_PURPOSE}" \
                "${GUIDELINE_THREAT}" \
                "${GUIDELINE_CRITERIA_GOOD}" \
                "${GUIDELINE_CRITERIA_BAD}" \
                "${GUIDELINE_REMEDIATION}"

            # 결과 저장 확인
            verify_result_saved "${ITEM_ID}"

            return 0
        fi
    else
        echo "[INFO] pgrep command missing, skipping process check."
    fi

    local apache_conf_locations=(
        "/etc/apache2/apache2.conf"
        "/etc/httpd/conf/httpd.conf"
        "/usr/local/apache2/conf/httpd.conf"
        "/etc/apache2/sites-enabled/*.conf"
        "/etc/httpd/conf.d/*.conf"
    )

    local options_settings=""
    for conf_pattern in "${apache_conf_locations[@]}"; do
        for conf_file in $conf_pattern; do
            if [ -f "${conf_file}" ]; then
                # Options 지시어 확인 (주석 제외)
                local found_options=$(grep -E "^\s*Options" "${conf_file}" 2>/dev/null | grep -v "^\s*#" || true)
                if [ -n "${found_options}" ]; then
                    options_settings="${options_settings}"$'\n'"${found_options}"
                fi
            fi
        done
    done

    command_executed="grep -E '^\s*Options' /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /etc/apache2/sites-enabled/*.conf 2>/dev/null | grep -v '^\s*#'"

    if grep -Eiq '[[:blank:]](\+?FollowSymLinks|All)([[:blank:]]|$)' <<< "$options_settings"; then
        followsymlinks_found=true
    fi

    if grep -Eiq '[[:blank:]]-FollowSymLinks([[:blank:]]|$)' <<< "$options_settings"; then
        followsymlinks_disabled=true
    fi

    command_result="${options_settings:-No Options found}"

    if [[ "$followsymlinks_found" == true && "$followsymlinks_disabled" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="FollowSymLinks 허용과 차단 지시자가 함께 있습니다. 디렉터리별 유효 설정과 HTTP 응답을 확인하세요."
    elif [[ "$followsymlinks_found" == true ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="Options에 FollowSymLinks가 활성화되어 있습니다. 심볼릭 링크 사용 제한이 필요합니다."
    elif [ "${followsymlinks_disabled}" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="Options -FollowSymLinks가 설정되어 있습니다. (보안 권고사항 준수)"
    elif grep -Eiq '[[:blank:]]\+?SymLinksIfOwnerMatch([[:blank:]]|$)' <<< "$options_settings"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="SymLinksIfOwnerMatch가 설정되어 있습니다. 소유자 검증 후 심볼릭 링크 허용. (보안 권고사항 준수)"
    elif [[ -n "$options_settings" ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="FollowSymLinks 설정이 발견되지 않았습니다. (보안 권고사항 준수)"
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="Options 지시자를 확인하지 못했습니다. Apache 기본값과 실제 포함 설정을 확인하세요."
    fi

    # Run-all 모드 확인
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
}

if true; then
    main "$@"
fi
