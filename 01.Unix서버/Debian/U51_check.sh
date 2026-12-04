#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-51
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : DNS 서비스의 취약한 동적 업데이트 설정 금지
# @Description : allow-update 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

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


ITEM_ID="U-51"
ITEM_NAME="DNS 서비스의 취약한 동적 업데이트 설정 금지"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="DNS 서비스의 동적 업데이트를 비활성화함으로써 신뢰할 수 없는 원본으로부터 업데이트를 받아들이는 위험을 차단하기 위함"
GUIDELINE_THREAT="DNS 서버에서 동적 업데이트를 사용할 경우, 악의적인 사용자에 의해 신뢰할 수 없는 데이터가 받아들여질 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DNS 서비스의 동적 업데이트 기능이 비활성화되었거나, 활성화 시 적절한 접근 통제를 수행하고 있는 경우"
GUIDELINE_CRITERIA_BAD="DNS 서비스의 동적 업데이트 기능이 활성화 중이며 적절한 접근 통제를 수행하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 일반적으로 동적 업데이트 기능이 필요 없으나 확인 필요함"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 DNS의 영역별 업데이트 정책을 승인된 클라이언트와 인증 키 정책에 대조하세요."
    local command_result="" command_executed="named-checkconf -p -x의 allow-update 선언 집계"
    local file config counts
    local -a candidates=(/etc/bind/named.conf /etc/named.conf)
    if [[ -n "${CIIP_BIND_CONFIG:-}" ]]; then
        candidates=()
        if [[ "$CIIP_BIND_CONFIG" == /* && -f "$CIIP_BIND_CONFIG" ]]; then
            candidates+=("$CIIP_BIND_CONFIG")
        else
            command_result="CIIP_BIND_CONFIG에 읽을 수 있는 절대 파일 경로를 지정하세요."
        fi
    fi
    for file in "${candidates[@]}"; do
        [[ -f "$file" ]] || continue
        if config="$(timeout 10 named-checkconf -p -x "$file" 2>/dev/null)"; then
            counts="$(awk '
                /^[[:space:]]*update-policy[[:space:]]/ { policies++ }
                /^[[:space:]]*allow-update[[:space:]]+[{]/ { collecting=1; declarations++; statement="" }
                collecting {
                    statement=statement $0
                    if ($0 ~ /[}][[:space:]]*;/) {
                        gsub(/[[:space:]"]/, "", statement)
                        if (statement == "allow-update{any;};") unrestricted++
                        if (statement == "allow-update{none;};") denied++
                        collecting=0
                    }
                }
                END { printf "%d:%d:%d:%d", declarations, unrestricted, denied, policies }
            ' <<< "$config")"
            if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                command_result+="${file} allow-update ${BASH_REMATCH[1]}건, 전체 허용 선언 ${BASH_REMATCH[2]}건, 전면 차단 선언 ${BASH_REMATCH[3]}건, update-policy 선언 ${BASH_REMATCH[4]}건"$'\n'
            fi
        else
            command_result+="${file} BIND 설정 해석 실패"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 읽을 수 있는 BIND 설정을 확인하지 못했습니다.}"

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

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
