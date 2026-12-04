#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-50
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : DNS Zone Transfer 설정
# @Description : allow-transfer 설정 확인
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


ITEM_ID="U-50"
ITEM_NAME="DNS Zone Transfer 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="DNSZoneTransfer 설정을 통해 비인가자에 대한 무단 접근을 방지하기 위함"
GUIDELINE_THREAT="ZoneTransfer를 모든 사용자에게 허용할 경우, 비인가자에게 호스트 정보, 시스템 정보 등 중요 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ZoneTransfer를 허가된 사용자에게만 허용한 경우"
GUIDELINE_CRITERIA_BAD="Zone Transfer를 모든 사용자에게 허용한 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 DNSZoneTransfer를 허가된 사용자에게만 전송 허용하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로를 확인하세요."
    local command_result="" command_executed="named-checkconf -p -x로 영역별 allow-transfer 상속 정책 조회"
    local file counts broad blocked review
    local -a candidates=()
    if [[ -n "${CIIP_BIND_CONFIG:-}" ]]; then
        if [[ "$CIIP_BIND_CONFIG" == /* && -f "$CIIP_BIND_CONFIG" ]]; then
            candidates+=("$CIIP_BIND_CONFIG")
        fi
    else
        for file in /etc/bind/named.conf /etc/named.conf; do
            [[ ! -f "$file" ]] || candidates+=("$file")
        done
    fi
    if (( ${#candidates[@]} == 1 )) &&
        counts="$(timeout 10 named-checkconf -p -x "${candidates[0]}" 2>/dev/null |
            awk -f "${LIB_DIR}/bind_zone_policy.awk" 2>/dev/null)"; then
        read -r broad blocked review <<< "$counts"
        command_result="전체 허용 영역 ${broad}개, 전면 차단 영역 ${blocked}개, 추가 확인 영역 ${review}개"
        if (( broad )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="영역의 적용 설정에 모든 클라이언트로 전송을 허용하는 정책이 있습니다."
        elif (( blocked && ! review )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단으로 설정되어 있습니다."
        else
            inspection_summary="영역별 전송 제한과 승인된 보조 서버를 대조하세요."
        fi
    fi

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
