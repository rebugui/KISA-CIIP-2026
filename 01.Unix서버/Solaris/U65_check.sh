#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-65
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : NTP 및 시각 동기화 설정
# @Description : NTP 서비스 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_unix_time_sync() {
    local config="$1" sources count service_state
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="활성 시각 동기화 방식과 선택된 소스가 기관 기준에 부합하는지 확인하세요."
    command_result=""

    if service_state=$(command_exec LC_ALL=C "$@" 2>/dev/null) && [[ -n "$service_state" ]]; then
        command_result="- NTP 서비스 상태: ${service_state//$'\n'/, }"
    elif ! command -v "$1" >/dev/null 2>&1; then
        command_result="- $1: 명령 없음"
    else
        command_result="- NTP 서비스 상태: 조회 불가"
    fi
    if [[ -f "$config" ]] &&
       count=$(command_exec awk '
           $1 ~ /^(server|pool|peer)$/ && NF >= 2 && $2 !~ /^#/ {
               host=($2 ~ /^-[46]$/ ? $3 : $2)
               if (host !~ /^[[:alnum:]_.:%-]+$/) host="확인 필요"
               print "  -", NR "행", $1, host
               n++
           }
           END { print n+0 }' "$config" 2>/dev/null); then
        command_result+=$'\n'"- $config 직접 소스 선언: ${count##*$'\n'}개 (실행 설정 대조 필요)"
        if [[ "$count" == *$'\n'* ]]; then command_result+=$'\n'"${count%$'\n'*}"; fi
    elif [[ ! -e "$config" && ! -L "$config" ]]; then
        command_result+=$'\n'"- $config: 파일 없음"
    else
        command_result+=$'\n'"- $config: 조회 불가"
    fi
    if sources=$(command_exec LC_ALL=C ntpq -pn 127.0.0.1 2>/dev/null); then
        count=$(awk '/^\*[^[:space:]]/ && $1 !~ /^\*127[.]127[.]/ && $4 != "l" {
                print "  -", substr($1,2)
                n++
            }
            END { print n+0 }' <<< "$sources")
        command_result+=$'\n'"- NTP 선택된 피어: ${count##*$'\n'}개"
        if [[ "$count" == *$'\n'* ]]; then command_result+=$'\n'"${count%$'\n'*}"; fi
    elif ! command -v ntpq >/dev/null 2>&1; then
        command_result+=$'\n- ntpq: 명령 없음'
    else
        command_result+=$'\n'"- NTP 피어: 조회 불가"
    fi
}



ITEM_ID="U-65"
ITEM_NAME="NTP 및 시각 동기화 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="인증 및 감사 목적을 위한 시간 동기화는 필수적이며, 안전하고 승인된 NTP 서비스와 동기화하기 위함"
GUIDELINE_THREAT="시스템 간 시간 동기화 미흡으로 보안 사고 및 장애 발생 시 로그에 대한 신뢰도 확보 미흡 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="NTP 및 시각 동기화 설정이 기준에 따라 적용된 경우"
GUIDELINE_CRITERIA_BAD="NTP 및 시각 동기화 설정이 기준에 따라 적용되어 있지 않은 경우"
GUIDELINE_REMEDIATION="NTP 설정 및 동기화 주기 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result command_executed
    audit_unix_time_sync "/etc/inet/ntp.conf" svcs -H -o state svc:/network/ntp:default

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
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
