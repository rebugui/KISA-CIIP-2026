#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-65
# @Category    : Unix Server
# @Platform    : Debian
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

time_source_list() {
    local line display
    count=0; details=""
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        ciip_display_name display "$line"
        details+=$'\n'"  - $display"
        count=$((count+1))
    done <<< "$1"
}

audit_linux_time_sync() {
    status="수동진단"
    inspection_summary="실행 중인 시간 동기화 방식과 기준에 맞는 승인된 시간 소스를 확인하세요."
    command_result=""
    local sources selected file count daemon process details=""
    local running_count=0

    diagnosis_result="MANUAL"
    command_processes
    for file in /proc/[0-9]*/comm; do
        if { IFS= read -r process < "$file"; } 2>/dev/null; then
            case "$process" in
                chronyd|ntpd|ntpsec|systemd-timesyn)
                    running_count=$((running_count + 1))
                    details+=$'\n'"  - $process ($file)" ;;
            esac
        fi
    done
    command_result="- 실행 중인 시간 동기화 데몬: ${running_count}개$details"

    for file in /etc/ntp.conf /etc/ntpsec/ntp.conf /etc/chrony/chrony.conf /etc/chrony.conf; do
        [[ -f "$file" ]] || continue
        if sources=$(command_exec awk '$1 ~ /^(server|pool|peer)$/ && $2 !~ /^#/ && NF >= 2 { print $1, $2 }' "$file" 2>/dev/null); then
            time_source_list "$sources"
            command_result+=$'\n'"- ${file} 시간 소스 선언: ${count}개 (실행 중인 데몬에 적용됐는지 확인 필요)$details"
        else
            command_result+=$'\n'"- ${file}: 확인 불가 (조회 실패)"
        fi
    done
    for file in /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf; do
        [[ -f "$file" ]] || continue
        if sources=$(command_exec awk '/^[[:space:]]*(NTP|FallbackNTP)[[:space:]]*=/ { print }' "$file" 2>/dev/null); then
            time_source_list "$sources"
            command_result+=$'\n'"- $file 시간 소스 선언: $count개 (실제 선택 서버는 별도 확인)$details"
        else
            command_result+=$'\n'"- $file: 확인 불가 (조회 실패)"
        fi
    done

    if command -v chronyc >/dev/null 2>&1; then
        if sources=$(command_exec LC_ALL=C chronyc -n sources 2>/dev/null); then
            selected=$(awk '$1 ~ /^[=^]\*$/ { print (NF >= 2 ? $2 : "주소 확인 불가") }' <<< "$sources")
            time_source_list "$selected"
            command_result+=$'\n'"- Chrony가 선택한 네트워크 소스: ${count}개$details"
        else
            command_result+=$'\n'"- Chrony 소스: 확인 불가 (chronyc 조회 실패)"
        fi
    fi

    if command -v ntpq >/dev/null 2>&1; then
        if sources=$(command_exec LC_ALL=C ntpq -pn 127.0.0.1 2>/dev/null); then
            selected=$(awk '/^\*[^[:space:]]/ && $1 !~ /^\*127[.]127[.]/ { print substr($1,2) }' <<< "$sources")
            time_source_list "$selected"
            command_result+=$'\n'"- NTP가 선택한 피어: ${count}개$details"
        else
            command_result+=$'\n'"- NTP 피어: 확인 불가 (ntpq 조회 실패)"
        fi
    fi

    if command -v timedatectl >/dev/null 2>&1; then
        if daemon=$(command_exec timedatectl show --property=NTPSynchronized --value 2>/dev/null); then
            case "$daemon" in
                yes) command_result+=$'\n'"- 시스템 시간 동기화 상태: 동기화됨" ;;
                no) command_result+=$'\n'"- 시스템 시간 동기화 상태: 동기화되지 않음" ;;
                *) command_result+=$'\n'"- 시스템 시간 동기화 상태: 확인 필요 (예상하지 않은 응답)" ;;
            esac
        else
            command_result+=$'\n'"- 시스템 시간 동기화 상태: 확인 불가 (timedatectl 조회 실패)"
        fi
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
    local status inspection_summary command_result
    audit_linux_time_sync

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
