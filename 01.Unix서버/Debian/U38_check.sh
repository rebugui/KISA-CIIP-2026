#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-38
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : DoS 공격에 취약한 서비스 비활성화
# @Description : echo, chargen, daytime 등 비활성화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

source "$SCRIPT_DIR/lib/linux_report_details.sh" || exit 1



ITEM_ID="U-38"
ITEM_NAME="DoS 공격에 취약한 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="많은 취약점을 가진 echo, discard, daytime, chargen, ntp, snmp 등의 서비스를 중지하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="해당 서비스가 활성화된 경우, 시스템 정보 유출 및 DoS 공격의 대상이 될 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DoS 공격에 취약한 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="DoS 공격에 취약한 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="echo, discard, daytime, chargen, ntp, dns,snmp 등의 서비스 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_linux_inet_services 'echo|chargen|daytime|discard|time' '7|9|13|19|37' '' echo chargen daytime discard time

    # 가이드는 SNMP·DNS·NTP도 DoS에 취약한 서비스로 든다.
    local dos_running="" ntp_running="" proc_file proc_name
    local snmp_rc=0 named_rc=0 bind_rc=0 proc_unknown=false
    command_exec systemctl is-active --quiet snmpd.service 2>/dev/null || snmp_rc=$?
    if (( snmp_rc == 0 )); then dos_running+="SNMP "; fi
    command_exec systemctl is-active --quiet named.service 2>/dev/null || named_rc=$?
    if (( named_rc != 0 )); then
        command_exec systemctl is-active --quiet bind9.service 2>/dev/null || bind_rc=$?
    fi
    if (( named_rc == 0 || bind_rc == 0 )); then dos_running+="DNS "; fi

    # 조회 범위와 종료코드는 현황에만 반영한다.
    if [[ ! -r /proc/1/comm || ! -r /proc || ! -x /proc ]]; then
        proc_unknown=true
    elif (( EUID != 0 )) && ! command_exec awk '
        $2 == "/proc" { seen=1; if ($4 ~ /(^|,)hidepid=([124]|noaccess|invisible|ptraceable)(,|$)/) hidden=1 }
        END { exit (!seen || hidden) }
    ' /proc/mounts 2>/dev/null; then
        proc_unknown=true
    fi
    command_processes
    for proc_file in /proc/[0-9]*/comm; do
        if ! { read -r proc_name <"$proc_file"; } 2>/dev/null; then
            [[ ! -d "${proc_file%/comm}" ]] || proc_unknown=true
            continue
        fi
        case "$proc_name" in
            snmpd) [[ "$dos_running" == *SNMP* ]] || dos_running+="SNMP " ;;
            named) [[ "$dos_running" == *DNS* ]] || dos_running+="DNS " ;;
            ntpd|chronyd|systemd-timesyn*) ntp_running="$proc_name" ;;
        esac
    done
    local snmp=없음 dns=없음 ntp=없음 rc
    if [[ "$proc_unknown" == true ]]; then
        snmp="확인 불가"
        dns="확인 불가"
        ntp="확인 불가"
    fi
    # 비활성(3), 유닛 없음(4), systemctl 없음(127)은 프로세스 조회 결과를 따른다.
    case "$snmp_rc" in
        0|3|4|127) ;;
        *) snmp="확인 불가" ;;
    esac
    for rc in "$named_rc" "$bind_rc"; do
        case "$rc" in
            0|3|4|127) ;;
            *) dns="확인 불가" ;;
        esac
    done
    [[ "$dos_running" != *SNMP* ]] || snmp="실행 중"
    [[ "$dos_running" != *DNS* ]] || dns="실행 중"
    command_result+=$'\n'"- SNMP 서비스: $snmp"$'\n'"- DNS 서비스: $dns"
    command_result+=$'\n'"- 실행 중인 NTP 데몬: ${ntp_running:-$ntp}"
    if [[ -n "$dos_running" ]]; then
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="${dos_running% } 서비스가 실행 중입니다. 업무상 필요한 서비스인지 확인하세요."
        fi
    fi
    [[ -z "$ntp_running" ]] || inspection_summary+=" (NTP 데몬 ${ntp_running} 실행 중: 시각 동기화 필요 여부는 별도 확인)"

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
