#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-58
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : 불필요한 SNMP 서비스 구동 점검
# @Description : SNMP 서비스 활성화 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-58"
ITEM_NAME="불필요한 SNMP 서비스 구동 점검"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="불필요한 SNMP 서비스를 비활성화하여 필요 이상의 정보가 노출되는 것을 방지하기 위함"
GUIDELINE_THREAT="SNMP 서비스가 활성화되어 있을 경우, 비인가자가 시스템의 중요 정보를 유출하거나 불법적으로 수정할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP 서비스를 사용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="SNMP 서비스를 사용하는 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local units=(snmpd.service snmptrapd.service net-snmp.service)
    local unit proc_stat proc_line process_name process_state
    local readable_processes=0
    local command_executed="systemctl is-active (SNMP units); /proc/<pid>/stat"

    if command -v systemctl >/dev/null 2>&1; then
        for unit in "${units[@]}"; do
            command_ran "systemctl is-active $unit"
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                command_result="${command_result:+$command_result, }$unit: active"
            fi
        done
    fi

    command_ran "/proc/[0-9]*/stat 읽기"
    for proc_stat in /proc/[0-9]*/stat; do
        if ! { IFS= read -r proc_line < "$proc_stat"; } 2>/dev/null; then
            continue
        fi
        readable_processes=$((readable_processes + 1))
        # The final closing parenthesis separates comm from the process state.
        process_state=${proc_line##*) }
        process_name=${proc_line%)*}
        process_name=${process_name#*(}
        case "$process_state" in
            Z\ *|X\ *) continue ;;
        esac
        case "$process_name" in
            snmpd|snmptrapd)
                command_result="${command_result:+$command_result, }실행 프로세스: $process_name"
                break
                ;;
        esac
    done

    if [[ -n "$command_result" ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="SNMP 서비스가 실행 중입니다. 업무상 필요한 경우 운영 목적과 보호 설정을 확인하세요."
    elif [[ $readable_processes -gt 0 && $EUID -eq 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="현재 실행 환경에서 활성 SNMP 서비스와 실행 중인 SNMP 데몬이 확인되지 않았습니다."
        command_result="활성 SNMP 유닛 및 실행 중인 표준 SNMP 데몬 없음"
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="전체 프로세스 상태를 확인할 수 없어 SNMP 서비스 실행 여부를 검토해야 합니다."
        command_result="프로세스 목록 조회 실패 또는 실행 권한 제한"
    fi

    # 이름이 다른 SNMP 에이전트는 UDP 161 수신으로 확인한다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local udp_list udp_ports="" udp_file
        if udp_list="$(command_ran "ss -H -uln"; ss -H -uln 2>/dev/null)"; then
            udp_ports="$(awk '$4 ~ /:161$/ { n++ } END { print n+0 }' <<< "$udp_list")"
        elif [[ -r /proc/net/udp ]]; then
            local udp_tables=(/proc/net/udp)
            [[ ! -r /proc/net/udp6 ]] || udp_tables+=(/proc/net/udp6)
            udp_ports="$(command_ran "awk FNR > 1 && toupper(\$2) ~ /:00A1\$/ { n++ } END { print n+0 } ${udp_tables[*]}"; awk 'FNR > 1 && toupper($2) ~ /:00A1$/ { n++ } END { print n+0 }' "${udp_tables[@]}" 2>/dev/null)" || udp_ports=""
        fi
        command_executed+="; ss -H -uln (UDP 161)"
        if [[ "$udp_ports" != 0 ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="UDP 161 수신을 확인했거나 조회하지 못했습니다. 해당 포트를 사용하는 서비스를 확인하세요."
            command_result+=" / UDP 161 수신 ${udp_ports:-조회 불가}"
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
