#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-59
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : 안전한 SNMP 버전 사용
# @Description : SNMP v3 사용 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_snmp_versions() {
    local platform="$1" etc="$2" file counts legacy v3 broad includes groups users
    local count_pattern='^[0-9]+:[0-9]+:[0-9]+:[0-9]+$'
    local net_configs=("$etc/snmp/snmpd.conf" "$etc/snmp/snmpd.local.conf")
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 SNMP 에이전트의 허용 버전과 SNMPv3 접근 정책을 확인하세요."
    command_none "기본 경로에서 조회 가능한 SNMP 설정 파일 없음"
    command_result=""

    if [[ "$platform" == Solaris ]]; then
        net_configs+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf")
    fi
    for file in "${net_configs[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && counts=$(query_snmp_access_counts "$file" versions lines) &&
           [[ "${counts##*$'\n'}" =~ $count_pattern ]]; then
            IFS=: read -r legacy v3 broad includes <<< "${counts##*$'\n'}"
            command_result+="- 점검 대상: $file"$'\n'
            case "$file" in
                */snmpd.local.conf|*/snmp/conf/snmpd.conf) command_result+="  - 적용 여부 확인 필요"$'\n' ;;
            esac
            if [[ "$counts" == *$'\n'* ]]; then
                command_result+="  행번호 지시자"$'\n'"${counts%$'\n'*}"$'\n'
            fi
            command_result+="- Net-SNMP community 기반 지시자: ${legacy}건"$'\n'
            command_result+="- SNMPv3 접근 지시자: ${v3}건"$'\n'
            command_result+="- 원본 전체 허용 후보: ${broad}건"$'\n'
            command_result+="- 포함 지시자: ${includes}건"$'\n'
        else
            command_result+="- Net-SNMP 설정 ($file): 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            for file in "$etc/snmpdv3.conf" "$etc/snmpd.conf"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && counts=$(command_exec LC_ALL=C awk '
                    {
                        directive=tolower($1)
                        model=tolower($3)
                        if (directive ~ /^(community|vacm_group|usm_user)$/) print NR, directive
                        if (directive == "community") community++
                        if (directive == "vacm_group" && model ~ /^(snmpv1|snmpv2c)$/) legacy++
                        if (directive == "vacm_group" && model ~ /^(usm|-)$/) usm++
                        if (directive == "usm_user") users++
                    }
                    END { print community+0, legacy+0, usm+0, users+0 }
                ' "$file" 2>/dev/null); then
                    read -r legacy groups v3 users <<< "${counts##*$'\n'}"
                    command_result+="- 점검 대상: $file"$'\n'
                    if [[ "$counts" == *$'\n'* ]]; then
                        command_result+="  행번호 지시자"$'\n'"${counts%$'\n'*}"$'\n'
                    fi
                    command_result+="- AIX community 선언: ${legacy}건"$'\n'
                    command_result+="- v1·v2c 그룹: ${groups}건"$'\n'
                    command_result+="- USM 그룹: ${v3}건"$'\n'
                    command_result+="- USM 사용자 선언: ${users}건"$'\n'
                else
                    command_result+="- AIX SNMP 설정 ($file): 조회 불가"$'\n'
                fi
            done
            ;;
        HP-UX)
            file="$etc/SnmpAgent.d/snmpd.conf"
            if [[ -e "$file" || -L "$file" ]]; then
                if [[ -f "$file" ]] && counts=$(command_exec LC_ALL=C awk '
                    tolower($0) ~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/ { count++ }
                    END { print count+0 }
                ' "$file" 2>/dev/null); then
                    command_result+="- HP-UX community 지시자: ${counts}건"$'\n'
                else
                    command_result+="- HP-UX SNMP 설정 ($file): 조회 불가"$'\n'
                fi
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- SNMP 접근 설정: 기본 경로에서 조회 불가}"
}




ITEM_ID="U-59"
ITEM_NAME="안전한 SNMP 버전 사용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 SNMP 버전 사용으로 전송되는 데이터를 보호하기 위함"
GUIDELINE_THREAT="SNMP 버전이 기준보다 낮을 경우, 응답 패킷이 평문으로 전송되어 스니핑 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP 서비스를 v3 이상으로 사용하는 경우"
GUIDELINE_CRITERIA_BAD="SNMP 서비스를 v2 이하로 사용하는 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 SNMP 서비스 사용 시 SNMP 버전을 v3 이상으로 적용하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result
    audit_unix_snmp_versions AIX /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state AIX snmp /etc
    apply_unix_service_state SNMP

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_file snmp_start /etc/rc.tcpip "snmpd 버전·설정 지정"
    fi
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
