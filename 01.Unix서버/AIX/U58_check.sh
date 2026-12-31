#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-58
# @Category    : Unix Server
# @Platform    : AIX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"
source "${SCRIPT_DIR}/lib/aix_startup.sh"

audit_unix_snmp_service() {
    local platform="$1" etc="$2" result file variable
    local processes=0 native_active=0 startup=0 ports=0 unknown=0
    local process_report="조회 불가" port_report="조회 불가" state_field=s
    local names='snmpd|snmptrapd|snmpdx|snmpdm|snmpdv1|snmpdv3(e|ne)?'
    local pair='^([0-9]+):([0-9]+)$'
    local details="" display
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="SNMP 데몬, 기동 설정 또는 UDP 포트의 실제 사용을 확인하세요."

    [[ "$platform" != HP-UX ]] || state_field=state
    if result=$(command_exec LC_ALL=C ps -e -o "$state_field" -o comm 2>/dev/null | awk -v names="$names" '
        NR > 1 && $1 ~ /^[A-Za-z]$/ && NF >= 2 {
            seen++
            name=$2
            sub(/^.*\//, "", name)
            if ($1 !~ /^[ZX]$/ && name ~ ("^(" names ")$")) {
                active++
                list=list "\n- 프로세스: " name
            }
        }
        END { if (!seen) exit 1; print (active+0) list }
    '); then
        processes="${result%%$'\n'*}"
        details="${result#"$processes"}"
        process_report="${processes}개"
    elif [[ "$platform" == AIX ]] && result=$(count_unix_daemons "$names" details); then
        # AIX ps가 상태 지정자를 거부하면 실행 파일 이름만으로 확인한다.
        processes="${result%%$'\n'*}"
        details="${result#"$processes"}"
        process_report="${processes}개"
    else
        unknown=$((unknown + 1))
    fi
    # 일반 계정에 init이 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
    if [[ "$process_report" != "조회 불가" ]] && ! count_unix_daemons init >/dev/null; then
        unknown=$((unknown + 1))
        details+=$'\n- 확인하지 못한 것: 다른 계정의 프로세스'
    fi
    if result=$(count_unix_service_ports UDP '161|162'); then
        ports="$result"
        port_report="${ports}건"
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C lssrc -a 2>/dev/null | awk -v names="$names" '
                $1 == "Subsystem" && $NF == "Status" { seen=1 }
                $1 ~ ("^(" names ")$") {
                    if ($NF != "inoperative") list=list "\n- SRC: " $1 " " $NF
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                }
                END { if (!seen) exit 1; printf "%d:%d%s", active, unknown, list }
            ') && [[ "${result%%$'\n'*}" =~ $pair ]]; then
                details+="${result#"${BASH_REMATCH[0]}"}"
                native_active="${BASH_REMATCH[1]}"
                unknown=$((unknown + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
            fi
            # 지금 꺼져 있어도 부팅 때 시작되면 사용하지 않는 것으로 보지 않는다.
            local startup_count=0 startup_unknown=0 startup_details=""
            aix_startup_snmp "$etc/inittab" "$etc/rc.tcpip" "$etc/rc.d" "$names"
            startup=$((startup + startup_count))
            unknown=$((unknown + startup_unknown))
            details+="$startup_details"
            # aixmibd는 SNMP 요청을 직접 받지 않으므로 실행 근거로 세지 않는다.
            if result=$(count_unix_daemons aixmibd) && (( result > 0 )); then
                details+=$'\n- 참고: aixmibd 실행 중(SNMP 실행 근거로 세지 않음)'
            fi
            ;;
        HP-UX)
            for variable in MASTER HPUNIX MIB2 TRAPDEST; do
                case "$variable" in
                    MASTER) file="$etc/rc.config.d/SnmpMaster" ;;
                    HPUNIX) file="$etc/rc.config.d/SnmpHpunix" ;;
                    MIB2) file="$etc/rc.config.d/SnmpMib2" ;;
                    TRAPDEST) file="$etc/rc.config.d/SnmpTrpDst" ;;
                esac
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(read_unix_startup_switch "$file" "SNMP_${variable}_START"); then
                    case "$result" in
                        enabled)
                            startup=$((startup + 1))
                            ciip_display_name display "$file"
                            details+=$'\n'"- $display: SNMP_${variable}_START=1"
                            ;;
                        disabled) ;;
                        *) unknown=$((unknown + 1)) ;;
                    esac
                else
                    unknown=$((unknown + 1))
                fi
            done
            ;;
        Solaris)
            if result=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/(application\/management|network)\/(sma|net-snmp|snmp|snmpd|snmpdx|snmptrapd)(:|$)/ {
                    if ($1 == "online" || $1 == "degraded") active++
                    else if ($1 != "disabled") configured++
                    if ($1 != "disabled") list=list "\n- SMF: " $2 " " $1
                }
                END { if (!seen) exit 1; printf "%d:%d%s", active, configured, list }
            ') && [[ "${result%%$'\n'*}" =~ $pair ]]; then
                details+="${result#"${BASH_REMATCH[0]}"}"
                native_active="${BASH_REMATCH[1]}"
                startup="${BASH_REMATCH[2]}"
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    printf -v command_result -- '- 실행 중인 SNMP 데몬: %s\n- 서비스 활성: %s건\n- 기동·미확정 상태: %s건\n- UDP 로컬 포트: %s\n- 조회 불가: %s건' \
        "$process_report" "$native_active" "$startup" "$port_report" "$unknown"
    command -v lssrc >/dev/null 2>&1 || command_result+=$'\n- lssrc: 명령 없음'
    command_result+="$details"
    if (( processes + native_active > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="SNMP 서비스 실행 근거가 확인되었습니다. 업무 사용 목적과 보호 설정을 확인하세요."
    elif (( unknown == 0 && startup == 0 && ports == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 SNMP 서비스의 실행 또는 기동 근거를 찾지 못했습니다."
    fi
}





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


    local status inspection_summary command_result
    audit_unix_snmp_service AIX /etc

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
