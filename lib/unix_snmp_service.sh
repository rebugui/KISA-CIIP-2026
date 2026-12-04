#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

audit_unix_snmp_service() {
    local platform="$1" etc="$2" result file variable
    local processes=0 native_active=0 startup=0 ports=0 unknown=0
    local process_report="조회 불가" port_report="조회 불가" state_field=s
    local names='snmpd|snmptrapd|snmpdx|snmpdm|snmpdv1|snmpdv3(e|ne)?|aixmibd'
    local pair='^([0-9]+):([0-9]+)$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="SNMP 데몬, 기동 설정 또는 UDP 포트의 실제 사용을 확인하세요."
    command_executed="SNMP 데몬·운영체제 서비스 상태와 UDP 161/162 로컬 목록 조회"

    [[ "$platform" != HP-UX ]] || state_field=state
    if result=$(LC_ALL=C ps -e -o "$state_field" -o comm 2>/dev/null | awk -v names="$names" '
        NR > 1 && $1 ~ /^[A-Za-z]$/ && NF >= 2 {
            seen++
            name=$2
            sub(/^.*\//, "", name)
            if ($1 !~ /^[ZX]$/ && name ~ ("^(" names ")$")) active++
        }
        END { if (!seen) exit 1; print active+0 }
    '); then
        processes="$result"
        process_report="${processes}개"
    else
        unknown=$((unknown + 1))
    fi
    if result=$(count_unix_service_ports UDP '161|162'); then
        ports="$result"
        port_report="${ports}건"
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if result=$(LC_ALL=C lssrc -a 2>/dev/null | awk -v names="$names" '
                $1 == "Subsystem" && $NF == "Status" { seen=1 }
                $1 ~ ("^(" names ")$") {
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                }
                END { if (!seen) exit 1; printf "%d:%d", active, unknown }
            ') && [[ "$result" =~ $pair ]]; then
                native_active="${BASH_REMATCH[1]}"
                unknown=$((unknown + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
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
                        enabled) startup=$((startup + 1)) ;;
                        disabled) ;;
                        *) unknown=$((unknown + 1)) ;;
                    esac
                else
                    unknown=$((unknown + 1))
                fi
            done
            ;;
        Solaris)
            if result=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/(application\/management|network)\/(sma|snmp|snmpd|snmpdx|snmptrapd)(:|$)/ {
                    if ($1 == "online" || $1 == "degraded") active++
                    else if ($1 != "disabled") configured++
                }
                END { if (!seen) exit 1; printf "%d:%d", active, configured }
            ') && [[ "$result" =~ $pair ]]; then
                native_active="${BASH_REMATCH[1]}"
                startup="${BASH_REMATCH[2]}"
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    command_result="실행 중인 SNMP 데몬 ${process_report}, 서비스 활성 ${native_active}건, 기동·미확정 상태 ${startup}건, UDP 로컬 포트 ${port_report}, 조회 불가 ${unknown}건"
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
