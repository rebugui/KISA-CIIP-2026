#!/bin/bash

audit_unix_snmp_community() {
    local platform="$1" etc="$2" file dialect counts checked weak unresolved
    local total=0 violations=0 pending=0
    local files=("$etc/snmp/snmpd.conf")
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 설정의 범위와 SNMPv3 인증 정책을 확인하세요."
    command_executed="공급사 및 Net-SNMP 설정의 community 복잡성 결과만 집계"

    case "$platform" in
        AIX) files+=("$etc/snmpd.conf" "$etc/snmpdv3.conf") ;;
        HP-UX) files+=("$etc/SnmpAgent.d/snmpd.conf") ;;
        Solaris) files+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf") ;;
    esac
    for file in "${files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        case "$file" in
            "$etc/snmpd.conf"|"$etc/snmpdv3.conf") dialect=aix ;;
            "$etc/SnmpAgent.d/snmpd.conf") dialect=hpux ;;
            *) dialect=net ;;
        esac
        if [[ -f "$file" ]] && counts=$(LC_ALL=C awk -v dialect="$dialect"             -f "${LIB_DIR}/snmp_community_policy.awk" "$file" 2>/dev/null) &&
           [[ "$counts" =~ ^[0-9]+:[0-9]+:[0-9]+$ ]]; then
            IFS=: read -r checked weak unresolved <<< "$counts"
            total=$((total + checked))
            violations=$((violations + weak))
            pending=$((pending + unresolved))
        else
            pending=$((pending + 1))
        fi
    done

    command_result="SNMP community 확인 ${total}건, 복잡성 기준 미충족 ${violations}건, 추가 확인 ${pending}건"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 SNMP 설정에서 community 복잡성 기준을 충족하지 않는 항목이 있습니다."
    elif (( total > 0 && pending == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 경로의 community가 복잡성 기준을 충족합니다."
    fi
}
