#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/linux_snmp_access.sh"
source "$(dirname "${BASH_SOURCE[0]}")/unix_access_control_evidence.sh"

audit_unix_snmp_acl() {
    local platform="$1" etc="$2" file counts dialect
    local legacy v3 broad includes explicit unknown views access loopback wildcard other
    local net_files=("$etc/snmp/snmpd.conf") native_files=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 SNMP 에이전트의 원본·사용자·뷰 제한을 기관 승인 정책과 대조하세요."
    command_executed="기본 SNMP 설정에서 원본·뷰·수신 주소 선언 조회"
    command_result=""

    case "$platform" in
        AIX) native_files=("$etc/snmpd.conf" "$etc/snmpdv3.conf") ;;
        HP-UX) native_files=("$etc/SnmpAgent.d/snmpd.conf") ;;
        Solaris) net_files+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf") ;;
    esac

    for file in "${net_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && counts=$(query_snmp_access_counts "$file" acl) &&
           [[ "$counts" =~ ^([0-9]+:){10}[0-9]+$ ]]; then
            IFS=: read -r legacy v3 broad includes explicit unknown views access loopback wildcard other <<< "$counts"
            command_result+="Net-SNMP community 기반 지시자 ${legacy}건, SNMPv3 관련 지시자 ${v3}건, 원본 전체 허용 후보 ${broad}건, 별도 원본 지정 ${explicit}건, 원본 해석 불가 ${unknown}건, 포함 파일 지시자 ${includes}건"$'\n'
            command_result+="Net-SNMP 뷰 ${views}건, 접근 규칙 ${access}건, 수신 주소 루프백 ${loopback}건, 전체 주소 ${wildcard}건, 기타 ${other}건"$'\n'
        else
            command_result+="Net-SNMP 설정 조회 불가"$'\n'
        fi
    done

    for file in ${native_files[@]+"${native_files[@]}"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        case "$file" in
            "$etc/snmpd.conf") dialect=aixv1 ;;
            "$etc/snmpdv3.conf") dialect=aixv3 ;;
            *) dialect=hpux ;;
        esac
        if [[ -f "$file" ]] && counts=$(LC_ALL=C awk -v dialect="$dialect" -f "${LIB_DIR}/snmp_native_acl.awk" "$file" 2>/dev/null); then
            read -r broad explicit unknown views access <<< "$counts"
            command_result+="${platform} 원본 전체 허용 후보 ${broad}건, 별도 원본 지정 ${explicit}건, 원본 해석 불가 ${unknown}건, 뷰 ${views}건, 접근 규칙 ${access}건"$'\n'
        else
            command_result+="${platform} 네이티브 SNMP 설정 조회 불가"$'\n'
        fi
    done

    if [[ -z "$command_result" ]]; then
        command_result="기본 경로에서 SNMP 접근 설정을 조회하지 못했습니다."$'\n'
    fi
    case "$platform" in
        AIX|HP-UX|Solaris)
            command_executed+=" 및 플랫폼별 활성 필터 조회"
            record_unix_native_filter_evidence "$platform"
            ;;
    esac
    command_result="${command_result%$'\n'}"
}
