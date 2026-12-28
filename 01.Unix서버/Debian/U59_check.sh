#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-59
# @Category    : Unix Server
# @Platform    : Debian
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

query_snmp_access_counts() {
    command_ran "awk (SNMP 접근 설정) ${1:-/etc/snmp/snmpd.conf}"
    LC_ALL=C awk -v scope="${2:-versions}" '
        /^[[:space:]]*#/ { next }
        {
            directive=tolower($1)
            if (scope == "acl") {
                if (directive == "view") views++
                if (directive == "access" || directive == "authaccess") access++
                if (directive == "agentaddress") {
                    for (i=2; i<=NF && $i !~ /^#/; i++) {
                        count=split(tolower($i), endpoints, ",")
                        for (j=1; j<=count; j++) {
                            if (endpoints[j] == "") continue
                            endpoint=endpoints[j]
                            sub(/^(udp|tcp)6?:/, "", endpoint)
                            if (endpoint ~ /^(127[.][0-9.]+|localhost|\[::1\])(:[0-9]+)?$/) loopback++
                            else if (endpoint ~ /^([0-9]+|[*](:[0-9]+)?|0[.]0[.]0[.]0(:[0-9]+)?|\[::\](:[0-9]+)?|:[0-9]+)$/) wildcard++
                            else other++
                        }
                    }
                }
            }
            if (directive ~ /^include(file|dir|search)?$/) { includes++; next }
            if (directive ~ /^(ro|rw)user$/ || (directive == "group" && tolower($3) == "usm")) v3++
            if (directive ~ /^(ro|rw)community6?$/) {
                legacy++
                source_field=3
                source=($3 ~ /^#/ ? "" : $3)
            } else if (directive ~ /^com2sec6?$/) {
                legacy++
                source_field=($2 == "-Cn" ? 5 : 3)
                source=$source_field
                if (scope == "acl" && (NF <= source_field || $(source_field+1) ~ /^#/)) { unknown++; next }
            } else next
            if (scope == "acl") {
                ambiguous=(NF < 2 || $2 ~ /^#/ || source ~ /^-/)
                for (k=2; k<=source_field; k++) if ($k ~ /["\\]/) ambiguous=1
                if (ambiguous) { unknown++; next }
            }
            if (source == "" || tolower(source) == "default" || source ~ /^(0[.]0[.]0[.]0\/(0|0[.]0[.]0[.]0)|::\/0)$/) broad++
            else explicit++
        }
        END {
            printf "%d:%d:%d:%d", legacy, v3, broad, includes
            if (scope == "acl")
                printf ":%d:%d:%d:%d:%d:%d:%d", explicit, unknown, views, access, loopback, wildcard, other
        }
    ' "${1:-/etc/snmp/snmpd.conf}" 2>/dev/null
}



ITEM_ID="U-59"
ITEM_NAME="안전한 SNMP 버전 사용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 SNMP 버전 사용으로 전송되는 데이터를 보호하기 위함"
GUIDELINE_THREAT="SNMP 버전이 기준보다 낮을 경우, 응답 패킷이 평문으로 전송되어 스니 핑 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP 서비스를 v3 이상으로 사용하는 경우"
GUIDELINE_CRITERIA_BAD="SNMP 서비스를 v2 이하로 사용하는 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 SNMP 서비스 사용 시 SNMP 버전을 v3 이상으로 적용하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 SNMP의 허용 프로토콜 버전과 SNMPv3 적용 범위를 확인하세요."
    local command_result="기본 Net-SNMP 설정을 조회할 수 없습니다."
    local command_executed="Net-SNMP 기본 설정의 접근 지시자 집계"
    local counts
    if counts="$(query_snmp_access_counts)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        command_result="community 기반 지시자 ${BASH_REMATCH[1]}건, SNMPv3 관련 지시자 ${BASH_REMATCH[2]}건, 원본 전체 허용 후보 ${BASH_REMATCH[3]}건, 포함 파일 지시자 ${BASH_REMATCH[4]}건"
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
