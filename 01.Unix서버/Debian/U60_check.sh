#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-60
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : SNMP Community String 복잡성 설정
# @Description : public, private 이외 community 사용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

ITEM_ID="U-60"
ITEM_NAME="SNMP Community String 복잡성 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="SNMP 서비스의 Community String의 복잡성 설정을 통해 비인가자의 비밀번호 추측 공격에 대비하기 위함"
GUIDELINE_THREAT="Community String에 복잡성 설정이 되어 있지 않을 경우, 비인가자가 비밀번호 추측 공격을 통해 계정 탈취 시 환경 설정 파일 열람 및 수정, 각종 정보 수집, 관리자 권한 획득 등 다양한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP Community String 기본값인 'public', 'private'이 아닌 영문자, 숫자 포함 10 자리 이상 또는 영문자, 숫자, 특수 문자 포함 8 자리 이상인 경우 ※ SNMPv3의 경우 별도 인증 기능을 사용하고, 해당 비밀번호가 복잡 도를 만족하는 경우 양호"
GUIDELINE_CRITERIA_BAD="아래의 내용 중 하나라도 해당되는 경우 1. SNMP Community String 기본값인'public', 'private'일 경우 2. 영문자, 숫자 포함 10 자리 미만인 경우 3. 영문자, 숫자, 특수 문자 포함 8 자리 미만인 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 SNMP 서비스 사용 시 SNMP Community String 기본값인 'public', 'private'이 아닌 영문자, 숫자 포함 10 자리 이상 또는 영문자, 숫자, 특수 문자 포함 8 자리 이상으로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 SNMP 에이전트의 구성 범위와 인증 정책을 확인하세요."
    local command_result="/etc/snmp/snmpd.conf의 community 정책 집계를 확보하지 못했습니다." command_executed="Net-SNMP의 기본 설정에서 community 필드의 복잡성만 집계"
    local counts
    if counts="$(LC_ALL=C awk -v dialect=net '# Count policy results without emitting community values or credentials.
/^[[:space:]]*#/ { next }
{
    directive=tolower($1)
    if (directive ~ /^include(file|dir|search)?$/) {
        unresolved++
        next
    }
    if (directive ~ /^(ro|rw)user$/ ||
        directive ~ /^(createuser|usmuser|usm_user)$/ ||
        (directive ~ /^(group|vacm_group)$/ && tolower($3) == "usm")) {
        unresolved++
        next
    }
    if (dialect == "net" && directive ~ /^(ro|rw)community6?$/) value=$2
    else if (dialect == "net" && directive ~ /^com2sec(6|unix)?$/)
        value=($2 == "-Cn" ? $6 : $4)
    else if (dialect == "aix" && directive == "community") value=$2
    else if (dialect == "hpux" && tolower($0) ~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) {
        value=$0
        sub(/^[^:]*:[[:space:]]*/, "", value)
        sub(/[[:space:]].*$/, "", value)
    } else next

    if (value == "" || value ~ /["\\]/ || value ~ /^#/ || value ~ /[^!-~]/) {
        unresolved++
        next
    }
    checked++
    if (tolower(value) ~ /^(public|private)$/ ||
        value !~ /[A-Za-z]/ || value !~ /[0-9]/ ||
        (value ~ /[^A-Za-z0-9]/ ? length(value) < 8 : length(value) < 10)) weak++
}
END { printf "%d:%d:%d", checked, weak, unresolved }' /etc/snmp/snmpd.conf 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local checked="${BASH_REMATCH[1]}" weak="${BASH_REMATCH[2]}" unresolved="${BASH_REMATCH[3]}"
        command_result="SNMP community 확인 ${checked}건, 복잡성 기준 미충족 ${weak}건, 추가 확인 ${unresolved}건"
        if (( weak > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="기본 SNMP 설정에 복잡성 기준을 충족하지 않는 community가 있습니다."
        elif (( checked > 0 && unresolved == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="기본 설정에서 확인한 community가 복잡성 기준을 충족합니다."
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
