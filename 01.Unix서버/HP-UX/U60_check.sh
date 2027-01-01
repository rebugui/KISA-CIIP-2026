#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-60
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 중
# @Title       : SNMP Community String 복잡성 설정
# @Description : public, private 이외 community 사용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

unix_path_blocked() {
    local path="$1"
    while [[ ! -e "$path" && "$path" == /?*/* ]]; do path="${path%/*}"; done
    [[ -d "$path" && ! -x "$path" ]]
}

audit_unix_snmp_community() {
    local platform="$1" etc="$2" file dialect counts checked weak unresolved
    local total=0 own=0 violations=0 scoped_weak=0 unsure_weak=0 pending=0 details="" display
    local unsure
    local files=("$etc/snmp/snmpd.conf" "$etc/snmp/snmpd.local.conf" "$etc/snmp/snmp.conf" "$etc/snmp/snmp.local.conf") scoped
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 설정의 범위와 SNMPv3 인증 정책을 확인하세요."
    command_executed=""

    case "$platform" in
        AIX) files+=("$etc/snmpd.conf" "$etc/snmpdv3.conf") ;;
        HP-UX)
            files+=("$etc/SnmpAgent.d/snmpd.conf")
            [[ "$etc/snmpd.conf" -ef "$etc/SnmpAgent.d/snmpd.conf" ]] || files+=("$etc/snmpd.conf")
            files+=("$etc/snmp/conf/snmpd.conf")
            ;;
        Solaris) files+=("$etc/sma/snmp/snmpd.local.conf" "$etc/net-snmp/snmp/snmpd.local.conf" "$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf") ;;
    esac
    for file in "${files[@]}"; do
        if unix_path_blocked "$file"; then
            pending=$((pending + 1))
            continue
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        case "$file" in
            "$etc/snmpd.conf") dialect=any ;;
            "$etc/SnmpAgent.d/snmpd.conf") dialect=hpux ;;
            "$etc/snmp/conf/snmpd.conf") dialect=any ;;
            *) dialect=net ;;
        esac
        scoped=0 unsure=0
        # 이 경로는 가이드의 HP-UX 절차에 없어 실행 중인 snmpd가 읽는지 확인할 수 없다.
        [[ "$file" != "$etc/snmp/conf/snmpd.conf" ]] || unsure=1
        [[ "$file" != */snmp.conf && "$file" != */snmp.local.conf ]] || scoped=1
        if [[ -f "$file" ]] && counts=$(command_exec LC_ALL=C awk -v unsure="$unsure" -v scoped="$scoped" -v dialect="$dialect" '# Count policy results without emitting community values or credentials.
/^[[:space:]]*#/ { next }
# snmpd.conf에서 구역 표식과 지시자를 한 줄에 쓴 경우 실제 적용 여부를 확인한다.
!scoped && tolower($0) ~ /^[[:space:]]*\[[[:space:]]*snmpd[[:space:]]*\][[:space:]]*[^#[:space:]]/ {
    unresolved++
    print "  - 적용 여부 확인 필요", NR "행:", $0
    next
}
# snmpd는 snmp.conf에서 [snmpd] 구역만 읽는다. 구역 이름 뒤에 지시자가 있으면 그 줄에만 적용된다.
scoped {
    inside=section
    if ($0 ~ /^[[:space:]]*\[/) {
        inside=(tolower($0) ~ /^[[:space:]]*\[[[:space:]]*snmpd[[:space:]]*\]/)
        sub(/^[^]]*\][[:space:]]*/, "")
        if ($0 == "" || $0 ~ /^#/) { section=inside; next }
    }
    if (!inside) next
}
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
    if (dialect ~ /^(net|any)$/ && directive ~ /^(ro|rw)community6?$/) value=$2
    else if (dialect ~ /^(net|any)$/ && directive ~ /^com2sec(6|unix)?$/)
        value=($2 == "-Cn" ? $6 : $4)
    else if (unsure && directive ~ /^(read|write)-community$/) value=$2
    else if (dialect ~ /^(hpux|any)$/ && tolower($0) ~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) {
        value=$0
        sub(/^[^:]*:[[:space:]]*/, "", value)
        sub(/[[:space:]].*$/, "", value)
    } else {
        if (dialect ~ /^(hpux|any)$/ && directive ~ /^(get|set)-community-name($|=)/) unresolved++
        next
    }

    if (value == "" || value ~ /["\\]/ || value ~ /^#/ || value ~ /[^!-~]/) {
        unresolved++
        next
    }
    checked++
    if (tolower(value) ~ /^(public|private)$/ ||
        value !~ /[A-Za-z]/ || value !~ /[0-9]/ ||
        (value ~ /[^A-Za-z0-9]/ ? length(value) < 8 : length(value) < 10)) {
        weak++
        name=$1
        sub(/:.*/, "", name)
        print "  -", NR "행", name, value
    }
}
END { printf "%d:%d:%d", checked, weak, unresolved }' "$file" 2>/dev/null) &&
           [[ "${counts##*$'\n'}" =~ ^[0-9]+:[0-9]+:[0-9]+$ ]]; then
            IFS=: read -r checked weak unresolved <<< "${counts##*$'\n'}"
            if (( weak == 0 )) && [[ "$counts" == *$'\n'* ]]; then
                ciip_display_name display "$file"
                details+=$'\n'"- $display:"$'\n'"${counts%$'\n'*}"
            elif (( weak > 0 )); then
                ciip_display_name display "$file"
                if (( scoped )); then
                    scoped_weak=$((scoped_weak + weak))
                    details+=$'\n'"- 적용 여부 확인 필요 $display의 [snmpd] 구역(기준 미충족 ${weak}건):"$'\n'"${counts%$'\n'*}"
                elif (( unsure )); then
                    unsure_weak=$((unsure_weak + weak))
                    details+=$'\n'"- 적용 여부 확인 필요 $display(기준 미충족 ${weak}건):"$'\n'"${counts%$'\n'*}"
                else
                    details+=$'\n'"- 미충족 $display:"$'\n'"${counts%$'\n'*}"
                fi
            fi
            total=$((total + checked))
            # snmp.conf의 값은 실행 중인 snmpd에 적용되는지 확인할 수 없어 양호나 취약의 근거로 쓰지 않는다.
            if (( scoped || unsure )); then
                pending=$((pending + weak + unresolved))
            else
                own=$((own + checked))
                violations=$((violations + weak))
                pending=$((pending + unresolved))
            fi
        else
            pending=$((pending + 1))
        fi
    done

    printf -v command_result -- '- SNMP community 확인: %s건\n- 복잡성 기준 미충족: %s건\n- 추가 확인: %s건' "$total" "$violations" "$pending"
    command_result+="$details"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 SNMP 설정에서 community 복잡성 기준을 충족하지 않는 항목이 있습니다."
    elif (( own > 0 && pending == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 경로의 community가 복잡성 기준을 충족합니다."
    elif (( unsure_weak > 0 )); then
        inspection_summary="/etc/snmp/conf/snmpd.conf에 복잡성 기준을 충족하지 않는 community가 있습니다. 실행 중인 snmpd가 이 파일을 읽는지 확인하세요."
    elif (( scoped_weak > 0 )); then
        inspection_summary="snmp.conf의 [snmpd] 구역에 복잡성 기준을 충족하지 않는 community가 있습니다. 실행 중인 snmpd에 적용되는지 확인하세요."
    fi
}



ITEM_ID="U-60"
ITEM_NAME="SNMP Community String 복잡성 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="SNMP 서비스의 Community String의 복잡성 설정을 통해 비인가자의 비밀번호 추측 공격에 대비하기 위함"
GUIDELINE_THREAT="Community String에 복잡성 설정이 되어 있지 않을 경우, 비인가자가 비밀번호 추측 공격을 통해 계정 탈취 시 환경 설정 파일 열람 및 수정, 각종 정보 수집, 관리자 권한 획득 등 다양한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP Community String 기본값인 'public', 'private'이 아닌 영문자, 숫자 포함 10 자리 이상 또는 영문자, 숫자, 특수 문자 포함 8 자리 이상인 경우 ※ SNMPv3의 경우 별도 인증 기능을 사용하고, 해당 비밀번호가 복잡도를 만족하는 경우 양호"
GUIDELINE_CRITERIA_BAD="아래의 내용 중 하나라도 해당되는 경우 1. SNMP Community String 기본값인'public', 'private'일 경우 2. 영문자, 숫자 포함 10 자리 미만인 경우 3. 영문자, 숫자, 특수 문자 포함 8 자리 미만인 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 SNMP 서비스 사용 시 SNMP Community String 기본값인 'public', 'private'이 아닌 영문자, 숫자 포함 10 자리 이상 또는 영문자, 숫자, 특수 문자 포함 8 자리 이상으로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_snmp_community HP-UX /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state HP-UX snmp /etc
    apply_unix_service_state SNMP
    if ciip_reference_begin; then
        local ref_file ref_name ref_lines
        for ref_file in /etc/SnmpAgent.d/snmpd.conf /etc/snmpd.conf /etc/snmp/snmpd.conf /etc/snmp/conf/snmpd.conf \
            /etc/snmp/snmpd.local.conf /etc/snmp/snmp.conf /etc/snmp/snmp.local.conf; do
            ciip_display_name ref_name "$ref_file"
            # 판정에서 읽는 나머지 파일은 있을 때만 적는다.
            if [[ "$ref_file" == */snmpd.local.conf || "$ref_file" == */snmp.conf || "$ref_file" == */snmp.local.conf ]] &&
               [[ ! -e "$ref_file" && ! -L "$ref_file" ]] && ! unix_path_blocked "$ref_file"; then continue; fi
            if [[ ! -e "$ref_file" && ! -L "$ref_file" ]]; then
                if unix_path_blocked "$ref_file"; then command_result+=$'\n'"- 참고 $ref_name: 확인 불가"
                else command_result+=$'\n'"- 참고 $ref_name: 파일 없음"; fi
            elif [[ -f "$ref_file" && -r "$ref_file" ]] && ref_lines=$(command_exec LC_ALL=C awk '
                !/^[[:space:]]*(#|$)/ { print "  - " NR "행 " $0 }
            ' "$ref_file" 2>/dev/null); then
                command_result+=$'\n'"- 참고 $ref_name 설정 줄:"
                if [[ -n "$ref_lines" ]]; then command_result+=$'\n'"$ref_lines"; else command_result+=" 없음"; fi
            else
                command_result+=$'\n'"- 참고 $ref_name: 확인 불가"
            fi
        done
        if ref_lines=$(command_exec uname -a 2>/dev/null); then command_result+=$'\n'"- 참고 운영체제: $ref_lines"
        else command_result+=$'\n- 참고 운영체제: 확인 불가'; fi
        ciip_reference_end
    else
        command_result+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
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
