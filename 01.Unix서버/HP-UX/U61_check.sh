#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-61
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : SNMP Access Control 설정
# @Description : SNMP 접근 제어 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_snmp_acl() {
    local platform="$1" etc="$2" file counts dialect
    local legacy v3 broad includes explicit unknown views access loopback wildcard other
    local net_files=("$etc/snmp/snmpd.conf" "$etc/snmp/snmpd.local.conf") native_files=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 SNMP 에이전트의 원본·사용자·뷰 제한을 기관 승인 정책과 대조하세요."
    command_none "조회 가능한 SNMP 설정 파일과 필터 조회 도구 없음"
    command_result=""

    case "$platform" in
        AIX) native_files=("$etc/snmpd.conf" "$etc/snmpdv3.conf") ;;
        HP-UX)
            native_files=("$etc/SnmpAgent.d/snmpd.conf")
            if [[ ! "$etc/snmpd.conf" -ef "${native_files[0]}" ]]; then
                native_files+=("$etc/snmpd.conf")
            fi
            ;;
        Solaris) net_files+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf") ;;
    esac

    for file in "${net_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && counts=$(query_snmp_access_counts "$file" acl lines) &&
           [[ "${counts##*$'\n'}" =~ ^([0-9]+:){10}[0-9]+$ ]]; then
            IFS=: read -r legacy v3 broad includes explicit unknown views access loopback wildcard other <<< "${counts##*$'\n'}"
            command_result+="- 점검 대상: $file"$'\n'
            case "$file" in
                */snmpd.local.conf|*/snmp/conf/snmpd.conf) command_result+="  - 적용 여부 확인 필요"$'\n' ;;
            esac
            if [[ "$counts" == *$'\n'* ]]; then
                command_result+="  행번호 지시자"$'\n'"${counts%$'\n'*}"$'\n'
            fi
            command_result+="- Net-SNMP community 기반 지시자: ${legacy}건"$'\n'
            command_result+="- SNMPv3 관련 지시자: ${v3}건"$'\n'
            command_result+="- 원본 전체 허용 후보: ${broad}건"$'\n'
            command_result+="- 별도 원본 지정: ${explicit}건"$'\n'
            command_result+="- 원본 해석 불가: ${unknown}건"$'\n'
            command_result+="- 포함 파일 지시자: ${includes}건"$'\n'
            command_result+="- Net-SNMP 뷰: ${views}건"$'\n'
            command_result+="- 접근 규칙: ${access}건"$'\n'
            command_result+="- 수신 주소 루프백: ${loopback}건"$'\n'
            command_result+="- 전체 주소: ${wildcard}건"$'\n'
            command_result+="- 기타 수신 주소: ${other}건"$'\n'
        else
            command_result+="- Net-SNMP 설정 ($file): 조회 불가"$'\n'
        fi
    done

    for file in ${native_files[@]+"${native_files[@]}"}; do
        if unix_path_blocked "$file"; then
            command_result+="- ${platform} 네이티브 SNMP 설정 ($file): 조회 불가"$'\n'
            continue
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        case "$platform:$file" in
            "AIX:$etc/snmpd.conf") dialect=aixv1 ;;
            "AIX:$etc/snmpdv3.conf") dialect=aixv3 ;;
            *) dialect=hpux ;;
        esac
        if [[ -f "$file" ]] && counts=$(command_exec LC_ALL=C awk -v dialect="$dialect" '# Count source and access declarations without disclosing their contents.
/^[[:space:]]*#/ { next }
{
    directive=tolower($1)
    if (dialect == "hpux") {
        if (tolower($0) !~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) next
        sub(/:.*/, "", directive)
        print NR, directive
        line=$0
        sub(/^[^:]*:[[:space:]]*/, "", line)
        n=split(line, parts, /[[:space:]]+/)
        if (parts[1] == "" || parts[1] ~ /^#/) { unknown++; next }
        restricted=unparsed=0
        for (i=2; i<=n && parts[i] !~ /^#/; i++) {
            if (tolower(parts[i]) !~ /^ip:/) continue
            source=parts[i]
            sub(/^[^:]*:/, "", source)
            if (source == "") source=parts[++i]
            if (source == "" || tolower(source) ~ /^view:/ || source ~ /^#/) break
            for (; i<=n && source !~ /^(#|[[:alpha:]]+:)/; source=parts[++i]) {
                if (source == "0.0.0.0") { restricted=unparsed=0; break }
                if (source ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/) restricted=1
                else unparsed=1
            }
            break
        }
        if (unparsed) unknown++
        else if (restricted) explicit++
        else broad++
        next
    }
    if (directive ~ /^(view|vacm_view)$/) views++
    if (directive == "vacm_access") access++
    if (directive != "community") next
    if (dialect == "aixv1" && tolower($5) == "none") next
    source=(dialect == "aixv3" ? $5 : $3)
    mask=(dialect == "aixv3" ? $6 : $4)
    if ((source == "0.0.0.0" && mask == "0.0.0.0") || (source == "::" && (mask == "0" || mask == "::"))) broad++
    else if (source == "" || source == "-" || mask == "" || mask == "-") unknown++
    else explicit++
}
END { print broad+0, explicit+0, unknown+0, views+0, access+0 }' "$file" 2>/dev/null); then
            read -r broad explicit unknown views access <<< "${counts##*$'\n'}"
            command_result+="- 점검 대상: $file"$'\n'
            if [[ "$file" == "$etc/snmpd.conf" ]]; then
                command_result+="  - 적용 여부 확인 필요"$'\n'
            fi
            if [[ "$counts" == *$'\n'* ]]; then
                command_result+="  행번호 지시자"$'\n'"${counts%$'\n'*}"$'\n'
            fi
            command_result+="- ${platform} 원본 전체 허용 후보: ${broad}건"$'\n'
            command_result+="- ${platform} 별도 원본 지정: ${explicit}건"$'\n'
            command_result+="- ${platform} 원본 해석 불가: ${unknown}건"$'\n'
            command_result+="- ${platform} 뷰: ${views}건"$'\n'
            command_result+="- ${platform} 접근 규칙: ${access}건"$'\n'
        else
            command_result+="- ${platform} 네이티브 SNMP 설정 ($file): 조회 불가"$'\n'
        fi
    done

    if [[ -z "$command_result" ]]; then
        command_result="- SNMP 접근 설정: 기본 경로에 파일 없음"$'\n'
    fi
    case "$platform" in
        AIX|HP-UX|Solaris)
            record_unix_native_filter_evidence "$platform"
            ;;
    esac
    command_result="${command_result%$'\n'}"
}






ITEM_ID="U-61"
ITEM_NAME="SNMP Access Control 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="SNMP 접근 제어 설정을 통해 비인가자의 접근을 차단하기 위함"
GUIDELINE_THREAT="SNMP 서비스에 접근 제어가 설정되어 있지 않을 경우, 비인가자의 접근, 네트워크 정보 유출, 시스템 및 네트워크 설정 변경,DoS 공격 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SNMP 서비스에 접근 제어 설정이 되어 있는 경우"
GUIDELINE_CRITERIA_BAD="SNMP 서비스에 접근 제어 설정이 되어 있지 않은 경우"
GUIDELINE_REMEDIATION="SNMP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 SNMP 서비스 사용 시 SNMP 접근 제어 설정하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_snmp_acl HP-UX /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state HP-UX snmp /etc
    apply_unix_service_state SNMP

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_snmp /etc/snmp/snmpd.conf /etc/snmp/snmpd.local.conf /etc/SnmpAgent.d/snmpd.conf /etc/snmpd.conf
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
