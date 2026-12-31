#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-61
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : SNMP Access Control 설정
# @Description : SNMP 접근 제어 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1
command_log_start

audit_unix_snmp_acl() {
    local platform="$1" etc="$2" file counts dialect
    local legacy v3 broad includes explicit unknown views access loopback wildcard other
    local net_files=("$etc/snmp/snmpd.conf" "$etc/snmp/snmpd.local.conf") native_files=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 SNMP 에이전트의 원본·사용자·뷰 제한을 기관 승인 정책과 대조하세요."
    command_result=""

    case "$platform" in
        AIX) native_files=("$etc/snmpd.conf" "$etc/snmpdv3.conf") ;;
        HP-UX) native_files=("$etc/SnmpAgent.d/snmpd.conf") ;;
        Solaris) net_files+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf") ;;
    esac

    command_none "기본 경로에 SNMP 설정 파일이 없음"
    for file in "${net_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && counts=$(query_snmp_access_counts "$file" acl) &&
           [[ "$counts" =~ ^([0-9]+:){10}[0-9]+$ ]]; then
            IFS=: read -r legacy v3 broad includes explicit unknown views access loopback wildcard other <<< "$counts"
            command_result+="- 설정 파일: ${file}"$'\n'
            command_result+="- community 기반 지시자: ${legacy}건, SNMPv3 관련 지시자: ${v3}건"$'\n'
            command_result+="- 접근 원본: 제한 없음 ${broad}건, 별도 지정 ${explicit}건, 해석 불가 ${unknown}건"$'\n'
            command_result+="- 뷰: ${views}건, 접근 규칙: ${access}건, 포함 파일 지시자: ${includes}건"$'\n'
            command_result+="- 수신 주소: 루프백 ${loopback}건, 전체 주소 ${wildcard}건, 기타 ${other}건"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done

    for file in ${native_files[@]+"${native_files[@]}"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        case "$file" in
            "$etc/snmpd.conf") dialect=aixv1 ;;
            "$etc/snmpdv3.conf") dialect=aixv3 ;;
            *) dialect=hpux ;;
        esac
        if [[ -f "$file" ]] && counts=$(command_exec LC_ALL=C awk -v dialect="$dialect" '# Count source and access declarations without disclosing their contents.
/^[[:space:]]*#/ { next }
{
    directive=tolower($1)
    if (dialect == "hpux") {
        if (tolower($0) !~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) next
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
            read -r broad explicit unknown views access <<< "$counts"
            command_result+="- ${file} 접근 원본: 제한 없음 ${broad}건, 별도 지정 ${explicit}건, 해석 불가 ${unknown}건"$'\n'
            command_result+="- ${file} 뷰: ${views}건, 접근 규칙: ${access}건"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done

    if [[ -z "$command_result" ]]; then
        command_result="- SNMP 접근 설정: 기본 경로에서 찾지 못함"$'\n'
    fi
    case "$platform" in
        AIX|HP-UX|Solaris)
            record_unix_native_filter_evidence "$platform"
            ;;
    esac
    command_result="${command_result%$'\n'}"
}

query_snmp_access_counts() {
    command_exec LC_ALL=C awk -v scope="${2:-versions}" '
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

record_unix_filter_output() {
    local label="$1" lines
    shift
    if lines=$(command_exec LC_ALL=C "$@" 2>/dev/null | awk '/[^[:space:]]/ { n++ } END { print n+0 }'); then
        command_result+="- $label: 출력 ${lines}줄"$'\n'
    else
        command_result+="- $label: 확인 불가 (조회 실패)"$'\n'
    fi
}

record_unix_native_filter_evidence() {
    local platform="$1"
    case "$platform" in
        AIX)
            record_unix_filter_output "IP Security IPv4 활성 목록" lsfilt -v 4 -a
            record_unix_filter_output "IP Security IPv6 활성 목록" lsfilt -v 6 -a
            ;;
        HP-UX)
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
        Solaris)
            record_unix_filter_output "PF 기본 규칙 목록" pfctl -sr
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
    esac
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
    local -a reference_snmpd_files=()
    local status inspection_summary command_result
    audit_unix_snmp_acl Debian /etc

    local service_state service_evidence
    read_linux_service_state snmp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state SNMP
    else
        command_result+=$'\n'"$service_evidence"
        judge_snmp_source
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
