#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-59
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 안전한 SNMP 버전 사용
# @Description : SNMP v3 사용 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local available_mb=$(df -m . | tail -1 | awk '{print $4}')

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF

    echo "${result_path}.txt"
}

save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

audit_unix_snmp_versions() {
    local platform="$1" etc="$2" file counts legacy v3 broad includes groups users
    local count_pattern='^[0-9]+:[0-9]+:[0-9]+:[0-9]+$'
    local net_configs=("$etc/snmp/snmpd.conf")
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 SNMP 에이전트의 허용 버전과 SNMPv3 접근 정책을 확인하세요."
    command_executed="Net-SNMP 및 플랫폼 기본 에이전트의 접근 지시자 집계"
    command_result=""

    if [[ "$platform" == Solaris ]]; then
        net_configs+=("$etc/sma/snmp/snmpd.conf" "$etc/net-snmp/snmp/snmpd.conf")
    fi
    for file in "${net_configs[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && counts=$(query_snmp_access_counts "$file") && [[ "$counts" =~ $count_pattern ]]; then
            IFS=: read -r legacy v3 broad includes <<< "$counts"
            command_result+="Net-SNMP community 기반 지시자 ${legacy}건, SNMPv3 접근 지시자 ${v3}건, 원본 전체 허용 후보 ${broad}건, 포함 지시자 ${includes}건"$'\n'
        else
            command_result+="Net-SNMP 설정 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            for file in "$etc/snmpdv3.conf" "$etc/snmpd.conf"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && counts=$(LC_ALL=C awk '
                    {
                        directive=tolower($1)
                        model=tolower($3)
                        if (directive == "community") community++
                        if (directive == "vacm_group" && model ~ /^(snmpv1|snmpv2c)$/) legacy++
                        if (directive == "vacm_group" && model ~ /^(usm|-)$/) usm++
                        if (directive == "usm_user") users++
                    }
                    END { print community+0, legacy+0, usm+0, users+0 }
                ' "$file" 2>/dev/null); then
                    read -r legacy groups v3 users <<< "$counts"
                    command_result+="AIX community 선언 ${legacy}건, v1·v2c 그룹 ${groups}건, USM 그룹 ${v3}건, USM 사용자 선언 ${users}건"$'\n'
                else
                    command_result+="AIX 네이티브 SNMP 설정 조회 불가"$'\n'
                fi
            done
            ;;
        HP-UX)
            file="$etc/SnmpAgent.d/snmpd.conf"
            if [[ -e "$file" || -L "$file" ]]; then
                if [[ -f "$file" ]] && counts=$(LC_ALL=C awk '
                    tolower($0) ~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/ { count++ }
                    END { print count+0 }
                ' "$file" 2>/dev/null); then
                    command_result+="HP-UX community 지시자 ${counts}건"$'\n'
                else
                    command_result+="HP-UX 네이티브 SNMP 설정 조회 불가"$'\n'
                fi
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 SNMP 접근 설정을 조회하지 못했습니다.}"
}

query_snmp_access_counts() {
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


    local status inspection_summary command_result command_executed
    audit_unix_snmp_versions Solaris /etc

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
