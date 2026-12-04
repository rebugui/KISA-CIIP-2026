#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-45
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 메일 서비스 버전 점검
# @Description : Sendmail/Postfix 버전 확인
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

read_unix_mail_packages() {
    case "$1" in
        AIX)
            LC_ALL=C lslpp -Lc bos.net.tcp.sendmail 2>/dev/null | awk -F: '
                $2 == "bos.net.tcp.sendmail" && ($4 ~ /^(C|A|COMMITTED|APPLIED)$/ ||
                    $5 ~ /^(C|A|COMMITTED|APPLIED)$/) { print $2 "=" $3 }
            '
            ;;
        HP-UX)
            LC_ALL=C swlist -l product 2>/dev/null | awk '
                tolower($1) ~ /^(sendmail|postfix|exim)(-[[:alnum:]_.-]+)?$/ { print $1 "=" $2 }
            '
            ;;
        Solaris)
            LC_ALL=C pkg list -H service/network/smtp/sendmail 2>/dev/null | awk '
                $1 == "service/network/smtp/sendmail" && $3 ~ /^i/ { print $1 "=" $2 }
            '
            ;;
    esac
}

audit_unix_mail_versions() {
    local platform="$1" packages record name version result service
    local approved="${CIIP_UNIX_APPROVED_MTA_VERSIONS:-}" approval=""
    local installed=0 compared=0 unmatched=0
    local version_pattern='^[[:alnum:]][[:alnum:].,+:~_-]*$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 메일 서버의 패키지와 패치 수준을 벤더 권고 및 기관 승인 목록과 대조하세요."
    command_executed="플랫폼 패키지 목록, 메일 바이너리 버전 및 서비스 상태 조회"
    command_result=""

    if ! { [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       approval=$(LC_ALL=C awk '
           /^[[:space:]]*$/ { next }
           /^(AIX|HP-UX|Solaris):[A-Za-z0-9.\/_-]+=[A-Za-z0-9][A-Za-z0-9.,+:~_-]*$/ { valid++; print; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"); }; then
        approval=""
    fi

    if packages=$(read_unix_mail_packages "$platform"); then
        while IFS= read -r record; do
            [[ "$record" == *=* ]] || continue
            name="${record%%=*}"
            version="${record#*=}"
            [[ "$version" =~ $version_pattern ]] || continue
            installed=$((installed + 1))
            command_result+="${name}=${version}"$'\n'
            if [[ -n "$approval" ]] && result=$(LC_ALL=C awk -F= -v key="$platform:$name" -v version="$version" '
                $1 == key { found=1; if ($2 == version) match_found=1 }
                END {
                    if (!found) exit 1
                    print match_found ? "match" : "mismatch"
                }
            ' <<< "$approval"); then
                compared=$((compared + 1))
                [[ "$result" == match ]] || unmatched=$((unmatched + 1))
            fi
        done <<< "$packages"
    else
        command_result+="공급사 패키지 조회 불가"$'\n'
    fi

    if result=$(LC_ALL=C postconf -h mail_version 2>/dev/null) && [[ "$result" =~ $version_pattern ]]; then
        command_result+="Postfix=${result}"$'\n'
    fi
    if result=$(LC_ALL=C exim -bV 2>/dev/null | awk '$1 == "Exim" && $2 == "version" { print $3 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="Exim=${result}"$'\n'
    fi
    if result=$(LC_ALL=C sendmail -d0.1 -bt </dev/null 2>/dev/null | awk '$1 == "Version" { print $2 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="Sendmail=${result}"$'\n'
    fi

    if result=$(count_unix_daemons 'sendmail|exim|exim4|postfix'); then
        command_result+="식별한 메일 데몬 ${result}개"$'\n'
    else
        command_result+="메일 데몬 조회 불가"$'\n'
    fi
    case "$platform" in
        AIX)
            if service=$(LC_ALL=C lssrc -s sendmail 2>/dev/null | awk '
                $1 == "sendmail" && $NF ~ /^(active|inoperative)$/ { print $NF }
            ') && [[ -n "$service" ]]; then
                command_result+="Sendmail SRC ${service}"$'\n'
            else
                command_result+="Sendmail SRC 조회 불가"$'\n'
            fi
            ;;
        Solaris)
            if service=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/smtp(:|\/)/ && $1 ~ /^(online|degraded)$/ { running++ }
                END { if (!seen) exit 1; print running+0 }
            '); then
                command_result+="SMTP SMF 활성 상태 ${service}건"$'\n'
            else
                command_result+="SMTP SMF 조회 불가"$'\n'
            fi
            ;;
    esac

    command_result+="확인한 패키지 ${installed}개, 승인 목록에서 대조한 패키지 ${compared}개, 불일치 ${unmatched}개"
    if (( unmatched > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="설치된 메일 서버 패키지 버전이 해당 패키지의 기관 승인 버전과 일치하지 않습니다."
    fi
}

count_unix_daemons() {
    LC_ALL=C ps -e -o comm 2>/dev/null | awk -v names="$1" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            gsub(/^\[|\]$/, "", name)
            if (name ~ ("^(" names ")$")) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '
}



ITEM_ID="U-45"
ITEM_NAME="메일 서비스 버전 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="메일 서비스 사용 목적 검토 및 취약점이 없는 버전의 사용 유무 점검으로 최적화된 메일 서비스의 운영하기 위함"
GUIDELINE_THREAT="취약점이 발견된 메일 버전의 경우 버퍼 오버 플로우(Buffer Overflow) 공격에 의한 시스템 권한 획득 및 주요 정보 노출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="메일 서비스 버전이 최신 버전인 경우"
GUIDELINE_CRITERIA_BAD="메일 서비스 버전이 최신 버전이 아닌 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 패치 관리 정책을 수립하여 주기적으로 패치 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_mail_versions Solaris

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
