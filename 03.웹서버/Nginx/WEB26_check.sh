#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-26
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 로그디렉터리및파일권한설정
# @Description : 로그 디렉터리 및 파일에 대한 적절한 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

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

read_web_log_mode() {
    local mode
    if ! mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_web_log_owner() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null
}

web_log_owner_is_approved() {
    local owner
    owner="$(read_web_log_owner "$1")" &&
        [[ "$owner" =~ ^[0-9]+$ && ( "$owner" == 0 || "$owner" == "$EUID" || "$owner" == "$approved_uid" ) ]]
}

web_log_path_needs_acl_review() {
    local listing permissions
    listing="$(LC_ALL=C ls "$ls_flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

inspect_web_log_ancestors() {
    local child="$1" parent mode
    while [[ "$child" != / ]]; do
        parent="${child%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_web_log_mode "$parent")"; then
            incomplete=1
        elif (( (8#$mode & 01003) == 0003 )); then
            parent_unsafe=$((parent_unsafe + 1))
        elif ! web_log_owner_is_approved "$parent" || web_log_path_needs_acl_review "$parent" || {
            (( (8#$mode & 0022) != 0 )) &&
            { (( (8#$mode & 01000) == 0 )) || ! web_log_owner_is_approved "$child"; }
        }; then
            incomplete=1
        fi
        child="$parent"
    done
}

diagnose_web_log_permissions() {
    local variable="$1" pid_file="$2" directory entry mode disallowed scan_status=1
    local directory_mask=07027 file_mask=07137
    local requirement="디렉터리 750 또는 파일 640의 허용 권한"
    local ls_flags="-ld" requested initial_files scanned=0
    local owner_variable="${variable%_DIR}_UID"
    local approved_uid="${!owner_variable:-}"
    local files=0 directories=0 unsafe=0 parent_unsafe=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="${variable}에 실행 중인 서비스가 사용하는 로그 디렉터리의 절대 경로를 지정하세요."
    if [[ "$(uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi
    if [[ -n "$pid_file" ]]; then
        directory_mask=0007
        file_mask=0007
        requirement="기타 사용자 접근 제한"
    fi

    shift 2
    if (( $# == 0 )); then
        set -- "${!variable:-}"
    fi
    for directory in "$@"; do
        requested="${directory%/}"
        if [[ "$directory" != /* || -L "$requested" ]] ||
            ! directory="$(cd -- "$directory" 2>/dev/null && pwd -P)" ||
            [[ "$directory" == / ]]; then
            incomplete=1
            continue
        fi
        scanned=$((scanned + 1))
        initial_files=$files
        scan_status=1
        if [[ "$requested" != "$directory" ]]; then incomplete=1; fi
        inspect_web_log_ancestors "$directory"
        while IFS= read -r -d '' entry; do
            if [[ -z "$entry" ]]; then
                IFS= read -r -d '' scan_status || scan_status=1
                break
            fi
            if [[ -n "$pid_file" && "$entry" == "$directory/$pid_file" ]]; then
                continue
            fi
            if [[ -L "$entry" ]]; then
                incomplete=1
                continue
            elif [[ -d "$entry" ]]; then
                directories=$((directories + 1))
                disallowed="$directory_mask"
            elif [[ -f "$entry" ]]; then
                files=$((files + 1))
                disallowed="$file_mask"
            else
                incomplete=1
                continue
            fi
            if ! mode="$(read_web_log_mode "$entry")"; then
                incomplete=1
            elif (( (8#$mode & disallowed) != 0 )); then
                unsafe=$((unsafe + 1))
            elif ! web_log_owner_is_approved "$entry" || web_log_path_needs_acl_review "$entry"; then
                incomplete=1
            fi
        done < <(find "$directory" -print0 2>/dev/null && printf '\0%s\0' 0 || printf '\0%s\0' "$?")
        if [[ "$scan_status" != 0 ]] || (( initial_files == files )); then
            incomplete=1
        fi
    done

    if (( scanned )); then
        evidence="디렉터리 ${directories}개, 파일 ${files}개, 권고 권한 초과 ${unsafe}개, 기타 사용자 변경 가능 상위 경로 ${parent_unsafe}개"
        if [[ -n "$pid_file" ]] && (( ! files )); then
            summary="지정한 경로에 검사할 파일 로그가 없습니다. 표준 출력이나 외부 수집기를 사용한다면 저장소 접근 권한을 확인하세요."
        elif (( parent_unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="로그 디렉터리의 상위 경로에서 기타 사용자가 하위 경로 항목을 변경할 수 있습니다."
        elif (( unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="지정한 로그 범위에 ${requirement} 기준을 초과한 항목이 있습니다."
        elif (( incomplete )); then
            summary="지정한 모든 경로의 파일 로그, 소유자, 확장 ACL, 링크 또는 조회 실패를 확인하세요. 승인된 서비스 소유자는 ${owner_variable}에 지정하세요."
        else
            result="GOOD"
            status="양호"
            summary="지정한 로그 범위의 디렉터리 및 파일 소유자와 권한을 확인했습니다."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "find and stat (configured log directories)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}




ITEM_ID="WEB-26"
ITEM_NAME="로그디렉터리및파일권한설정"
SEVERITY="중"

GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"


diagnose_web_log_permissions CIIP_NGINX_LOG_DIR nginx.pid "$@"
