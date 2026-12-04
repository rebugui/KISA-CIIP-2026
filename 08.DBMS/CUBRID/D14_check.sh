#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-14 | 주요 설정 파일 권한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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

RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

# Run-all 모드 확인 (다중 환경 변수 지원 - PowerShell 표준화)
# 향후 표준: UNIX_RUNALL_MODE 사용 권장
# 하위 호환성: 기존 환경 변수들도 지원 (WS/PC/DBMS_RUNALL_MODE)
is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

# Escape JSON string content while preserving UTF-8 and line boundaries.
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

# JSON 내용만 생성 (T027 - mode check 없음)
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

# 결과 파일 경로 생성 (T026)
# 사용법: create_result_file_path <item_id> [<script_dir>]
# script_dir이 없으면 SCRIPT_DIR 사용 (호환성 유지)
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

# JSON 결과 생성 및 저장 (T027)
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

# 텍스트 결과 생성 및 저장 (T028) - Appendix C 형식 준수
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

# 이중 결과 생성 (JSON + Text)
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

# 결과 파일 존재 확인 (FR-003: 생성 실패 시 exit 1)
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

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

read_mode() {
    local mode
    if ! mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_owner() {
    local owner
    owner="$(stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null)" || return 1
    [[ "$owner" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$owner"
}

has_uncertain_acl() {
    local listing permissions
    local flags=-ld
    if [[ "$(uname -s)" == Darwin ]]; then flags=-lde; fi
    listing="$(LC_ALL=C ls "$flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

diagnose() {
    local home="${CUBRID:-}" config_dir config file_mode dir_mode home_mode
    local server server_owner="" server_mode bin_owner bin_mode owner path owners_unverified=0 acls_unverified=0
    local physical_home parent_mode parents_unverified=0 writable_parents=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="CUBRID 설치 경로와 conf/cubrid.conf의 권한을 확인하세요."

    home="${home%/}"
    config_dir="$home/conf"
    config="$config_dir/cubrid.conf"
    server="$home/bin/cub_server"
    if [[ "$home" == /* && "$home" != / && ! -L "$home" && -d "$config_dir" && ! -L "$config_dir" &&
          -f "$config" && ! -L "$config" ]] &&
        file_mode="$(read_mode "$config")" && dir_mode="$(read_mode "$config_dir")" &&
        home_mode="$(read_mode "$home")"; then
        evidence="설치 디렉터리: ${home_mode}"$'\n'"conf: ${dir_mode}"$'\n'"cubrid.conf: ${file_mode}"
        if [[ ! -L "$home/bin" && -f "$server" && ! -L "$server" ]] &&
            bin_mode="$(read_mode "$home/bin")" && server_mode="$(read_mode "$server")" &&
            (( ((8#$bin_mode | 8#$server_mode) & 0022) == 0 )) &&
            ! has_uncertain_acl "$home/bin" && ! has_uncertain_acl "$server" &&
            bin_owner="$(read_owner "$home/bin")" && owner="$(read_owner "$server")" &&
            [[ "$bin_owner" == 0 || "$bin_owner" == "$owner" ]]; then
            server_owner="$owner"
        fi
        for path in "$home" "$config_dir" "$config"; do
            if ! owner="$(read_owner "$path")" || [[ "$owner" != 0 && "$owner" != "$server_owner" ]]; then
                owners_unverified=$((owners_unverified + 1))
            fi
            if has_uncertain_acl "$path"; then
                acls_unverified=$((acls_unverified + 1))
            fi
        done
        if physical_home="$(cd -P -- "$home" 2>/dev/null && pwd -P)" && [[ "$physical_home" == "$home" ]]; then
            path="$home"
            while [[ "$path" != / ]]; do
                path="${path%/*}"
                path="${path:-/}"
                if parent_mode="$(read_mode "$path")"; then
                    # A trusted sticky directory protects entries owned by trusted users.
                    if (( (8#$parent_mode & 01000) == 0 )); then
                        if (( (8#$parent_mode & 0003) == 0003 )); then
                            writable_parents=$((writable_parents + 1))
                        elif (( (8#$parent_mode & 0022) != 0 )); then
                            parents_unverified=$((parents_unverified + 1))
                        fi
                    fi
                else
                    parents_unverified=$((parents_unverified + 1))
                fi
                if ! owner="$(read_owner "$path")" || [[ "$owner" != 0 && "$owner" != "$server_owner" ]]; then
                    owners_unverified=$((owners_unverified + 1))
                fi
                if has_uncertain_acl "$path"; then
                    acls_unverified=$((acls_unverified + 1))
                fi
            done
        else
            parents_unverified=$((parents_unverified + 1))
        fi
        evidence+=$'\n'"설치 실행 파일 UID: ${server_owner:-확인 불가}, 소유자 추가 확인: ${owners_unverified}건, ACL 추가 확인: ${acls_unverified}건"
        evidence+=$'\n'"기타 사용자 변경 가능 상위 경로: ${writable_parents}건, 상위 경로 추가 확인: ${parents_unverified}건"
        if (( (8#$file_mode & 0002) != 0 ||
              (8#$dir_mode & 0003) == 0003 || (8#$home_mode & 0003) == 0003 )); then
            result="VULNERABLE"
            status="취약"
            summary="CUBRID 설정 파일 또는 설치·설정 디렉터리에 모든 사용자 쓰기 권한이 있습니다."
        elif (( writable_parents )); then
            result="VULNERABLE"
            status="취약"
            summary="설치 상위 디렉터리에서 기타 사용자가 하위 경로 항목을 변경할 수 있습니다."
        elif [[ -n "$server_owner" ]] &&
             (( ! owners_unverified && ! acls_unverified && ! parents_unverified &&
                ((8#$dir_mode | 8#$home_mode) & 0022) == 0 &&
                (8#$file_mode == 0600 || 8#$file_mode == 0640) )); then
            result="GOOD"
            status="양호"
            summary="cubrid.conf 권한이 600 또는 640이고 설치·설정 디렉터리에 그룹·기타 사용자 쓰기 권한이 없습니다."
        else
            summary="설정 파일 및 설치 경로와 그 상위 디렉터리의 소유자, ACL 및 수정 권한을 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "stat (CUBRID home, parent directories, conf, cubrid.conf)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
