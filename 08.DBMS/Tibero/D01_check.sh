#!/bin/bash
# KISA CIIP 2026 | Tibero | D-01 | 기본 계정 초기 비밀번호
# D01_check.sh --print-sql과 설치 기본 계정 목록 및 비밀번호 변경 기록을 대조합니다.
# CIIP:D01:COUNT:<행 수>:END 뒤에 CIIP:D01:<상태>:<계정명>:END를 기록합니다.
# 영구 잠금은 LOCKED, 초기 비밀번호 변경 확인은 CHANGED, 잠기지 않은 초기
# 비밀번호 사용 확인은 UNCHANGED, 증적 부족 또는 일시 잠금은 UNKNOWN입니다.
# 계정별 한 행을 사용하고 모든 설치 기본 계정과 SYS를 포함합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Read-only evidence. Select no credential columns.
SELECT USERNAME, ACCOUNT_STATUS, PROFILE
FROM DBA_USERS
ORDER BY USERNAME;
TIBERO_SQL
    exit 0
fi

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
        local validation_status=0
        jq empty "${result_path}.json" &>/dev/null || validation_status=$?
        case "$validation_status" in
            0|126|127) ;;  # jq is optional when the host cannot execute it.
            *)
                echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
                echo "파일: ${result_path}.json" >&2
                return 1 ;;
        esac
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

# Evaluate reviewed lock and password-rotation evidence for installed default accounts.

diagnose_dbms_default_accounts() {
    local snapshot="$1" required_account="${2:-SYS}" counts total unchanged unknown missing
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB 기본 계정의 현재 잠금 상태와 초기 비밀번호 변경 이력을 확인하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(awk -F ':' -v required_account="$required_account" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D01" {
                if ($3 == "COUNT" && NF == 5 && $4 ~ /^[1-9][0-9]*$/ && length($4) <= 10 && $5 == "END") {
                    count_seen++
                    expected=$4+0
                    next
                }
                if (NF != 5 || $5 != "END" || $4 == "" || $4 ~ /[[:cntrl:]]/ ||
                    $3 !~ /^(LOCKED|CHANGED|UNCHANGED|UNKNOWN)$/ || $4 in seen) {
                    invalid=1
                    next
                }
                seen[$4]=1
                total++
                if ($3 == "UNCHANGED") unchanged++
                if ($3 == "UNKNOWN") unknown++
            }
            END {
                if (invalid || count_seen != 1 || total != expected || !("SYS" in seen)) exit 1
                print total, unchanged+0, unknown+0, !(required_account in seen)
            }
        ' < "$snapshot")"; then
            read -r total unchanged unknown missing <<< "$counts"
            evidence="기본 계정 ${total}개, 초기 비밀번호 유지 ${unchanged}개, 확인 필요 ${unknown}개"
            if (( unchanged )); then
                result="VULNERABLE"
                status="취약"
                summary="잠기지 않은 기본 계정이 초기 비밀번호를 계속 사용합니다."
            elif (( missing )); then
                summary="기본 관리자 계정 ${required_account}의 상태와 초기 비밀번호 변경 이력을 추가 확인하세요."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 모든 기본 계정이 잠겨 있거나 초기 비밀번호가 변경되었습니다."
            fi
        else
            summary="전체 기본 계정의 행 수와 SYS 포함 여부 및 증적 형식을 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "default account status and rotation evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

diagnose_dbms_default_accounts "${CIIP_TIBERO_DEFAULT_ACCOUNT_EVIDENCE:-}"
