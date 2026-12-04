#!/bin/bash
# KISA CIIP 2026 | Tibero | D-25 | 주기적 보안 패치 및 벤더 권고 사항 적용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Run in a read-only session on the same Tibero instance being inspected.
SELECT 'CIIP:D25:RUNNING:' || TRIM(VALUE) || ':END' AS CIIP_EVIDENCE
FROM V$VERSION
WHERE NAME = 'BUILD_NUMBER';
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

# Read installed version evidence from a product's local version command.

diagnose_dbms_patch_evidence() {
    local product="$1" home="$2" command="$3" pattern="$4"
    local output line evidence="" running_snapshot="${5:-}" running_build=""
    local -a launcher=()
    if command -v timeout >/dev/null 2>&1; then
        launcher=(timeout -k 1 8)
    elif command -v gtimeout >/dev/null 2>&1; then
        launcher=(gtimeout -k 1 8)
    fi
    local summary="${product} 설치 경로와 버전 조회 명령의 실행 가능 여부를 확인하세요."

    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/$command" ]] &&
        output="$(LC_ALL=C ${launcher[@]+"${launcher[@]}"} "${home%/}/bin/$command" -v </dev/null 2>/dev/null)"; then
        while IFS= read -r line; do
            if [[ "$line" =~ $pattern ]]; then
                if [[ -n "$evidence" && "$evidence" != "${BASH_REMATCH[1]}" ]]; then
                    evidence=""
                    summary="${product} 버전 명령에 서로 다른 설치 빌드가 표시됩니다. 설치 경로와 실행 빌드를 확인하세요."
                    break
                fi
                evidence="${BASH_REMATCH[1]}"
            fi
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 빌드가 실제 실행 중인 ${product} 버전과 일치하는지 확인하고 해당 빌드를 벤더 보안 권고와 대조하세요."
        fi
    fi

    local source="$command -v"
    if [[ -n "$running_snapshot" ]]; then
        local running_pattern='^[0-9]+([.][0-9]+)+$' installed_build="$evidence"
        if [[ "$product" == Tibero ]]; then
            running_pattern='^[0-9]+$'
            installed_build=""
            if [[ "$evidence" =~ [[:blank:]][Bb]uild[[:blank:]]+([0-9]+)$ ]]; then
                installed_build="${BASH_REMATCH[1]}"
            fi
        fi
        source+=" 및 실행 인스턴스의 버전 조회 증적"
        if [[ -f "$running_snapshot" && -r "$running_snapshot" ]] &&
            running_build="$(LC_ALL=C awk -F ':' -v pattern="$running_pattern" -v bom=$'\xef\xbb\xbf' '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
                /^(\[?ERR-|TB[RS]-)/ { invalid=1 }
                /^CIIP:D25(:|$)/ {
                    if (NF != 5 || $3 != "RUNNING" || $4 !~ pattern || $5 != "END") invalid=1
                    count++
                    version=$4
                }
                END { if (invalid || count != 1) exit 1; print version }
            ' < "$running_snapshot")"; then
            if [[ -z "$installed_build" ]]; then
                summary="설치 빌드 번호를 확인할 수 없어 실행 빌드와 대조할 수 없습니다. 대상 설치에서 빌드 번호를 확인하세요."
            elif [[ "$installed_build" == "$running_build" ]]; then
                summary="설치 빌드와 실행 빌드가 일치합니다. 벤더 보안 권고와 패치 적용 이력을 대조하세요."
            else
                summary="설치 빌드와 실행 빌드가 서로 다릅니다. 증적 대상과 실행 인스턴스의 설치 경로를 확인하세요."
            fi
            evidence="설치 빌드 ${evidence:-확인 불가}"$'\n'"실행 빌드 $running_build"
        else
            summary="동일 대상에서 실행 빌드 증적을 다시 수집하고 조회 결과를 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "$source" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

diagnose_dbms_patch_evidence Tibero "${TB_HOME:-}" tbboot '^[[:blank:]]*(Tibero[[:blank:]]+[0-9]+(\.[0-9]+)*[[:blank:]]+\(DB[[:blank:]]+[0-9]+(\.[0-9]+)+([[:blank:]]+[a-zA-Z0-9_.-]+)*\)([[:blank:]]+[Bb]uild[[:blank:]]+[0-9]+)?)[[:blank:]]*$' \
    "${CIIP_TIBERO_RUNNING_BUILD_EVIDENCE:-}"
