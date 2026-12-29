#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-15
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 하
# @Title       : 관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한
# @Description : Oracle 리스너 로그 및 trace 파일 접근권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

# Inspect a path and its lexical and resolved parent directories.
# Caller provides the trusted Oracle owner, path list and counters.

ITEM_ID="D-15"
ITEM_NAME="관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Listener 설정 파일 및 파라미터 변경 방지 옵션을 설정하여 비인가자의 Listener를 이용한 파라미터 변경을 방지하여 trace 파일 및 Listener 로그의 신뢰도를 유지하기 위함"
GUIDELINE_THREAT="비인가자가 Oracle의 LSNRCTL 유틸리티를 이용하여 Listener에 직접 접근할 경우, 명령어를 통해 Listener의 모든 파라미터를 변경할 수 있으며, 이로 인해 trace 파일이나 Listener 로그 파일을 변경할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Listener 관련 설정 파일에 대한 권한이 관리자로 설정되어 있으며, Listener로 파라미터를 변경할 수 없게 옵션이 설정된 경우"
GUIDELINE_CRITERIA_BAD="Listener 관련 설정 파일에 대한 권한이 일반 사용자로 설정되어 있고, Listener로 파라미터를 변경할 수 없게 옵션이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="주요 파일 및 로그 파일에 대한 권한을 관리자로 제한"

oracle_require_local_host

diagnose() {
    local -a checked_paths=() path_state=()
    local path_details=""
    local listener="${CIIP_ORACLE_LISTENER:-LISTENER}"
    local output config log alias oracle_owner="" binary setting="UNKNOWN"
    local start_date start_epoch="" config_epoch="" config_age="시작 시각 비교 불가"
    local result="MANUAL" status="수동진단" evidence="- 리스너 관리 변경 제한: 확인 불가"
    local checked=0 writable=0 uncertain=0 predates_start=0 config_writable=0
    local summary="지정한 리스너의 설정 경로와 관리 변경 제한을 확인하세요."

    if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
       output="$(oracle_listener_status "$listener" 2>/dev/null)"; then
        alias="$(sed -n 's/^Alias[[:blank:]][[:blank:]]*\([^[:space:]][^[:space:]]*\)[[:space:]]*$/\1/p' <<< "$output")"
        config="$(sed -n 's/^Listener Parameter File[[:blank:]][[:blank:]]*\(\/.*\)$/\1/p' <<< "$output")"
        log="$(sed -n 's/^Listener Log File[[:blank:]][[:blank:]]*\(\/.*\)$/\1/p' <<< "$output")"
        alias="$(printf '%s' "$alias" | tr '[:lower:]' '[:upper:]')"
        if [[ "$alias" == "$(printf '%s' "$listener" | tr '[:lower:]' '[:upper:]')" &&
              "$config" == /* && ! "$config" =~ [[:cntrl:]] && -f "$config" && -r "$config" ]]; then
            if binary="$(command -v tnslsnr)" && [[ "$binary" == /* ]]; then
                oracle_owner="$(command_exec stat -Lc '%u' -- "$binary" 2>/dev/null ||
                                command_exec stat -Lf '%u' "$binary" 2>/dev/null)" || oracle_owner=""
            fi
            check_path "$config"
            config_writable=$writable
            if [[ "$log" == /* && -f "$log" ]]; then
                check_path "$log"
            else
                oracle_unverified_path "리스너 로그 파일" "$log"
                uncertain=$((uncertain + 1))
            fi
            setting="$(ciip_exec_with_display "" " < $(command_quote "$config")" LC_ALL=C CIIP_LISTENER="$listener" awk '
                BEGIN { key="ADMIN_RESTRICTIONS_" toupper(ENVIRON["CIIP_LISTENER"]) }
                {
                    sub(/#.*/, "")
                    line=toupper($0)
                    sub(/^[[:space:]]*/, "", line)
                    sub(/[[:space:]]*$/, "", line)
                    split(line, parts, "=")
                    field=parts[1]
                    sub(/[[:space:]]*$/, "", field)
                    if (field == "IFILE") included=1
                    if (field == key) {
                        matches++
                        value=parts[2]
                        sub(/^[[:space:]]*/, "", value)
                        if (line ~ /=.*=/ || (value != "ON" && value != "OFF")) invalid=1
                    }
                }
                END {
                    if (included || matches > 1 || invalid) print "UNKNOWN"
                    else if (matches == 1) print value
                    else print "OFF"
                }
            ' < "$config")" || setting="UNKNOWN"
            start_date="$(sed -n 's/^Start Date[[:blank:]][[:blank:]]*\([0-9]\{2\}-[A-Z]\{3\}-[0-9]\{4\} [0-9]\{2\}:[0-9]\{2\}:[0-9]\{2\}\)[[:blank:]]*$/\1/p' <<< "$output")"
            if [[ -n "$start_date" ]]; then
                start_epoch="$(command_exec LC_ALL=C date -d "$start_date" +%s 2>/dev/null ||
                               command_exec LC_ALL=C date -j -f '%d-%b-%Y %H:%M:%S' "$start_date" +%s 2>/dev/null)" || start_epoch=""
            fi
            config_epoch="$(command_exec stat -Lc '%Y' -- "$config" 2>/dev/null ||
                            command_exec stat -Lf '%m' "$config" 2>/dev/null)" || config_epoch=""
            if [[ "$start_epoch" =~ ^[0-9]+$ && "$config_epoch" =~ ^[0-9]+$ ]]; then
                config_age="설정 파일이 리스너 시작 시각 이후 또는 같은 초에 수정됨"
                if (( config_epoch < start_epoch )); then
                    predates_start=1
                    config_age="설정 파일이 리스너 시작 전에 수정됨"
                fi
            fi
            evidence="- ADMIN_RESTRICTIONS 설정값: ${setting}"$'\n'"- 설정 파일 변경 시점: ${config_age}"$'\n'"- 권한 조회 성공: ${checked}건"$'\n'"- 조회한 경로 중 공개 쓰기: ${writable}건"$'\n'"- 추가 확인: ${uncertain}건"
            if [[ "$setting" == OFF ]] && (( predates_start && config_writable )); then
                result="VULNERABLE" status="취약"
                summary="리스너 설정의 관리 변경 제한이 꺼져 있고 설정 파일 또는 경로에 공개 쓰기 권한이 있습니다."
            elif [[ "$setting" == ON && -n "$oracle_owner" ]] &&
                 (( predates_start && ! writable && ! uncertain )); then
                result="GOOD" status="양호"
                summary="리스너 설정 파일에서 관리 변경 제한이 활성화되어 있고 설정·로그 경로의 수정 권한이 제한됩니다."
            else
                summary="리스너 관리 변경 제한과 설정·로그·trace 경로의 실제 수정 권한을 함께 확인하세요."
            fi
        else
            oracle_unverified_path "리스너 설정 파일" "$config"
            oracle_unverified_path "리스너 로그 파일" "$log"
        fi
    fi
    evidence+="$path_details"
    if ! command -v lsnrctl >/dev/null 2>&1; then evidence+=$'\n- lsnrctl: 명령 없음'; fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
