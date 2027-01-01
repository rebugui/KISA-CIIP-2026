#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | WebtoB | WEB-08 | 웹 서비스 파일 업로드 및 다운로드 용량 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

webtob_upload_evidence() (
    local details=""
    local tmp path facts state limited=0 unlimited=0 partial=0
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for path in "$@"; do
        if facts=$(webtob_file_facts limit "$path" "$tmp"); then
            webtob_config_details limit "$path" "$tmp"
            while IFS= read -r state; do
                case "$state" in
                    LIMITED) limited=$((limited+1)) ;;
                    UNLIMITED) unlimited=$((unlimited+1)); webtob_input_note "$path" "업로드 미제한" ;;
                    *) partial=$((partial+1)); webtob_input_note "$path" "업로드 제한 확인 불가" ;;
                esac
            done <<< "$facts"
        else
            partial=$((partial+1)); webtob_input_note "$path" ""
        fi
    done
    printf '%d %d %d%s\n' "$limited" "$unlimited" "$partial" "$details"
)

ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

# 모든 업로드 경로에 적용되는 WebtoB 설정 사본을 인수로 지정합니다.
# 다운로드 경로의 실제 제한을 확인한 뒤 LIMITED, DISABLED, UNLIMITED 중 하나를 지정합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi

result="MANUAL"
status="수동진단"
summary="실제 업로드 설정과 다운로드 경로의 제한 여부를 확인하세요."
evidence="- 업로드 제한: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(webtob_upload_evidence "$@" 2>/dev/null)"; then
    read -r limited unlimited unresolved <<< "$scan"
    printf -v evidence -- '- 업로드 제한: %s건\n- 미제한: %s건\n- 확인 필요: %s건' \
        "$limited" "$unlimited" "$unresolved"
    if (( ! $# )); then evidence="- 업로드 제한: 입력 없음, 확인 불가"; fi
    if webtob_upload_unlimited "$@"; then
        result="VULNERABLE" status="취약"
        summary="http.m의 LimitRequestBody가 0으로 설정돼 업로드 크기를 제한하지 않습니다."
    elif (( unlimited )); then
        summary="설정 사본에 제한 없는 업로드 값이 있습니다. 실제 배포·상위 서버 제한 및 다운로드 정책을 확인하세요."
    fi
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "$scan"
if [[ -n "${CIIP_WEBTOB_DOWNLOAD_LIMIT+x}" ]]; then
    ciip_display_name shown_limit "$CIIP_WEBTOB_DOWNLOAD_LIMIT"
    evidence+=$'\n'"- 다운로드 담당자 입력: ${shown_limit:-빈 값}"
    case "$CIIP_WEBTOB_DOWNLOAD_LIMIT" in
        LIMITED|DISABLED|UNLIMITED|UNKNOWN) ;;
        *) evidence+=" (확인 불가)" ;;
    esac
fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_wtb "$@"
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
