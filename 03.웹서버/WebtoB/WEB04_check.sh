#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-04 | 웹 서비스 디렉터리 리스팅 방지 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

inspect_evidence() (
    local details=""
    local tmp path states active unresolved checked=0 enabled=0 partial=0 verdict=MANUAL
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for path in "$@"; do
        if states=$(webtob_file_facts index "$path" "$tmp"); then
            read -r active unresolved <<< "$states"
            enabled=$((enabled+active)); partial=$((partial+unresolved)); checked=$((checked+1-unresolved))
            if (( unresolved )); then webtob_input_note "$path" "리스팅 설정 확인 불가"
            elif (( active )); then webtob_input_note "$path" "리스팅 허용"; fi
        else
            partial=$((partial+1)); webtob_input_note "$path" ""
        fi
    done
    if ((enabled)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d%s\n' "$verdict" "$checked" "$enabled" "$partial" "$details"
)

ITEM_ID="WEB-04"
ITEM_NAME="웹 서비스 디렉터리 리스팅 방지 설정"
GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi

result="MANUAL"
status="수동진단"
summary="실행 인스턴스의 http.m 또는 WebtoB 6 JSON·YAML 설정 사본 경로를 지정하세요."
evidence="- 설정 사본: 미지정 또는 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ $# -gt 0 ]] && scan="$(inspect_evidence "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 설정 사본: %s개\n- 리스팅 허용: %s개\n- 확인 불가: %s개' "$checked" "$enabled" "$incomplete"
    case "$result" in
        GOOD)
            status="양호"
            summary="제공된 설정 사본에 디렉터리 리스팅 허용 설정이 없습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="제공된 설정 사본에서 디렉터리 리스팅 허용 설정을 확인했습니다."
            ;;
        MANUAL)
            summary="일부 설정 사본의 설정을 확인할 수 없습니다. 실행 중인 WebtoB의 설정 형식과 적용 범위을 함께 확인하세요."
            ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" http.m은 내장 판독기를 사용합니다. JSON·YAML의 구조나 판독 도구를 확인할 수 없으면 적용된 설정 사본을 직접 대조하세요."
fi
webtob_append_details "${scan:-}"
if ciip_reference_begin; then
    evidence+="$(webtob_text_notes Options "$@" 2>/dev/null || printf '\n- 참고 Options: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
