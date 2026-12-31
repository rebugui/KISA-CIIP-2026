#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-17 | 웹 서비스 가상 디렉터리 삭제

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
    local policy="$1" tmp file records checked=0 declared=0 excess=0 partial=0 verdict=MANUAL
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if [[ -n "$policy" ]] && { ! web_snapshot "$policy" "$tmp/policy" ||
        ! LC_ALL=C awk '{ sub(/\r$/,""); print }' "$tmp/policy" > "$tmp/policy.lf" || ! mv -f "$tmp/policy.lf" "$tmp/policy" ||
        ! command_exec awk -F '\t' 'NF!=3 || !length($1) || $2 !~ /^\// || !length($3) || ($1 $2 $3) ~ /[[:cntrl:]]/ { exit 1 }' "$tmp/policy"; }; then
        webtob_input_note "$policy" "승인 목록 읽기 또는 형식 확인 불가"
        printf 'MANUAL 0 0 0 1%s\n' "$details"; return
    fi
    for file in "$@"; do
        if ! records=$(webtob_alias_facts aliases "$file" "$tmp"); then
            partial=$((partial+1)); webtob_input_note "$file" ""; continue
        fi
        checked=$((checked+1))
        [[ -n "$records" ]] || continue
        while IFS= read -r record; do
            declared=$((declared+1))
            if [[ -n "$policy" ]] && ! grep -Fxq -- "$record" "$tmp/policy"; then
                excess=$((excess+1)); webtob_input_note "$file" "미승인 가상 디렉터리 ${record//[[:cntrl:]]/ }"
            elif [[ -z "$policy" ]]; then
                webtob_input_note "$file" "가상 디렉터리 ${record//[[:cntrl:]]/ }"
            fi
        done <<< "$records"
    done
    if ((excess)); then verdict=VULNERABLE
    elif ((checked && !partial)) && { ((!declared)) || [[ -n "$policy" ]]; }; then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$checked" "$declared" "$excess" "$partial" "$details"
)

ITEM_ID="WEB-17"
ITEM_NAME="웹 서비스 가상 디렉터리 삭제"
GUIDELINE_PURPOSE="불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함"
GUIDELINE_THREAT="불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 가상 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 가상 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정"

# 운영 설정을 전달합니다. 승인 목록은 CIIP_WEBTOB_APPROVED_ALIASES에 지정합니다.
# 목록은 이름<TAB>URI<TAB>실제 경로 형식입니다. 승인된 별칭이 없다면 빈 파일을 사용합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 설정의 전체 별칭과 승인된 가상 디렉터리 목록을 확인하세요."
evidence="- 가상 디렉터리: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(inspect_evidence "${CIIP_WEBTOB_APPROVED_ALIASES:-}" "$@" 2>/dev/null)"; then
    read -r result checked declared excess incomplete <<< "$scan"
    printf -v evidence -- '- 설정: %s개\n- 가상 디렉터리 선언: %s개\n- 미승인: %s개\n- 확인 필요: %s개' \
        "$checked" "$declared" "$excess" "$incomplete"
    if (( ! $# )); then evidence="- 가상 디렉터리: 입력 없음, 확인 불가"; fi
    case "$result" in
        GOOD) status="양호"; summary="제공된 설정에 승인 범위를 벗어나는 가상 디렉터리가 없습니다." ;;
        VULNERABLE) status="취약"; summary="제공된 설정에 승인 목록에 없는 가상 디렉터리 선언이 있습니다." ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "$scan"
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_wtb "$@"
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
