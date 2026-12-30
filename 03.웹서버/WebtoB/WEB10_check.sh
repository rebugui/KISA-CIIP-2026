#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-10 | 불필요한 프록시 설정 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

inspect_evidence() (
    local details="" shown
    shift
    local policy="$1" tmp file records checked=0 declared=0 excess=0 partial=0 verdict=MANUAL
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if [[ -n "$policy" ]] && { ! web_snapshot "$policy" "$tmp/policy" ||
        ! LC_ALL=C awk '{ sub(/\r$/,""); print }' "$tmp/policy" > "$tmp/policy.lf" || ! mv -f "$tmp/policy.lf" "$tmp/policy" ||
        ! command_exec awk -F '[|]' 'NF!=3 || !length($1) || !length($2) || !length($3) || ($1 $2 $3) ~ /[[:cntrl:]]/ { exit 1 }' "$tmp/policy"; }; then
        webtob_input_note "$policy" "승인 목록 읽기 또는 형식 확인 불가"
        printf 'MANUAL 0 0 0 1%s\n' "$details"; return
    fi
    if [[ -n "$policy" ]]; then
        if command_exec awk '/[@?]/ {exit 1}' "$tmp/policy"; then
            command_read "$tmp/policy"
        else
            command_exec awk -F '[|]' '
                function safe(value,    query,user) {
                    query=sub(/\?.*/, "", value)
                    user=sub(/^.*@/, "", value)
                    return value (user ? " (사용자 정보 있음)" : "") (query ? " (쿼리 있음)" : "")
                }
                { print safe($1) "|" safe($2) "|" safe($3) }
            ' "$tmp/policy" >/dev/null || :
        fi
    fi
    for file in "$@"; do
        if ! records=$(webtob_route_facts routes "$file" "$tmp"); then
            partial=$((partial+1)); webtob_input_note "$file" ""; continue
        fi
        checked=$((checked+1))
        [[ -n "$records" ]] || continue
        while IFS= read -r record; do
            declared=$((declared+1))
            shown="${record//[[:cntrl:]]/?}"
            if [[ "$shown" == *[@?]* ]]; then shown="사용자 정보 또는 쿼리 생략"; fi
            if [[ -n "$policy" ]] && ! grep -Fxq -- "$record" "$tmp/policy"; then
                excess=$((excess+1)); webtob_input_note "$file" "미승인 프록시 경로 $shown"
            elif [[ -z "$policy" ]]; then webtob_input_note "$file" "프록시 후보 $shown"; fi
        done <<< "$records"
    done
    if ((excess)); then verdict=VULNERABLE
    elif ((checked && !partial)) && { ((!declared)) || [[ -n "$policy" ]]; }; then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$checked" "$declared" "$excess" "$partial" "$details"
)

ITEM_ID="WEB-10"
ITEM_NAME="불필요한 프록시 설정 제한"
GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

# 운영 WebtoB 설정을 지정합니다. CIIP_WEBTOB_APPROVED_PROXY_ROUTES에
# 이름|경로|서버주소 형식의 승인 목록 파일을 지정합니다.

if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi

result="MANUAL"
status="수동진단"
summary="운영 프록시 경로와 승인 목록을 확인하세요."
evidence="- 프록시 경로: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(inspect_evidence WebtoB "${CIIP_WEBTOB_APPROVED_PROXY_ROUTES:-}" "$@" 2>/dev/null)"; then
    read -r result checked observed excess incomplete <<< "$scan"
    printf -v evidence -- '- 설정: %s개\n- 프록시 경로 또는 후보: %s건\n- 미승인 경로: %s건\n- 확인 불가: %s개' \
        "$checked" "$observed" "$excess" "$incomplete"
    if (( ! $# )); then evidence="- 프록시 경로: 입력 없음, 확인 불가"; fi
    case "$result" in
        GOOD) status="양호"; summary="확인한 범위의 프록시 설정이 운영 승인 기준을 충족합니다." ;;
        VULNERABLE) status="취약"; summary="승인되지 않은 프록시 경로가 확인되었습니다." ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "$scan"
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
