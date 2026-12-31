#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-01 | Default 관리자 계정명 변경

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-01"
ITEM_NAME="Default 관리자 계정명 변경"
GUIDELINE_PURPOSE="기본 관리자 계정명과 같은 알려진 계정명을 유추하기 어려운 계정명으로 변경 후 사용하여 공격자에 의한 추측 공격 및 무단 접근 등을 방지하고 보안을 강화하기 위함"
GUIDELINE_THREAT="기본 관리자 계정명을 변경하지 않고 사용할 경우, 공격자에 의한 계정 및 비밀번호 추측 공격이 가능하고, 이를 통해 불법적인 접근, 데이터 유출, 시스템 장애 등의 보안 사고가 발생할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 페이지를 사용하지 않거나, 계정명이 기본 계정명으로 설정되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="계정명이 기본 계정명으로 설정되어 있거나, 추측하기 쉬운 문자 조합으로 이루어진 계정명을 사용하는 경우"
GUIDELINE_REMEDIATION="기본 관리자 계정명을 추측하기 어려운 계정명으로 설정"

# 운영 보안 도메인의 accounts.xml과 현재 관리자 권한이 있는 전체 계정 목록을 지정합니다.
# 계정 목록에는 직접 권한과 그룹에서 상속된 콘솔 관리자 권한을 반영합니다.
# 콘솔을 사용하지 않는 것으로 검증한 환경은 CIIP_JEUS_ADMIN_CONSOLE=DISABLED를 지정합니다.
descriptor="${1:-}"
if [[ -z "$descriptor" && -n "${CIIP_JEUS_SECURITY_DIR:-}" ]]; then
    descriptor="${CIIP_JEUS_SECURITY_DIR%/}/accounts.xml"
fi
admins="${2:-${CIIP_JEUS_ADMIN_ACCOUNTS:-}}"
result="MANUAL"
status="수동진단"
summary="운영 보안 도메인과 실제 관리자 권한 목록을 확인하세요."
evidence="- 관리자 계정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ "${CIIP_JEUS_ADMIN_CONSOLE:-}" == DISABLED ]]; then
    evidence="- 담당자가 지정한 콘솔 상태: DISABLED"
    command_none "담당자가 콘솔 비활성화 지정"
    summary="도메인에서 관리 콘솔을 비활성화한 설정과 실제 배포·접근 상태를 대조하세요."
elif scan="$(jeus_accounts names "$descriptor" "$admins" 2>/dev/null)"; then
    read -r result observed weak <<< "$scan"
    if [[ "$observed" != 0 ]]; then
        printf -v evidence -- '- 관리자: %s개\n- 기본·일반적인 이름: %s개' "$observed" "$weak"
    fi
    if [[ -n "$descriptor" ]]; then jeus_append_details "$scan"; fi
    if [[ "$result" == MANUAL ]]; then
        evidence+=$'\n- 확인 범위: 운영 보안 도메인과 관리자 권한 목록 대조 필요'
    fi
    case "$result" in
        GOOD) status="양호"; summary="확인한 관리자 계정에 기본 또는 일반적인 계정명이 없습니다." ;;
        VULNERABLE) status="취약"; summary="기본 또는 추측하기 쉬운 관리자 계정명이 사용 중입니다." ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence=$'- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$descriptor" "$admins")개"$'\n'"$evidence"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 설정 근거를 대조하세요."
fi
if [[ -z "$descriptor" ]]; then evidence+="$jeus_hidden_note"; fi
jeus_policy_note() {
    local ref_dir ref_file ref_links
    case "$1" in
        '') ref_dir="" ;;
        */*) ref_dir="${1%/*}/" ;;
        *) ref_dir="./" ;;
    esac
    ref_file="${ref_dir}policies.xml"
    if [[ -z "$ref_dir" ]]; then
        printf '%s\n' '- 참고 policies.xml: 확인 불가 (도메인 미지정)'
    elif [[ ! -e "$ref_file" && ! -L "$ref_file" && -x "$ref_dir" ]]; then
        printf '%s\n' '- 참고 policies.xml: 파일 없음'
    elif ! ref_links=$(jeus_facts policy-links "$ref_file" 2>/dev/null); then
        printf '%s\n' '- 참고 policies.xml: 확인 불가 (읽기 또는 XML 판독 실패)'
    else
        awk 'NR<=20 {print} END {if (NR>20) printf "- 참고 policies.xml role-permission: 총 %d건 (앞 20건만 표시, 나머지 생략)\n", NR}' \
            <<< "${ref_links:-- 참고 policies.xml: role-permission 요소 없음}"
    fi
}
if ciip_reference_begin; then
    evidence+=$'\n'"$(jeus_policy_note "$descriptor")"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
evidence+=$'\n- 참고 해석: 정책에 기재된 연결만 표시하며 실제 유효한 관리자 계정을 확정하지 않음'
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_text JEUS all "$descriptor" "accounts.xml 사용자"
    case "$descriptor" in
        '') ;;
        */*) web_notes wn_text JEUS all "${descriptor%/*}/policies.xml" "policies.xml 원문" ;;
        *) web_notes wn_text JEUS all policies.xml "policies.xml 원문" ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
    "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
