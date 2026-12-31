#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-02 | 취약한 비밀번호 사용 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-02"
ITEM_NAME="취약한 비밀번호 사용 제한"
GUIDELINE_PURPOSE="관리자 계정의 비밀번호가 복잡도 기준에 맞게 적용되어 있는지 점검하여, 비인가자에 의한 비밀번호 유추 공격 및 관리자 권한 탈취 등을 방지하기 위함"
GUIDELINE_THREAT="관리자 계정의 비밀번호를 취약하게 설정하여 사용하는 경우, 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 비밀번호가 암호화되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우"
GUIDELINE_CRITERIA_BAD="관리자 비밀번호가 암호화되어 있지 않거나, 유추하기 쉬운 비밀번호로 설정된 경우"
GUIDELINE_REMEDIATION="복잡도 기준에 맞는 추측하기 어려운 비밀번호 설정"

# 운영 accounts.xml과 현재 관리자 권한을 가진 계정의 전체 목록을 지정합니다.
descriptor="${1:-}"
if [[ -z "$descriptor" && -n "${CIIP_JEUS_SECURITY_DIR:-}" ]]; then
    descriptor="${CIIP_JEUS_SECURITY_DIR%/}/accounts.xml"
fi
admins="${2:-${CIIP_JEUS_ADMIN_ACCOUNTS:-}}"
result="MANUAL"
status="수동진단"
summary="운영 보안 도메인과 전체 관리자 계정의 유효 저장 알고리즘을 확인하세요."
evidence="- 비밀번호 저장 방식: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(jeus_accounts passwords "$descriptor" "$admins" 2>/dev/null)"; then
    read -r result strong weak unknown <<< "$scan"
    if [[ "$result" != MANUAL || "$scan" == *$'\n- 관리자 '* ]]; then
        printf -v evidence -- '- SHA-256 이상 저장 표시: %s개\n- 취약한 저장 표시: %s개\n- 확인 필요: %s개' \
            "$strong" "$weak" "$unknown"
    fi
    if [[ -n "$descriptor" ]]; then jeus_append_details "$scan"; fi
    case "$result" in
        GOOD) status="양호"; summary="확인한 관리자 계정의 저장 형식이 SHA-256 이상입니다." ;;
        VULNERABLE) status="취약"; summary="관리자 비밀번호에 평문 또는 가이드 기준에 미달하는 저장 방식이 확인됐습니다." ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$descriptor" "$admins")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 설정 근거를 대조하세요."
fi
if [[ -z "$descriptor" ]]; then evidence+="$jeus_hidden_note"; fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_text JEUS all "$descriptor" "accounts.xml"
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
