#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-02 | 데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Capture the complete result in the authorized database session.
SELECT 'CIIP:D02:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM DBA_USERS
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USERNAME || ':END'
FROM DBA_USERS
UNION ALL
SELECT 'CIIP:D02:LOCKED:' || USERNAME || ':END'
FROM DBA_USERS WHERE ACCOUNT_STATUS LIKE '%LOCKED%' AND ACCOUNT_STATUS NOT LIKE '%TIMED%';
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants locked
    local evidence_id="${5:-${ITEM_ID//-/}}"
    local policy_input="$policy_file" policy_available=1
    local field="ACCOUNT" anchor="SYS" label="계정" allow_empty=0
    if [[ "$ITEM_ID" == D-04 ]]; then
        field="GRANT"
        anchor="SYS|BUILTIN"
        label="권한 부여"
    elif [[ "$ITEM_ID" == D-11 ]]; then
        anchor=""
        label="시스템 테이블 접근 주체"
    elif [[ "$ITEM_ID" == D-17 ]]; then
        anchor=""
        label="감사 저장소 접근 주체"
    elif [[ "$ITEM_ID" == D-20 ]]; then
        anchor=""
        label="객체 소유자"
    elif [[ "$ITEM_ID" == D-21 ]]; then
        anchor=""
        label="객체 권한 재부여 주체"
        allow_empty=1
        if [[ -z "$policy_file" && "${4:-0}" == 1 ]]; then
            policy_input=/dev/null
            policy_available=0
        fi
    fi
    if [[ "$ITEM_ID" == D-02 ]] && { [[ ! -f "$policy_input" || ! -r "$policy_input" ]] ||
        ! LC_ALL=C grep -q '[^[:space:]]' "$policy_input"; }; then
        policy_available=0
        policy_input=/dev/null
    fi
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence="- 계정 증적과 승인 목록: 대조 불가"
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]] &&
       { [[ "$ITEM_ID" == D-02 ]] || LC_ALL=C grep -q '[^[:space:]]' "$policy_input"; }; then
        if counts="$(tibero_inventory_counts "$anchor" "$evidence_id" "$field" "$allow_empty" "$policy_available" "$policy_input" "$evidence_file")"; then
            read -r observed excess public_grants locked <<< "$counts"
            if [[ "$ITEM_ID" == D-02 ]]; then
                evidence="- 확인한 ${label}: ${observed}건"
                if (( policy_available )); then
                    evidence+=$'\n'"- 로그인 가능한 미승인 계정: ${excess}건"
                    evidence+=$'\n'"- 미승인이지만 로그인할 수 없는 계정: ${locked}건"
                else
                    evidence+=$'\n'"- 승인 목록: 확인 불가"
                fi
            else
                printf -v evidence -- '- 확인한 %s: %s건\n- 승인 목록에 없는 항목: %s건' "$label" "$observed" "$excess"
            fi
            if [[ "$counts" == *$'\n'* ]]; then evidence+=$'\n'"${counts#*$'\n'}"; fi
            if [[ "$ITEM_ID" == D-02 ]] && (( ! policy_available )); then
                summary="계정 상태는 확인했으나 승인 목록을 확인할 수 없습니다."
            elif (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                printf -v evidence -- '- 확인한 %s: %s건\n- PUBLIC 재부여 권한: %s건' "$label" "$observed" "$public_grants"
                if (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( locked )); then
                    summary="승인 목록에 없는 계정은 모두 잠겨 있어 로그인할 수 없습니다."
                elif (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ -z "${observed:-}" ]]; then inventory_display "$evidence_file" D02 "계정 (승인 미확인)"; fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-02"
ITEM_NAME="데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용"
GUIDELINE_PURPOSE="불필요한 계정 존재 유무를 점검하여 불필요한 계정 정보(비밀번호)의 유출 시 발생할 수 있는 비인가자의 DB 접근에 대비되어 있는지 확인하기 위함"
GUIDELINE_THREAT="DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재할 경우, 비인가자가 불필요한 계정을 이용하여 DB에 접근하여 데이터를 열람, 삭제, 수정할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 정보를 확인하여 불필요한 계정이 없는 경우"
GUIDELINE_CRITERIA_BAD="인가되지 않은 계정, 퇴직자 계정, 테스트 계정 등 불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="계정별 용도를 파악한 후 불필요한 계정 삭제"

dbms_check() {
    diagnose_dbms_account_inventory "${CIIP_TIBERO_ACCOUNT_EVIDENCE:-}" \
        "${CIIP_TIBERO_APPROVED_ACCOUNTS:-}"
}
tibero_run "$@"
