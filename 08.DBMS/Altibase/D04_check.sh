#!/bin/bash
# @Last Updated: 2026-12-30
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-04 | 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- Altibase administrative grants. Use a read-only session with full catalog visibility.
-- Roles cannot contain roles. Keep roles with administrative system privileges,
-- and exclude own-schema and session privileges from this check.
-- The Altibase SQL Reference lists every excluded privilege as granted to new users, except
-- CREATE_SEQUENCE, which the Administrator Manual lists.
WITH administrative_privileges AS (
    SELECT g.GRANTEE_ID, p.PRIV_NAME
    FROM SYSTEM_.SYS_GRANT_SYSTEM_ g
    LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
    WHERE p.PRIV_NAME IS NULL OR p.PRIV_NAME NOT IN (
        'ALTER_SESSION', 'CREATE_SESSION', 'CREATE_DATABASE_LINK', 'CREATE_LIBRARY',
        'CREATE_MATERIALIZED_VIEW', 'CREATE_PROCEDURE', 'CREATE_SEQUENCE',
        'CREATE_SYNONYM', 'CREATE_TABLE', 'CREATE_TRIGGER', 'CREATE_VIEW'
    )
), grants AS (
    SELECT u.USER_NAME || '|SYSTEM:' || p.PRIV_NAME AS entry
    FROM administrative_privileges p
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = p.GRANTEE_ID
    UNION
    SELECT u.USER_NAME || '|ROLE:' || r.USER_NAME
    FROM SYSTEM_.SYS_USER_ROLES_ g
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
    LEFT JOIN SYSTEM_.SYS_USERS_ r ON r.USER_ID = g.ROLE_ID
    WHERE r.USER_ID IS NULL OR EXISTS (
        SELECT 1 FROM administrative_privileges p WHERE p.GRANTEE_ID = g.ROLE_ID
    )
    UNION
    SELECT USER_NAME || '|BUILTIN' FROM SYSTEM_.SYS_USERS_ WHERE USER_NAME IN ('SYS', 'SYSTEM_')
)
SELECT 'CIIP:D04ADMIN:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM grants
UNION ALL
SELECT 'CIIP:D04ADMIN:GRANT:' || entry || ':END' FROM grants;
ALTIBASE_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants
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
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -z "$policy_file" ]]; then
        # 기본 계정(SYS, SYSTEM_)에만 관리자 권한이 있으면 승인 목록이 필요 없다.
        if [[ -f "$evidence_file" && -r "$evidence_file" ]] &&
           counts="$(altibase_inventory_counts "$anchor" "$evidence_id" "$field" 0 0 /dev/null "$evidence_file")"; then
            observed="${counts%% *}"
            evidence="- 확인한 ${label}: ${observed}건"$'\n'"- 기본 계정(SYS, SYSTEM_)이 아닌 계정의 관리자 권한: 0건"
            if [[ "${CIIP_ALTIBASE_LIVE:-}" == 1 ]]; then
                result="GOOD"
                status="양호"
                summary="관리자 권한이 제품 기본 계정에만 있습니다."
            elif [[ "${CIIP_ALTIBASE_LIVE:-}" == 0 ]]; then
                summary="지정한 승인 목록을 읽지 못해 양호를 확정하지 않았습니다. 조회 결과에는 제품 기본 계정의 관리자 권한만 있습니다."
            else
                summary="DBA 제출 자료만으로는 양호를 확정할 수 없습니다. 조회 결과에는 제품 기본 계정의 관리자 권한만 있습니다."
            fi
        fi
    elif [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]] &&
       LC_ALL=C grep -q '[^[:space:]]' "$policy_input"; then
        if counts="$(altibase_inventory_counts "$anchor" "$evidence_id" "$field" "$allow_empty" "$policy_available" "$policy_input" "$evidence_file")"; then
            read -r observed excess public_grants <<< "$counts"
            printf -v evidence -- '- 확인한 %s: %s건\n- 승인 목록에 없는 항목: %s건' "$label" "$observed" "$excess"
            if (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                printf -v evidence -- '- 확인한 %s: %s건\n- PUBLIC 재부여 권한: %s건' "$label" "$observed" "$public_grants"
                if (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                if [[ "$counts" == *$'\n'* ]]; then evidence+=$'\n'"${counts#*$'\n'}"; fi
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( observed )); then
                    summary="조회한 ${label} 기록 중 기본 계정(SYS, SYSTEM_)을 뺀 나머지는 모두 승인 목록에 있습니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ -z "${observed:-}" ]]; then inventory_display "$evidence_file" D04ADMIN "권한 부여 (승인 미확인)"; fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

altibase_check() {
    diagnose_dbms_account_inventory "${CIIP_ALTIBASE_GRANT_EVIDENCE:-}" \
        "${CIIP_ALTIBASE_APPROVED_GRANTS:-}" $'SYS|BUILTIN\nSYSTEM_|BUILTIN' 0 D04ADMIN
}
altibase_run "$@"
