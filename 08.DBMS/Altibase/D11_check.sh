#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-11 | DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
# D11_check.sh --print-sql을 읽기 전용으로 실행하고 보호 대상과 공개용 뷰를 구분합니다.
# 보호 대상의 소유권, 직접 권한, 상속 역할 및 시스템 권한으로 유효 접근 주체를 확인합니다.
# 검토가 끝난 경우 증적에 CIIP:D11:COUNT:<행 수>:END와
# CIIP:D11:ACCOUNT:<접근 주체>:END를 기록합니다. 주체별로 한 행을 사용합니다.
# 승인 관리자 파일에는 같은 이름 체계로 한 줄에 한 계정을 기록합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- Catalog evidence for the D-11 effective-access review.
-- Review the protected table scope and expand role memberships and system privileges.
-- Verify effective access with a non-DBA test account before preparing framed
-- D-11 evidence. On Altibase 7.2 Open Edition, a fresh account can query some
-- SYSTEM_ catalog tables even though an explicit SELECT grant is rejected.
SELECT u.USER_NAME AS owner_name, t.TABLE_NAME,
       CASE WHEN g.GRANTEE_ID = 0 THEN 'PUBLIC' ELSE grantee.USER_NAME END AS grantee_name,
       p.PRIV_NAME
FROM SYSTEM_.SYS_TABLES_ t
JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = t.USER_ID
LEFT JOIN SYSTEM_.SYS_GRANT_OBJECT_ g
       ON g.USER_ID = t.USER_ID AND g.OBJ_ID = t.TABLE_ID AND g.OBJ_TYPE = 'T'
LEFT JOIN SYSTEM_.SYS_USERS_ grantee ON grantee.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
WHERE u.USER_NAME = 'SYSTEM_';

SELECT g.GRANTEE_ID, g.ROLE_ID, u.USER_NAME AS grantee_name, r.USER_NAME AS role_name
FROM SYSTEM_.SYS_USER_ROLES_ g
LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_USERS_ r ON r.USER_ID = g.ROLE_ID;

SELECT g.GRANTEE_ID, u.USER_NAME AS grantee_name, p.PRIV_NAME
FROM SYSTEM_.SYS_GRANT_SYSTEM_ g
LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID;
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

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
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
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ -z "${observed:-}" ]]; then
        inventory_display "$evidence_file" "$evidence_id" "$label (승인 미확인)"
    elif [[ "$counts" == *$'\n'* ]]; then
        evidence+=$'\n'"${counts#*$'\n'}"
    fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

altibase_check() {
    diagnose_dbms_account_inventory "${CIIP_ALTIBASE_SYSTEM_TABLE_ACCESS_EVIDENCE:-}" \
        "${CIIP_ALTIBASE_SYSTEM_TABLE_APPROVED_ADMINS:-}"
}
altibase_run "$@"
