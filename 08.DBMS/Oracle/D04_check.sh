#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용
# @Description : 관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하였는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_admin_grant_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH grants AS (
    SELECT username || '|SYSTEM:SYSDBA' AS entry
    FROM sys.v_$pwfile_users
    WHERE sysdba = 'TRUE' AND username <> 'INTERNAL'
    UNION
    SELECT grantee || '|SYSTEM:' || privilege
    FROM sys.dba_sys_privs
    WHERE admin_option = 'YES'
      AND grantee NOT IN ('SYS', 'SYSTEM', 'DBA')
      AND grantee NOT IN (
          SELECT grantee FROM sys.dba_role_privs
          START WITH granted_role = 'DBA'
          CONNECT BY NOCYCLE PRIOR grantee = granted_role
      )
    UNION
    SELECT grantee || '|ROLE:DBA'
    FROM sys.dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
)
SELECT 'CIIP:D04:SYS:COUNT:' || COUNT(*) || ':END' FROM grants
UNION ALL
SELECT 'CIIP:D04:SYS:GRANT:' || entry || ':END' FROM grants;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-04
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_admin_grant_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

# The approved file lists one exact principal and privilege per line for this service.
diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_ADMIN_GRANTS:-}" snapshot format
    local evidence='SYS.V_$PWFILE_USERS, SYS.DBA_SYS_PRIVS, SYS.DBA_ROLE_PRIVS 조회 결과를 확인할 수 없습니다.'
    local summary="대상 서비스에서 SYS 소유 뷰 세 개를 조회할 수 있는 계정 또는 해당 DBA의 새 수집 결과와 승인 목록이 필요합니다."
    if ! snapshot="$(mktemp)"; then
        oracle_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" MANUAL "$summary" "임시 파일을 만들 수 없어 조회하지 못했습니다." \
            "read-only Oracle SYS administrator grant inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
            "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
        verify_result_saved "$ITEM_ID"
        return 0
    fi
    trap 'rm -f -- "$snapshot"' EXIT
    if run_oracle_sql query_admin_grant_inventory > "$snapshot"; then
        format="$(awk '
            /^[[:space:]]*$/ { next }
            /^CIIP:D04:SYS:/ { current++; next }
            /^CIIP:D04:(COUNT|GRANT):/ { legacy++; next }
            { invalid++ }
            END {
                if (current && !legacy && !invalid) print "SYS"
                else if (legacy && !current && !invalid) print "legacy"
                else print "invalid"
            }' "$snapshot")"
        if [[ "$format" == SYS ]]; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" "SYS|SYSTEM:SYSDBA" 0 "D04:SYS"
            return
        elif [[ "$format" == legacy ]]; then
            evidence="구형 관리자 권한 증적의 GRANT 레코드 $(awk '/^CIIP:D04:GRANT:/ { n++ } END { print n+0 }' "$snapshot")건. SYS 뷰 출처 미확인."
        else
            evidence="관리자 권한 증적의 항목·출처 또는 출력 형식이 일치하지 않습니다."
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" MANUAL "$summary" "$evidence" \
        "read-only Oracle SYS administrator grant inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
)

diagnose
