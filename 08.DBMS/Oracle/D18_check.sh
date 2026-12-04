#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-18
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 응용프로그램또는DBA계정의Role이Public으로설정되지않도록조정
# @Description : Public role에 부여된 불필요한 권한 확인 및 제거
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_public_grant_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH public_roles AS (
    SELECT DISTINCT granted_role AS role_name
    FROM SYS.dba_role_privs
    START WITH grantee = 'PUBLIC'
    CONNECT BY NOCYCLE PRIOR granted_role = grantee
), application_grants AS (
    SELECT owner, grantee FROM SYS.dba_tab_privs
    UNION
    SELECT owner, grantee FROM SYS.dba_col_privs
), classified AS (
    SELECT p.role_name,
           CASE
               WHEN p.role_name IN ('DBA', 'SELECT_CATALOG_ROLE', 'EXECUTE_CATALOG_ROLE', 'DELETE_CATALOG_ROLE')
                 OR EXISTS (
                     SELECT 1 FROM application_grants a
                     JOIN SYS.dba_users u ON u.username = a.owner AND u.oracle_maintained = 'N'
                     WHERE a.grantee = p.role_name
                 ) THEN 'PROTECTED'
               WHEN NVL(r.oracle_maintained, 'N') <> 'Y' THEN 'REVIEW'
           END AS scope
    FROM public_roles p
    LEFT JOIN SYS.dba_roles r ON r.role = p.role_name
)
SELECT 'CIIP:D18:COUNT:' ||
       COUNT(CASE WHEN scope = 'PROTECTED' THEN 1 END) || ':' || COUNT(scope) || ':END'
FROM classified;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-18
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_public_grant_inventory
    exit 0
fi

# Interpret aggregate PUBLIC grant evidence from a catalog-wide read-only query.

diagnose_dbms_public_grants() {
    local snapshot="$1" allow_admin_count="${2:-1}" counts admin total
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB의 전체 카탈로그에서 public_grant_inventory.sql을 읽기 전용으로 실행하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(awk -F ':' -v allow_admin_count="$allow_admin_count" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D18" {
                if (NF != 6 || $3 != "COUNT" || $6 != "END" || seen++) invalid=1
                for (i=4; i<=5; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                }
                admin=$4+0; total=$5+0
            }
            END {
                if (invalid || seen != 1 || admin > total || (!allow_admin_count && admin)) exit 1
                printf "%.0f %.0f\n", admin, total
            }
        ' < "$snapshot")"; then
            read -r admin total <<< "$counts"
            evidence="PUBLIC 보호 대상 역할 ${admin}건, 전체 점검 대상 권한 ${total}건"
            if (( admin )); then
                result="VULNERABLE"
                status="취약"
                summary="PUBLIC에 관리자 또는 보호 대상 객체 접근 역할이 부여되어 있습니다."
            elif (( total )); then
                summary="PUBLIC 권한의 역할 상속 및 보호 대상 객체 접근 범위를 확인하세요."
            else
                result="GOOD"
                status="양호"
                summary="조회한 카탈로그에서 점검 대상 PUBLIC 권한이 확인되지 않았습니다."
            fi
        else
            summary="D-18 집계의 형식과 조회 성공 여부를 확인하세요."
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only PUBLIC grant inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-18"
ITEM_NAME="응용프로그램또는DBA계정의Role이Public으로설정되지않도록조정"
SEVERITY="상"

GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

diagnose() (
    local snapshot
    if snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_oracle_sql query_public_grant_inventory > "$snapshot"; then
            diagnose_dbms_public_grants "$snapshot"
            return
        fi
    fi
    diagnose_dbms_public_grants ""
)

diagnose
