#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-18
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정
# @Description : DELETE 권한을 제어하여 데이터 무단 삭제 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-18"
ITEM_NAME="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
SEVERITY="상"

GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

# 0: 필수 역할 없음, 1: 관리자·mysql 스키마 권한 미확인, 2: 그런 권한 있음, 3: 역할 해석 실패.
mysql_item_sql() {
    cat <<'SQL'
WITH RECURSIVE m (s) AS (
    SELECT REPLACE(REPLACE(REPLACE(REPLACE(@@GLOBAL.mandatory_roles, '`', ''), '''', ''), '"', ''), ' ', '')
), mroles (User, Host) AS (
    SELECT u.User, u.Host FROM mysql.user u CROSS JOIN m
    WHERE FIND_IN_SET(BINARY CONCAT(u.User, '@', u.Host), BINARY m.s)
       OR (u.Host = '%' AND FIND_IN_SET(BINARY u.User, BINARY m.s))
), closure (User, Host) AS (
    SELECT User, Host FROM mroles
    UNION DISTINCT
    SELECT e.FROM_USER, e.FROM_HOST FROM mysql.role_edges e JOIN closure c
      ON BINARY e.TO_USER = BINARY c.User AND e.TO_HOST = c.Host
), privileged (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y' OR Delete_priv = 'Y'
       OR Create_priv = 'Y' OR Drop_priv = 'Y' OR Alter_priv = 'Y' OR Grant_priv = 'Y'
       OR Super_priv = 'Y' OR Reload_priv = 'Y' OR Shutdown_priv = 'Y' OR Process_priv = 'Y'
       OR File_priv = 'Y' OR Repl_slave_priv = 'Y' OR Create_user_priv = 'Y'
       OR Create_tablespace_priv = 'Y' OR Create_role_priv = 'Y' OR Drop_role_priv = 'Y'
    UNION SELECT User, Host FROM mysql.global_grants
    UNION SELECT User, Host FROM mysql.db WHERE 'mysql' LIKE Db
    UNION SELECT User, Host FROM mysql.tables_priv WHERE Db = 'mysql' AND (Table_priv <> '' OR Column_priv <> '')
)
SELECT CASE
    WHEN LENGTH(s) = 0 THEN 0
    WHEN EXISTS (SELECT 1 FROM closure c JOIN privileged p
                 ON BINARY p.User = BINARY c.User AND p.Host = c.Host) THEN 2
    WHEN (SELECT COUNT(*) FROM mroles) < LENGTH(s) - LENGTH(REPLACE(s, ',', '')) + 1 THEN 3
    ELSE 1 END
FROM m;
SQL
}

# 5.7 has no roles.
mysql_item_sql57() { echo 'SELECT 0;'; }

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# 설정된 모든 필수 역할과 상속 권한을 검토한 뒤
# CIIP_MYSQL_MANDATORY_ROLE_REVIEW에 RESTRICTED 또는 PRIVILEGED를 지정합니다.
diagnose() {
    local configured mysql_display_submitted
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL 인스턴스의 mandatory_roles 설정을 확인하세요."

    if mysql_item_rows configured &&
        [[ "$configured" =~ ^[0-3]$ ]]; then
        mysql_rows_ready=1
        if [[ "$configured" == 0 ]]; then
            evidence="- mandatory_roles: 필수 역할 없음"
            result="GOOD"
            status="양호"
            summary="실행 중인 서버에 모든 계정에 부여되는 필수 역할이 설정돼 있지 않습니다."
        else
            evidence="- mandatory_roles: 설정 있음"
            mysql_details evidence "필수 역할" "SELECT @@GLOBAL.mandatory_roles"
            local review="${CIIP_MYSQL_MANDATORY_ROLE_REVIEW:-}"
            if [[ "$configured" == 2 ]]; then
                review=PRIVILEGED
                evidence+=$'\n- 필수 역할(상속 포함)의 관리자 또는 mysql 스키마 권한: 있음'
            elif [[ "$configured" == 3 && "$review" != PRIVILEGED ]]; then
                review=UNRESOLVED
            fi
            if [[ -n "${CIIP_MYSQL_MANDATORY_ROLE_REVIEW:-}" ]]; then
                local shown
                ciip_display_name shown "$CIIP_MYSQL_MANDATORY_ROLE_REVIEW"
                evidence+=$'\n'"- 담당자 검토 (필수 역할 권한): $shown"
                if [[ "$configured" == 2 || ( "$review" != RESTRICTED && "$review" != PRIVILEGED ) ]]; then
                    evidence+=" (판정에 미반영)"
                fi
            fi
            case "$review" in
                RESTRICTED) result="GOOD"; status="양호"; summary="필수 역할에 관리자 또는 보호 대상 접근 권한이 없음을 확인했습니다." ;;
                PRIVILEGED) result="VULNERABLE"; status="취약"; summary="모든 계정에 부여되는 역할에 관리자 또는 보호 대상 접근 권한이 있습니다." ;;
                *) summary="필수 역할의 실제 권한과 상속된 역할을 확인하세요." ;;
            esac
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="- mysql: 명령 없음"$'\n'"- mandatory_roles: 확인 불가"
        else
            evidence="- mandatory_roles: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
