#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-04-20
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 원격에서DB서버로의접속제한
# @Description : 관리자 계정의 원격 접속을 제한하여 비인가자의 DB 접근을 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

with_mysql_account_inventory() (
    local evidence="$1" diagnosis="$2" snapshot
    shift 2
    if [[ -f "$evidence" && -r "$evidence" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$snapshot" 2>/dev/null <<'SQL'
-- MySQL 8.x. Run with complete grant and role catalog visibility.
WITH RECURSIVE admin_accounts (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Super_priv = 'Y' OR Grant_priv = 'Y' OR Create_user_priv = 'Y'
       OR Create_role_priv = 'Y' OR Drop_role_priv = 'Y'
       OR Reload_priv = 'Y' OR Shutdown_priv = 'Y' OR File_priv = 'Y'
       OR Process_priv = 'Y' OR Create_tablespace_priv = 'Y'
       OR Repl_client_priv = 'Y' OR Repl_slave_priv = 'Y' OR Show_db_priv = 'Y'
    UNION DISTINCT
    SELECT User, Host FROM mysql.global_grants
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST
    FROM mysql.role_edges e JOIN admin_accounts a
      ON BINARY e.FROM_USER = BINARY a.User AND e.FROM_HOST = a.Host
), target AS (
    SELECT CONCAT(User, '@', Host, '|SYSTEM:ADMIN') AS entry FROM admin_accounts
    WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
      AND LENGTH(TRIM(@@GLOBAL.mandatory_roles)) = 0
)
SELECT CONCAT('CIIP:D04:COUNT:', COUNT(*), ':END') FROM target
UNION ALL
SELECT CONCAT('CIIP:D04:GRANT:', entry, ':END') FROM target;
SQL
        then
            "$diagnosis" "$snapshot" "$evidence" "$@"
            return
        fi
    fi
    "$diagnosis" "" "$evidence" "$@"
)


ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한 최소화"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

# 관리자 권한을 승인한 계정과 역할을 사용자@호스트|SYSTEM:ADMIN 형식으로 기록합니다.
# 강제 역할(mandatory_roles)이 있으면 D-18과 함께 유효 권한을 수동 확인합니다.
diagnose_mysql_account_inventory \
    "${CIIP_MYSQL_APPROVED_ADMIN_GRANTS:-}" ""
