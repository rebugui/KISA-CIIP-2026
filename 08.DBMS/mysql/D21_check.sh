#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 인가되지 않은 GRANT OPTION 사용 제한
# @Description : MySQL 직접 GRANT OPTION 부여를 승인 계정과 대조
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
-- MySQL 8.x. Run with full grant catalog visibility.
WITH grantees AS (
    SELECT User, Host FROM mysql.user WHERE Grant_priv = 'Y'
    UNION SELECT User, Host FROM mysql.db WHERE Grant_priv = 'Y'
    UNION SELECT User, Host FROM mysql.tables_priv WHERE FIND_IN_SET('Grant', Table_priv)
    UNION SELECT User, Host FROM mysql.procs_priv WHERE FIND_IN_SET('Grant', Proc_priv)
    UNION SELECT User, Host FROM mysql.global_grants WHERE WITH_GRANT_OPTION = 'Y'
    UNION SELECT User, Host FROM mysql.proxies_priv WHERE With_grant = 1
), accounts AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account
    FROM grantees g JOIN mysql.user u USING (User, Host)
    WHERE u.account_locked = 'N'
)
SELECT CONCAT('CIIP:D21:COUNT:', COUNT(*), ':END') FROM accounts
UNION ALL
SELECT CONCAT('CIIP:D21:ACCOUNT:', account, ':END') FROM accounts;
SQL
        then
            "$diagnosis" "$snapshot" "$evidence" "$@"
            return
        fi
    fi
    "$diagnosis" "" "$evidence" "$@"
)


ITEM_ID="D-21"
ITEM_NAME="인가되지 않은 GRANT OPTION 사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

# 승인된 직접 재부여 계정을 사용자@호스트 형식으로 한 줄씩 지정합니다.
diagnose_mysql_account_inventory \
    "${CIIP_MYSQL_GRANT_OPTION_APPROVED_ADMINS:-}" ""
