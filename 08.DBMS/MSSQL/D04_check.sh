#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : # D-04
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : # 상
# @Title       : # 데이터베이스관리자권한을꼭필요한계정및그룹에대해서만허용
# @Description : # 관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/mssql_catalog.sh"
source "${LIB_DIR}/dbms_account_inventory.sh"

ITEM_ID="D-04"
ITEM_NAME="데이터베이스관리자권한을꼭필요한계정및그룹에대해서만허용"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

diagnose() (
    local approval="${CIIP_MSSQL_APPROVED_ADMIN_GRANTS:-}" snapshot
    local query="IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH seeds AS (
            SELECT m.member_principal_id AS id, CAST('ROLE:sysadmin' AS varchar(32)) AS kind
            FROM sys.server_role_members m
            JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
            WHERE r.name = 'sysadmin' AND r.type = 'R'
            UNION
            SELECT grantee_principal_id, CAST('SYSTEM:CONTROL SERVER' AS varchar(32))
            FROM sys.server_permissions
            WHERE class = 100 AND permission_name = 'CONTROL SERVER' AND state IN ('G', 'W')
        ), members AS (
            SELECT id, kind FROM seeds
            UNION ALL
            SELECT m.member_principal_id, parent.kind FROM sys.server_role_members m
            JOIN members parent ON parent.id = m.role_principal_id
        ), grants AS (
            SELECT DISTINCT p.name, m.kind FROM members m
            JOIN sys.server_principals p ON p.principal_id = m.id
        )
        SELECT CONCAT('CIIP:D04:COUNT:', COUNT(*), ':END') FROM grants
        UNION ALL
        SELECT CONCAT('CIIP:D04:GRANT:', name, '|', kind, ':END') FROM grants
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;"
    if [[ -f "$approval" && -r "$approval" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if query_mssql_catalog "$query" > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
