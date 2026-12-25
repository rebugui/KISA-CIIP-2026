#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-20
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 하
# @Title       : 인가되지 않은 Object Owner의 제한
# @Description : 인가되지않은Object Owner의제한 관리를 통한 DBMS 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-20"
ITEM_NAME="인가되지 않은 Object Owner의 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"


# Inventory user relations, routines and schemas in the selected database.
object_owners="
    SELECT owners.rolname FROM (
    SELECT r.rolname
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    UNION
    SELECT r.rolname
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    UNION
    SELECT CASE WHEN r.rolname = 'pg_database_owner' THEN db_owner.rolname ELSE r.rolname END
    FROM pg_catalog.pg_namespace n
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
    JOIN pg_catalog.pg_database d ON d.datname = current_database()
    LEFT JOIN pg_catalog.pg_roles db_owner ON db_owner.oid = d.datdba
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    ) AS owners
    -- The guide query leaves superuser-owned objects out.
    WHERE NOT EXISTS (SELECT s.oid FROM pg_catalog.pg_roles s WHERE s.rolname = owners.rolname AND s.rolsuper)
    "

diagnose_postgresql_role_policy CIIP_POSTGRES_APPROVED_OBJECT_OWNERS \
    "${CIIP_POSTGRES_APPROVED_OBJECT_OWNERS:-}" "객체 소유자 역할" "$object_owners" \
    "${CIIP_POSTGRES_DATABASE:-postgres}"
