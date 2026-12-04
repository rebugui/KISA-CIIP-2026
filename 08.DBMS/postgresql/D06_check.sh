#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : DB사용자계정을개별적으로부여하여사용
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/dbms_account_sharing.sh"

ITEM_ID="D-06"
ITEM_NAME="DB사용자계정을개별적으로부여하여사용"
SEVERITY="중"

GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

diagnose() (
    local usage="${CIIP_POSTGRESQL_ACCOUNT_USAGE_EVIDENCE:-}" snapshot
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    local query="WITH accounts AS (SELECT rolname FROM pg_catalog.pg_roles WHERE rolcanlogin)
        SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM accounts
        UNION ALL
        SELECT 'CIIP:D02:ACCOUNT:' || rolname || ':END' FROM accounts
        WHERE rolname !~ '[[:cntrl:]]';"

    if [[ -f "$usage" && -r "$usage" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" psql -XAt -w -v ON_ERROR_STOP=1 \
            "${connection[@]}" -d postgres -c "$query" </dev/null >"$snapshot" 2>/dev/null; then
            diagnose_dbms_account_sharing "$snapshot" "$usage" ""
            return
        fi
    fi
    diagnose_dbms_account_sharing "" "$usage" ""
)

diagnose
