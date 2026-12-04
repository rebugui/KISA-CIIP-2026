#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-02
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용
# @Description : 불필요한 계정 존재 유무를 점검하여 비인가자의 DB 접근에 대비되어 있는지 확인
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
-- Run with complete mysql.user visibility. Do not export credential data.
SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
UNION ALL
SELECT CONCAT('CIIP:D02:ACCOUNT:', User, '@', Host, ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema');
SQL
        then
            "$diagnosis" "$snapshot" "$evidence" "$@"
            return
        fi
    fi
    "$diagnosis" "" "$evidence" "$@"
)


ITEM_ID="D-02"
ITEM_NAME="데이터베이스의불필요계정을제거하거나,잠금설정후사용"
SEVERITY="상"

GUIDELINE_PURPOSE="불필요한 계정 존재 유무를 점검하여 불필요한 계정 정보(비밀번호)의 유출 시 발생할 수 있는 비인가자의 DB 접근에 대비되어 있는지 확인하기 위함"
GUIDELINE_THREAT="DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재할 경우, 비인가자가 불필요한 계정을 이용하여 DB에 접근하여 데이터를 열람, 삭제, 수정할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 정보를 확인하여 불필요한 계정이 없는 경우"
GUIDELINE_CRITERIA_BAD="인가되지 않은 계정, 퇴직자 계정, 테스트 계정 등 불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="계정별 용도를 파악한 후 불필요한 계정 삭제"

# 승인되고 사용 목적이 있는 계정을 사용자@호스트 형식으로 한 줄씩 기록합니다.
diagnose_mysql_account_inventory "${CIIP_MYSQL_APPROVED_ACCOUNTS:-}" ""
