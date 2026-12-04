#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-25
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 대상 MySQL 서버 버전 수집 및 보안 패치 검토
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

mysql_item_sql() {
    cat <<'SQL'
SELECT COALESCE((SELECT VARIABLE_VALUE FROM performance_schema.global_variables
                 WHERE VARIABLE_NAME='version_with_update'), VERSION());
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

diagnose() {
    local version evidence=""
    local summary="대상 인스턴스에 연결하여 실제 실행 중인 MySQL 서버 버전을 확인하세요."
    version=$(mysql_item_rows) || version=""
    if [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+~:-]{0,100}$ ]]; then
        mysql_rows_ready=1
        evidence="$version"
        summary="실행 중인 서버 빌드를 해당 배포판의 보안 권고 및 패치 적용 기록과 대조하세요."
    fi
    if [[ -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 서버 설정을 조회하지 못했습니다."
        else
            evidence="실행 중인 서버 버전 판정에 필요한 조회 결과를 확보하지 못했습니다."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "SELECT VERSION_WITH_UPDATE() or VERSION() on target server" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
