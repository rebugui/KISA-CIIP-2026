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
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정
# @Description : DELETE 권한을 제어하여 데이터 무단 삭제 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-18"
ITEM_NAME="응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
SEVERITY="상"

GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

mysql_item_sql() {
    cat <<'SQL'
SELECT IF(LENGTH(TRIM(@@GLOBAL.mandatory_roles)) = 0, 0, 1);
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# 설정된 모든 필수 역할과 상속 권한을 검토한 뒤
# CIIP_MYSQL_MANDATORY_ROLE_REVIEW에 RESTRICTED 또는 PRIVILEGED를 지정합니다.
diagnose() {
    local configured
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL 인스턴스의 mandatory_roles 설정을 확인하세요."

    if configured="$(mysql_item_rows)" &&
        [[ "$configured" =~ ^[01]$ ]]; then
        mysql_rows_ready=1
        if [[ "$configured" == 0 ]]; then
            result="GOOD"
            status="양호"
            summary="실행 중인 서버에 모든 계정에 부여되는 필수 역할이 설정돼 있지 않습니다."
        else
            evidence="mandatory_roles 설정 있음"
            case "${CIIP_MYSQL_MANDATORY_ROLE_REVIEW:-}" in
                RESTRICTED) result="GOOD"; status="양호"; summary="필수 역할에 관리자 또는 보호 대상 접근 권한이 없음을 확인했습니다." ;;
                PRIVILEGED) result="VULNERABLE"; status="취약"; summary="모든 계정에 부여되는 역할에 관리자 또는 보호 대상 접근 권한이 있습니다." ;;
                *) summary="필수 역할의 실제 권한과 상속된 역할을 확인하세요." ;;
            esac
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 서버 설정을 조회하지 못했습니다."
        else
            evidence="mandatory_roles 설정 여부 판정에 필요한 조회 결과를 확보하지 못했습니다."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only MySQL mandatory role setting" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
