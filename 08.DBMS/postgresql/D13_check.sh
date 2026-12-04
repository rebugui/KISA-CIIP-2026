#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용
# @Description : 가이드라인 제품 및 운영체제 적용 범위 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../lib/common.sh"
source "${SCRIPT_DIR}/../../lib/result_manager.sh"

ITEM_ID="D-13"
ITEM_NAME="불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용"
GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

result="N/A"
status="N/A"
summary="D-13의 가이드 대상은 Windows ODBC/OLE-DB입니다. 이 결과는 현재 Unix 실행 환경에 한합니다."

kernel="$(uname -s 2>/dev/null || true)"
case "$kernel" in
    Linux|Darwin|FreeBSD|OpenBSD|NetBSD|AIX|HP-UX|SunOS)
        if [[ "$kernel" == Linux && -r /proc/sys/kernel/osrelease ]] &&
            grep -qi microsoft /proc/sys/kernel/osrelease; then
            result="MANUAL"
        fi
        ;;
    *) result="MANUAL" ;;
esac
if [[ "$result" == MANUAL ]]; then
    status="수동진단"
    summary="대상 Windows 환경에서 ODBC/OLE-DB 데이터 소스와 드라이버의 사용 필요성을 확인하세요."
fi

save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
    "" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
