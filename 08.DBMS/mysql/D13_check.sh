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
# @Platform    : MySQL
# @Severity    : 중
# @Title       : DBMS INDEX 권한 점검
# @Description : INDEX 권한을 제어하여 인덱스 조작으로 인한 성능 저하 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="D-13"
ITEM_NAME="불필요한 ODBC/OLE-DB 데이터 원본 및 드라이버 제거"
SEVERITY="중"

GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

system="$(uname -s 2>/dev/null || true)"
result="MANUAL"
status="수동진단"
summary="Windows에서 ODBC/OLE DB 데이터 원본과 드라이버를 업무 승인 목록과 대조하세요."
case "$system" in
    Linux|Darwin|FreeBSD|OpenBSD|NetBSD|SunOS|AIX|HP-UX)
        result="N/A"
        status="N/A"
        summary="가이드 D-13은 Windows 데이터 원본 및 드라이버 점검으로 현재 운영체제에는 적용되지 않습니다."
        ;;
esac

save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$system" \
    "KISA D-13 operating system applicability" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
