#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-16
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 하
# @Title       : Windows 인증 모드 사용
# @Description : 가이드라인 제품 및 운영체제 적용 범위 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-16"
ITEM_NAME="Windows 인증 모드 사용"
GUIDELINE_PURPOSE="적절한 Windows 인증 모드를 적용하여 적합한 복잡성 수준을 유지하기 위함"
GUIDELINE_THREAT="혼합 인증 모드를 사용하고 sa 계정이 활성화되어 있는 경우, 잘 알려진 sa 계정에 대한 계정 추측 공격의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Windows 인증 모드를 사용하고 sa 계정이 비활성화되어 있는 경우 sa 계정 활성화 시 강력한 암호 정책을 설정한 경우"
GUIDELINE_CRITERIA_BAD="혼합 인증 모드를 사용하고, 활성화된 sa 계정에 대한 강력한 암호 정책 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="Windows 인증 모드 사용"

result="N/A"
status="N/A"
summary="D-16의 가이드 대상은 MSSQL Windows 인증 모드입니다."
command_none "SQL Server의 Windows 인증 모드는 PostgreSQL에 해당하지 않음"

catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
    "- 적용 대상: SQL Server Windows 인증 모드 (PostgreSQL 해당 없음)" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
