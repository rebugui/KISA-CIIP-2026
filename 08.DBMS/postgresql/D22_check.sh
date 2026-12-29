#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-22
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 하
# @Title       : 데이터베이스의 자원 제한 기능을 TRUE로 설정
# @Description : 데이터베이스의 자원 제한 기능을 TRUE로 설정
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-22"
ITEM_NAME="데이터베이스의 자원 제한 기능을 TRUE로 설정"
SEVERITY="하"

GUIDELINE_PURPOSE="RESOURCE_LIMIT 값을 TRUE로 설정하여 자원의 과도한 사용을 방지하여 데이터베이스의 안정성을 보장하고, 효율적인 자원 관리를 수행하기 위함"
GUIDELINE_THREAT="자원 제한 기능을 TRUE로 설정하지 않을 경우, 특정 사용자가 과도하게 많은 자원을 소비할 수 있으며 이로 인해 시스템에 과부하가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="RESOURCE_LIMIT 설정이 TRUE로 되어 있는 경우"
GUIDELINE_CRITERIA_BAD="RESOURCE_LIMIT 설정이 FALSE로 되어 있는 경우"
GUIDELINE_REMEDIATION="RESOURCE_LIMIT 설정을 TRUE로 설정 변경"

result="N/A"
status="N/A"
summary="D-22의 가이드 대상은 Oracle DB의 RESOURCE_LIMIT 설정입니다."
command_none "Oracle RESOURCE_LIMIT 설정은 PostgreSQL에 해당하지 않음"

catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
    "- 적용 대상: Oracle RESOURCE_LIMIT (PostgreSQL 해당 없음)" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
