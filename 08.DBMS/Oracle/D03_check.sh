#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : DBMS 진단 항목 D-03
# @Description : DBMS 진단 항목 D-03 관련 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/oracle_catalog.sh"
source "${LIB_DIR}/dbms_password_baseline.sh"

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용기간 및 복잡도를 기관의 정책에 맞도록 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡 도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡 도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 정책 설정"

diagnose() (
    local max_days="${CIIP_ORACLE_PASSWORD_POLICY_MAX_DAYS:-}"
    local functions="${CIIP_ORACLE_PASSWORD_POLICY_APPROVED_FUNCTIONS:-}" snapshot
    if [[ "$max_days" =~ ^[1-9][0-9]{0,5}$ && -f "$functions" && -r "$functions" ]] &&
        snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if query_oracle_catalog "${SCRIPT_DIR}/password_baseline_inventory.sql" > "$snapshot"; then
            diagnose_dbms_password_baseline "$snapshot" "$max_days" "$functions"
            return
        fi
    fi
    diagnose_dbms_password_baseline "" "$max_days" "$functions"
)

diagnose
