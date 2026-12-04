#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : DBMS 진단 항목 D-07
# @Description : DBMS 진단 항목 D-07 관련 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================



set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/dbms_service_account.sh"

ITEM_ID="D-07"
ITEM_NAME="root 권한으로 서비스 구동 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="root 권한을 제한적으로 사용함으로써 시스템의 손상, 데이터의 유출 및 변조 등을 차단하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="root 권한으로 서비스를 구동할 경우 시스템 손상, 데이터 유출 및 변조, 감사 및 추적의 어려움 등으로 인해 서비스 공격의 표적이 될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="DBMS 구동 계정 변경"

# 대상 인스턴스가 구동 중인 호스트 또는 컨테이너에서 실행합니다.
sid="${ORACLE_SID:-}"
if [[ "$sid" =~ ^[[:alnum:]_]+$ ]]; then
    sid="$(LC_ALL=C tr '[:upper:]' '[:lower:]' <<< "$sid")"
    pmon="ora_pmon_$sid"
    smon="ora_smon_$sid"
    lgwr="ora_lgwr_$sid"
    if [[ "$(uname -s)" == Linux ]]; then
        pmon="${pmon:0:15}"
        smon="${smon:0:15}"
        lgwr="${lgwr:0:15}"
    fi
    diagnose_dbms_service_account Oracle --require "$pmon" "$pmon" "$smon" "$lgwr" tnslsnr
else
    diagnose_dbms_service_account Oracle
fi
