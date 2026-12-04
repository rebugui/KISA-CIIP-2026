#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-17
# ============================================================================
# [점검 항목 상세]
# @ID          : All
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 모든 DBMS 점검 스크립트 실행
# @Description : PostgreSQL DBMS 모든 점검 항목을 실행하는 스크립트 (Unix 형식)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
PLATFORM="PostgreSQL"
CATEGORY="DBMS"
source "${LIB_DIR}/legacy_run_all.sh"

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
