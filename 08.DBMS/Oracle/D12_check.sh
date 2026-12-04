#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-12
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 안전한 리스너 비밀번호 설정 및 사용
# @Description : Oracle 리스너 비밀번호 설정 여부 확인 (Oracle 12c Release 2+ 미지원)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="D-12"
ITEM_NAME="안전한 리스너 비밀번호 설정 및 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="Listener의 Owner는 DBA가 아니더라도 Listener를 shutdown시키거나 DB 서버에 임의의 파일을 생성할 수 있으며, 원격에서 LSNRCTL 유틸리티를 사용하여 listener.ora 파일에 대한 변경이 가능하므로 Listener에 비밀번호를 설정하여 비인가자가 이를 수정하지 못하도록하기 위함"
GUIDELINE_THREAT="Listener에 비밀번호가 설정되지 않았을 경우 DoS, 정보 획득, Listener 프로세스를 중지시킬 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Listener의 비밀번호가 설정된 경우"
GUIDELINE_CRITERIA_BAD="Listener의 비밀번호가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="Listener 비밀번호 설정"

diagnose() {
    local listener="${CIIP_ORACLE_LISTENER:-LISTENER}"
    local output version security major
    local result="MANUAL" status="수동진단" evidence=""
    local summary="지정한 Oracle 리스너의 버전 및 관리 인증 상태를 확인하세요."

    if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
        output="$(LC_ALL=C lsnrctl status "$listener" 2>/dev/null)"; then
        version="$(awk '/^Version[[:blank:]]+TNSLSNR/{print}' <<< "$output")"
        security="$(awk '/^Security[[:blank:]]+/{sub(/^Security[[:blank:]]+/, ""); sub(/[[:space:]]+$/, ""); print}' <<< "$output")"
        if [[ "$version" =~ ^Version[[:blank:]]+TNSLSNR[^[:cntrl:]]*Version[[:blank:]]+([1-9][0-9]?)\.[0-9]+[^[:cntrl:]]*$ ]]; then
            major="${BASH_REMATCH[1]}"
            evidence="실행 중인 리스너 주 버전: ${major}"
            case "$security" in
                OFF)
                    result="VULNERABLE" status="취약"
                    summary="실행 중인 리스너의 관리 인증이 꺼져 있습니다."
                    ;;
                "ON: Local OS Authentication")
                    if (( major >= 12 )); then
                        result="N/A" status="N/A"
                        summary="Oracle 12c 이상은 리스너 비밀번호 기능을 지원하지 않으며, 로컬 OS 인증이 활성화되어 있습니다."
                    else
                        result="VULNERABLE" status="취약"
                        summary="레거시 Oracle 리스너에 비밀번호 인증이 설정되어 있지 않습니다."
                    fi
                    ;;
                "ON: Password"|"ON: Password or Local OS Authentication")
                    if (( major < 12 )); then
                        result="GOOD" status="양호"
                        summary="레거시 Oracle 리스너에서 비밀번호 인증이 활성화되어 있습니다."
                    fi
                    ;;
            esac
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "lsnrctl status" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
