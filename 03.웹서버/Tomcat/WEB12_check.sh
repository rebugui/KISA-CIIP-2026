#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-12
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹 서비스 링크 사용 금지
# @Description : 웹 서비스 링크 사용 금지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"


ITEM_ID="WEB-12"
ITEM_NAME="웹 서비스 링크 사용 금지"
GUIDELINE_PURPOSE="무분별한 심볼 릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함"
GUIDELINE_THREAT="보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼 릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우"
GUIDELINE_REMEDIATION="웹 서비스 링크 사용 제한 설정"

scope=incomplete
[[ "${CIIP_TOMCAT_LINK_SCOPE:-}" != complete ]] || scope=complete
result="MANUAL"
status="수동진단"
summary="운영 Context 및 server.xml과 애플리케이션별 링크 설정의 적용 범위를 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_web_descriptors.py" links "$scope" "$@" 2>/dev/null)"; then
    read -r result checked findings incomplete <<< "$scan"
    evidence="서술자 ${checked}개, 링크 허용 설정 ${findings}건, 확인 필요 ${incomplete}건"
    case "$result" in
        GOOD) status="양호"; summary="검토한 전체 Context 범위에서 링크 허용 설정이 확인되지 않았습니다." ;;
        VULNERABLE) status="취약"; summary="심볼릭 링크를 허용하는 Resources 설정을 확인했습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only Tomcat descriptor inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
