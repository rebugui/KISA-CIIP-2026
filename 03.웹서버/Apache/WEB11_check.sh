#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-11
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : 웹 서비스 경로 설정
# @Description : 웹 서비스 경로 설정 적절성 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-11"
ITEM_NAME="웹 서비스 경로 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

apache_collect roots
result=MANUAL evidence="$ap_details"
summary="표시된 문서 루트와 별칭을 업무별 승인 경로와 대조해 영역 분리와 불필요한 경로를 확인하세요."
(( ap_complete )) || summary="Apache 설정의 일부 또는 전체를 자동 수집하지 못했습니다. $summary"
while IFS= read -r root; do
    [[ -n "$root" ]] || continue
    for default in ${ap_root:+"$ap_root/htdocs"} /var/www/html /usr/local/apache2/htdocs /usr/local/apache/htdocs /srv/www/htdocs; do
        if [[ "$root" == "$default" || ( -d "$root" && "$root" -ef "$default" ) ]]; then
            result=VULNERABLE
            evidence+=$'\n'"- 제품 기본 웹 루트 사용: $root"
            summary="서비스 중인 문서 루트가 제품의 기본 경로입니다. 별도의 경로로 분리하세요."
            break
        fi
    done
done <<< "$(apache_paths root)"
apache_save
