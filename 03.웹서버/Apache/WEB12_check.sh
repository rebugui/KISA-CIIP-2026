#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-12
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : 웹 서비스 링크 사용 금지
# @Description : 웹 서비스에서의 심볼릭 링크 사용 금지 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1


ITEM_ID="WEB-12"
ITEM_NAME="웹 서비스 링크 사용 금지"
SEVERITY="중"

GUIDELINE_PURPOSE="무분별한 심볼 릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함"
GUIDELINE_THREAT="보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼 릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우"
GUIDELINE_REMEDIATION="웹 서비스 링크 사용 제한 설정"

summary="서비스 경로마다 상속된 Options와 허용된 .htaccess에서 FollowSymLinks·SymLinksIfOwnerMatch의 유효값을 확인하세요."
evidence="- 링크 관련 Options 선언: 확인 불가 (Apache 설정 조회 실패)"
options='^[[:blank:]]*options[[:blank:]]+([^#]*[[:blank:]])?'
if follow=$(scan_apache_directives "$options[+]?followsymlinks([[:blank:]]|$)") &&
    owner=$(scan_apache_directives "$options[+]?symlinksifownermatch([[:blank:]]|$)") &&
    disable=$(scan_apache_directives "$options-followsymlinks([[:blank:]]|$)"); then
    evidence="- FollowSymLinks 허용 선언: ${follow}건
- FollowSymLinks 차단 선언: ${disable}건
- SymLinksIfOwnerMatch 선언: ${owner}건
- 확인 범위: Apache 주 설정 및 포함 파일"
elif ! apache_inspection_executable >/dev/null; then
    evidence="- Apache 설정 조회 도구: 명령 없음"
fi

save_dual_result "$ITEM_ID" "$ITEM_NAME" 수동진단 MANUAL "$summary" "$evidence" "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
