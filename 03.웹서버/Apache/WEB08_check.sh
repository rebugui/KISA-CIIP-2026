#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | Apache | WEB-08 | 웹 서비스 파일 업로드 및 다운로드 용량 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1


ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

summary="업로드·다운로드 경로별 유효 용량 제한과 적용 설정 또는 전송 기록을 대조하세요."
evidence="- LimitRequestBody 선언: 확인 불가 (Apache 설정 조회 실패)"
pattern='^[[:blank:]]*limitrequestbody[[:blank:]]+'
if positive=$(scan_apache_directives "$pattern[1-9][0-9]*[[:blank:]]*$") &&
    zero=$(scan_apache_directives "$pattern[0]+[[:blank:]]*$"); then
    evidence="- LimitRequestBody 양수 선언: ${positive}건
- LimitRequestBody 0 선언: ${zero}건"
elif ! apache_inspection_executable >/dev/null; then
    evidence="- Apache 설정 조회 도구: 명령 없음"
fi
case "${CIIP_APACHE_DOWNLOAD_LIMIT:-}" in
    LIMITED|DISABLED|UNLIMITED) evidence+=$'\n'"- 다운로드에 대한 담당자 입력: $CIIP_APACHE_DOWNLOAD_LIMIT" ;;
esac
if (( $# )); then
    evidence+=$'\n'"- 담당자가 입력한 업로드 제한값: $#건"
    for limit in "$@"; do
        if [[ "$limit" =~ ^[0-9]{1,20}$ ]]; then
            evidence+=$'\n'"- 업로드 제한 담당자 입력(바이트): $limit"
        fi
    done
fi
evidence+=$'\n- 확인 범위: 경로별 적용 여부 및 다운로드 제한 미확인'

save_dual_result "$ITEM_ID" "$ITEM_NAME" 수동진단 MANUAL "$summary" "$evidence" "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
