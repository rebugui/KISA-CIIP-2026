#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-03
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 비밀번호 파일 권한 관리
# @Description : 비밀번호 파일에 대해 적절한 접근 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-03"
ITEM_NAME="비밀번호 파일 권한 관리"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 파일의 접근 권한을 적절하게 설정하여 비인가자가 비밀번호 파일에 무단 접근 및 유출 등을 방지하기 위함"
GUIDELINE_THREAT="비밀번호 파일의 권한을 적절하게 설정하지 않은 경우, 비인가자에게 비밀번호 정보가 노출될 수 있고 웹 서버에 접속하는 등의 침해 사고가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 파일에 권한이 600 이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 파일에 권한이 600 초과로 설정된 경우"
GUIDELINE_REMEDIATION="비밀번호 파일 권한 600 이하로 설정"

apache_collect passwords
result=MANUAL evidence="$ap_details"
summary="실제 인증 설정에서 쓰는 비밀번호 파일의 소유자와 접근 권한을 확인하세요."
(( ap_complete )) || summary="Apache 설정의 일부 또는 전체를 자동 수집하지 못했습니다. $summary"
checked=0 exceeded=0 failed=0
while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if [[ ! -f "$path" ]] || ! state="$(apache_path_state "$path")"; then
        failed=$((failed+1))
        evidence+=$'\n'"- 비밀번호 파일 $path: 확인 불가 (파일 없음 또는 권한 조회 실패)"
        continue
    fi
    if [[ -L "$path" ]]; then
        failed=$((failed+1))
        evidence+=$'\n'"- 비밀번호 파일 $path: 링크이므로 원본 파일의 권한 확인 필요"
        continue
    fi
    read -r owner mode <<< "$state"
    checked=$((checked+1))
    evidence+=$'\n'"- 비밀번호 파일 $path: 소유자 UID $owner, 권한 $mode"
    if (( (8#$mode & 07177) != 0 )); then exceeded=$((exceeded+1)); fi
done <<< "$(apache_paths password)"
if (( exceeded )); then
    result=VULNERABLE
    summary="인증에 쓰는 비밀번호 파일에 600을 넘는 권한이 있습니다."
elif (( checked && ! failed && ap_complete )); then
    result=GOOD
    summary="확인한 비밀번호 파일의 권한이 모두 600 이하입니다."
elif (( failed )); then
    summary="일부 비밀번호 파일의 권한을 자동 수집하지 못했습니다. 소유자와 접근 권한을 확인하세요."
elif (( ap_complete )); then
    summary="Apache 설정에 비밀번호 파일 지정이 없습니다. 다른 방식의 관리자 인증에 쓰는 파일이 있는지 확인하세요."
fi
apache_save
