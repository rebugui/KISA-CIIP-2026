#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-03
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 비밀번호 파일 권한 관리
# @Description : 비밀번호 파일에 대해 적절한 접근 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start

ITEM_ID="WEB-03"
ITEM_NAME="비밀번호 파일 권한 관리"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 파일의 접근 권한을 적절하게 설정하여 비인가자가 비밀번호 파일에 무단 접근 및 유출 등을 방지하기 위함"
GUIDELINE_THREAT="비밀번호 파일의 권한을 적절하게 설정하지 않은 경우, 비인가자에게 비밀번호 정보가 노출될 수 있고 웹 서버에 접속하는 등의 침해 사고가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 파일에 권한이 600 이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 파일에 권한이 600 초과로 설정된 경우"
GUIDELINE_REMEDIATION="비밀번호 파일 권한 600 이하로 설정"

show_diagnosis_start "$ITEM_ID" "$ITEM_NAME"
check_disk_space

source "$SCRIPT_DIR/lib/nginx.sh" || exit 1
result=MANUAL
summary="활성 기본 인증과 비밀번호 파일 경로, 소유자 및 권한을 확인하세요."
nginx_collect password || :
if (( !ng_complete )); then summary="Nginx 설정을 자동 수집하지 못했습니다. $summary"; fi
evidence="$ng_details"
checked=0
failed=0
while IFS=$'\t' read -r kind path; do
    [[ "$kind" == file ]] || continue
    if [[ ! -f "$path" || -L "$path" || ! -r "$path" ]] ||
        ! mode="$(read_web_log_mode "$path" 2>/dev/null)" ||
        ! owner="$(read_web_log_owner "$path" 2>/dev/null)"; then
        evidence+=$'\n'"- $path: 파일 또는 권한 확인 불가"
        failed=1
        continue
    fi
    evidence+=$'\n'"- $path: UID $owner, 권한 $mode"
    checked=$((checked+1))
    if (( 8#$mode & 07177 )); then
        result=VULNERABLE
        summary="활성 인증 파일에 0600 범위를 초과한 권한이 있습니다."
    fi
done <<< "$ng_records"
if [[ "$result" != VULNERABLE && "$ng_result" == GOOD ]] && (( checked && !failed )); then
    result=GOOD
    summary="활성 인증 파일의 권한이 모두 0600 이하입니다."
elif (( ng_complete && !ng_count )); then
    evidence+=$'\n- 활성 기본 인증 파일: 없음'
fi
nginx_status
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
    "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
show_diagnosis_complete "$ITEM_ID" "$result"
