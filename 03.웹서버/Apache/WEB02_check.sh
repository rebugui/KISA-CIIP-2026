#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-02
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 취약한 비밀번호 사용 제한
# @Description : 관리자 계정의 취약한 비밀번호 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start


ITEM_ID="WEB-02"
ITEM_NAME="취약한 비밀번호 사용 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 계정의 비밀번호가 복잡 도 기준에 맞게 적용되어 있는지 점검하여, 비인가자에 의한 비밀번호 유추 공격 및 관리자 권한 탈취 등을 방지하기 위함"
GUIDELINE_THREAT="관리자 계정의 비밀번호를 취약하게 설정하여 사용하는 경우, 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 비밀번호가 암호화되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우"
GUIDELINE_CRITERIA_BAD="관리자 비밀번호가 암호화되어 있지 않거나, 유추하기 쉬운 비밀번호로 설정된 경우"
GUIDELINE_REMEDIATION="복잡 도 기준에 맞는 추측하기 어려운 비밀번호 설정"

show_diagnosis_start "$ITEM_ID" "$ITEM_NAME"
check_disk_space

evidence="- 관리자 인증 경로: 확인 불가 (담당자 확인 필요)
- 비밀번호 저장 방식 및 정책: 확인 불가 (인증 경로별 확인 필요)"
summary="가이드의 제품 예시만으로 적용 제외를 확정할 수 없습니다. 관리자 인증 경로와 비밀번호 저장 방식·정책을 확인하세요. 파일 인증, OS 계정, 외부 인증을 구분하고 비밀번호 원문은 보고서에 기록하지 마세요. 자동 수집 증적이 없어 수동 확인이 필요합니다."
save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" "" \
    "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
    "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
show_diagnosis_complete "$ITEM_ID" "MANUAL"
