#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-24
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 별도의 업로드 경로 사용 및 권한 설정
# @Description : 업로드 디렉터리 분리 및 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1

diagnose_web_upload_directory() {
    local upload="$1" document_root="$2" mode upload_name root_name reason=""
    local result="MANUAL" status="수동진단" evidence=""
    local summary="적용 중인 업로드 경로와 웹 문서 루트의 절대 경로를 지정하세요."

    if [[ "$upload" != /* || "$document_root" != /* ]]; then
        reason="두 경로의 절대 경로 지정 필요"
    elif ! upload="$(web_log_directory "$upload")"; then
        reason="업로드 경로 조회 실패"
    elif ! document_root="$(web_log_directory "$document_root")"; then
        reason="문서 루트 조회 실패"
    else
        ciip_display_name upload_name "$upload"
        ciip_display_name root_name "$document_root"
        if [[ "$upload" == "$document_root" ||
              "$upload" == "${document_root%/}/"* ||
              "$document_root" == "${upload%/}/"* ]]; then
            result="VULNERABLE"
            status="취약"
            evidence="- 업로드 경로와 문서 루트: 겹침"
            summary="업로드 디렉터리가 웹 문서 루트와 분리되어 있지 않습니다."
        elif mode="$(command_exec stat -c '%a' "$upload" 2>/dev/null || command_exec stat -f '%OLp' "$upload" 2>/dev/null)" &&
            [[ "$mode" =~ ^[0-7]{1,4}$ ]]; then
            evidence="- 업로드 경로와 문서 루트: 분리
- 업로드 디렉터리 권한: $mode"
            if (( (8#$mode & 0007) != 0 )); then
                result="VULNERABLE"
                status="취약"
                summary="별도 업로드 디렉터리에 기타 사용자 접근 권한이 있습니다."
            else
                summary="경로 분리와 기타 사용자 권한 제거를 확인했습니다. 웹 경로 매핑과 ACL 및 그룹 접근 권한을 확인하세요."
            fi
        else
            evidence="- 업로드 경로와 문서 루트: 분리
- 업로드 디렉터리 권한: 확인 불가 (권한 조회 실패)"
        fi
        evidence+=$'\n'"- 업로드 경로: $upload_name
- 문서 루트: $root_name"
    fi
    if [[ -n "${reason:-}" ]]; then
        ciip_display_name upload_name "${1:-미지정}"
        ciip_display_name root_name "${2:-미지정}"
        evidence="- 업로드 경로와 문서 루트: 확인 불가 ($reason)
- 입력한 업로드 경로: $upload_name
- 입력한 문서 루트: $root_name"
    fi

    if ciip_reference_begin; then
        evidence+="$( (source "$SCRIPT_DIR/lib/tomcat.sh" && tc_config_notes upload) 2>/dev/null || printf '\n- 참고 업로드 경로: 확인 불가')"
        ciip_reference_end
    else
        evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
    fi
    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_upload Tomcat "$upload"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
        "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-24"
ITEM_NAME="별도의 업로드 경로 사용 및 권한 설정"
SEVERITY="중"
GUIDELINE_PURPOSE="웹 서버 루트 디렉터리 내 업로드 경로가 아닌 별도의 디렉터리에서 파일을 업로드할 수 있도록하여 루트 디렉터리 내 악의적인 파일 업로드 및 실행을 방지하기 위함"
GUIDELINE_THREAT="웹 서버 내 별도의 파일 업로드 경로 사용 및 적절한 권한 설정을 하지 않을 경우, 악의적인 목적을 가진 파일을 업로드하여 시스템 침투, 중요 정보 유출 및 변조 등의 침해 사고의 가능성이 있음"
GUIDELINE_CRITERIA_GOOD="별도의 업로드 경로를 사용하고 일반 사용자의 접근 권한이 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="별도의 업로드 경로를 사용하지 않거나, 일반 사용자의 접근 권한이 부여된 경우"
GUIDELINE_REMEDIATION="기본 경로가 아닌 별도의 업로드 경로를 지정하고, 해당 경로에 대한 일반 사용자의 접근 권한을 제한하도록 설정"

diagnose_web_upload_directory "${CIIP_TOMCAT_UPLOAD_DIR:-}" "${CIIP_TOMCAT_DOCUMENT_ROOT:-}"
