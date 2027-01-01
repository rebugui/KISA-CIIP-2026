#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-03 | 비밀번호 파일 권한 관리

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1

ITEM_ID="WEB-03"
ITEM_NAME="비밀번호 파일 권한 관리"
GUIDELINE_PURPOSE="비밀번호 파일의 접근 권한을 적절하게 설정하여 비인가자가 비밀번호 파일에 무단 접근 및 유출 등을 방지하기 위함"
GUIDELINE_THREAT="비밀번호 파일의 권한을 적절하게 설정하지 않은 경우, 비인가자에게 비밀번호 정보가 노출될 수 있고 웹 서버에 접속하는 등의 침해 사고가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 파일에 권한이 600 이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 파일에 권한이 600 초과로 설정된 경우"
GUIDELINE_REMEDIATION="비밀번호 파일 권한 600 이하로 설정"

diagnose() {
    local security_dir="${CIIP_JEUS_SECURITY_DIR:-}"
    local filename mode path
    local result status summary
    local unsafe=0 incomplete=0 evidence=""
    command_none "보안 디렉터리 미지정 또는 조회할 일반 파일 없음"

    if [[ "$security_dir" != /* || ! -d "$security_dir" ]]; then
        evidence="- 보안 디렉터리: 확인 불가 (유효한 절대 경로 미지정)$jeus_hidden_note"
        result="MANUAL"
        status="수동진단"
        summary="CIIP_JEUS_SECURITY_DIR에 점검 대상 JEUS 도메인의 SYSTEM_DOMAIN 디렉터리 절대 경로를 지정해야 합니다."
    else
        for filename in accounts.xml policies.xml; do
            path="${security_dir}/${filename}"
            if [[ -L "$path" || ! -f "$path" ]] ||
                ! mode="$(command_exec stat -c '%a' "$path" 2>/dev/null || command_exec stat -f '%OLp' "$path" 2>/dev/null)" ||
                [[ ! "$mode" =~ ^[0-7]{1,4}$ ]]; then
                incomplete=1
                evidence+="- ${filename}: 권한 확인 불가"$'\n'
                continue
            fi

            evidence+="- ${filename}: ${mode}"$'\n'
            # Accept only a subset of owner read/write bits, including mode 000.
            if (( (8#$mode & 07177) != 0 )); then
                unsafe=1
            fi
        done

        if (( unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="점검 범위의 계정 또는 정책 파일에 허용 범위를 넘는 권한이 있습니다."
        elif (( incomplete )); then
            result="MANUAL"
            status="수동진단"
            summary="계정 또는 정책 파일 권한을 모두 확인할 수 없습니다. 실제 설정 경로와 권한을 확인하세요."
        else
            result="GOOD"
            status="양호"
            summary="지정한 도메인의 계정 및 정책 파일 권한이 소유자 읽기·쓰기 범위 이내입니다."
        fi
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        if [[ "$security_dir" == /* ]]; then web_notes wn_paths "$security_dir/accounts.xml" "$security_dir/policies.xml"
        elif [[ -n "$security_dir" ]]; then evidence+=$'\n- 참고 accounts.xml, policies.xml: 확인 불가 (보안 디렉터리가 절대 경로가 아님)'
        else evidence+=$'\n- 참고 accounts.xml, policies.xml: 확인 불가 (보안 디렉터리 미지정)'; fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
