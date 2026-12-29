#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-32
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 중
# @Title       : 홈 디렉토리로 지정한 디렉토리의 존재 관리
# @Description : /etc/passwd에 설정된 홈 디렉토리가 실제로 존재하는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-32"
ITEM_NAME="홈 디렉토리로 지정한 디렉토리의 존재 관리"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="/home 디렉토리 이외의 사용자의 홈 디렉토리 존재 여부를 점검하여 비인가자가 시스템 명령어의 무단 사용을 방지하기 위함"
GUIDELINE_THREAT="/etc/passwd 파일에 설정된 홈 디렉토리가 존재하지 않는 경우, 해당 계정으로 로그인 시 홈 디렉토리가 루트 디렉토리(/)로 할당되어 접근이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="홈 디렉토리가 존재하지 않는 계정이 발견되지 않는 경우"
GUIDELINE_CRITERIA_BAD="홈 디렉토리가 존재하지 않는 계정이 발견된 경우"
GUIDELINE_REMEDIATION="홈 디렉토리가 존재하지 않는 계정에 홈 디렉토리 설정 또는 계정 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 로그인 계정의 홈 디렉터리를 모두 확인할 수 없습니다."
    local command_result="- 로그인 계정 홈: 확인 불가 (/etc/passwd 읽기 불가)" command_executed=""
    local uid_min uid home shell checked=0 missing=0 unknown=0
    uid_min="$(command_exec awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"
    local account display issues="" unknown_list=""
    if [[ -e /etc/login.defs && ! -r /etc/login.defs ]]; then
        unknown=$((unknown + 1))
        unknown_list+=$'\n  - /etc/login.defs (읽기 불가)'
    fi

    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r account _ uid _ _ home shell || [[ -n "$uid$home$shell" ]]; do
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            ciip_display_name display "$account ($home)"
            if [[ ! "$uid" =~ ^[0-9]+$ ]]; then
                unknown=$((unknown + 1))
                unknown_list+=$'\n'"  - $display (UID 확인 불가)"
                continue
            fi
            if (( 10#$uid != 0 && 10#$uid < 10#$uid_min )); then
                case "${shell##*/}" in
                    ''|sh|bash|rbash|dash|ash|ksh|zsh|csh|tcsh|fish) ;;
                    *) continue ;;
                esac
            fi
            if [[ "$home" != /* ]]; then
                missing=$((missing + 1))
                issues+=$'\n'"  - $display (절대 경로 아님)"
            elif [[ -d "$home" ]]; then
                checked=$((checked + 1))
            elif [[ -e "$home" ]] || { (( EUID == 0 )) &&
                    [[ "$(command_exec LC_ALL=C stat -L -- "$home" 2>&1 >/dev/null)" =~ (No\ such\ file|Not\ a\ directory) ]]; }; then
                missing=$((missing + 1))
                issues+=$'\n'"  - $display"
            else
                unknown=$((unknown + 1))
                unknown_list+=$'\n'"  - $display (홈 존재 확인 불가)"
            fi
        done < <(ciip_account_list passwd /etc/passwd homes)
        command_result="- 로그인 계정 홈 존재: ${checked}건"$'\n'"- 유효한 디렉터리 없음: ${missing}건$issues"
        command_result+=$'\n'"- 확인 불가: ${unknown}건$unknown_list"
        if (( missing > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="유효한 홈 디렉터리가 없는 로컬 로그인 계정이 있습니다."
        elif (( checked > 0 && unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="대상 로컬 로그인 계정에 지정된 홈 디렉터리가 모두 존재합니다."
        fi
    fi

    ciip_account_gate --homes /etc/passwd passwd
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
