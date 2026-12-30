#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-24
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : 사용자, 시스템 환경 변수 파일 소유자 및 권한 설정
# @Description : .bashrc, .profile 등 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-24"
ITEM_NAME="사용자, 시스템 환경 변수 파일 소유자 및 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자의 환경 변수 조작으로 인한 보안 위험이 존재함"
GUIDELINE_THREAT="홈 디렉터리 내의 사용자 파일 및 사용자별 시스템 시작 파일 등과 같은 환경 변수 파일의 접근 권한 설정이 적절하지 않을 경우, 비인가자가 환경 변수 파일을 변조하여 정상 사용 중인 사용자의 서비스가 제한될 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="홈 디렉터리 환경 변수 파일 소유자가 root 또는 해당 계정으로 지정되어 있고, 홈 디렉터리 환경 변수 파일에 root 계정과 소유자만 쓰기 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="홈 디렉터리 환경변수 파일 소유자가 root 또는 해당 계정으로 지정되지 않거나, 홈 디렉터리 환경변수 파일에 root 계정과 소유자 외에 쓰기 권한이 부여된 경우"
GUIDELINE_REMEDIATION="환경 변수 파일의 일반 사용자 쓰기 권한 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
inspect_environment_file() {
    local file="$1" expected_owner="$2" metadata owner mode
    [[ -e "$file" || -L "$file" ]] || return 0
    ciip_display_name display "$file"
    if [[ ! -f "$file" ]] ||
        ! metadata="$(command_exec stat -Lc '%u:%a' -- "$file" 2>/dev/null)" ||
        [[ ! "$metadata" =~ ^([0-9]+):([0-7]{1,4})$ ]]; then
        unknown=$((unknown + 1))
        unknown_list+=$'\n'"  - $display (유형·소유자·권한 확인 불가)"
        return
    fi
    owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}"
    checked=$((checked + 1))
    if [[ "$file" == /etc/* ]] && (( 10#$owner == 0 && (8#$mode & 0022) == 0020 )) &&
        [[ "$(command_exec stat -Lc '%g' -- "$file" 2>/dev/null)" == 0 ]]; then
        unknown=$((unknown + 1))
        unknown_list+=$'\n'"  - $display (root 그룹 쓰기, $mode)"
    elif (( (10#$owner != 0 && 10#$owner != 10#$expected_owner) || (8#$mode & 0022) != 0 )); then
        violations=$((violations + 1))
        violation_list+=$'\n'"  - $display (UID $owner, 권한 $mode, 허용 UID 0 또는 $expected_owner)"
    fi
}

# A failed -d lookup can mean that a parent directory is not searchable.
linux_home_lookup_blocked() {
    local directory=$1
    while [[ "$directory" != / && ! -d "$directory" ]]; do
        [[ ! -L "$directory" ]] || return 0
        directory=${directory%/*}
        directory=${directory:-/}
    done
    [[ ! -x "$directory" ]]
}

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 계정의 홈 환경 설정을 모두 확인할 수 없습니다."
    local command_result="" command_executed=""
    command_none "확인할 환경 파일이 없고 계정 목록을 읽을 수 없음"
    local env_files=(.bashrc .profile .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout .cshrc .login .logout .tcshrc .kshrc .env .exrc .netrc)
    local account uid home name file
    local checked=0 violations=0 unknown=0
    local display violation_list="" unknown_list=""
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        unknown=$((unknown + 1))
        unknown_list+=$'\n  - /etc/profile.d (목록 확인 불가)'
    fi
    for file in /etc/profile /etc/environment /etc/bashrc /etc/bash.bashrc /etc/csh.login /etc/csh.cshrc /etc/profile.d/*.sh; do
        inspect_environment_file "$file" 0
    done
    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r account _ uid _ _ home _ || [[ -n "$account$uid$home" ]]; do
            if [[ ! "$uid" =~ ^[0-9]+$ || "$home" != /* ]]; then
                unknown=$((unknown + 1))
                ciip_display_name display "$account ($home)"
                unknown_list+=$'\n'"  - $display (계정 정보 확인 필요)"
                continue
            fi
            if linux_home_lookup_blocked "$home"; then
                unknown=$((unknown + 1))
                ciip_display_name display "$account ($home)"
                unknown_list+=$'\n'"  - $display (홈 접근 불가)"
                continue
            fi
            [[ -d "$home" ]] || continue
            for name in "${env_files[@]}"; do
                inspect_environment_file "$home/$name" "$uid"
            done
        done < <(ciip_account_list passwd /etc/passwd homes)
    else
        unknown=$((unknown + 1))
        unknown_list+=$'\n  - /etc/passwd (읽기 불가)'
    fi
    command_result="- 조회한 환경 파일: ${checked}건"$'\n'"- 기준 미충족: ${violations}건$violation_list"
    command_result+=$'\n'"- 확인 불가: ${unknown}건$unknown_list"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="환경 파일에 허용되지 않은 소유자 또는 그룹·기타 사용자 쓰기 권한이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 시스템 및 로컬 홈의 환경 파일 소유자와 쓰기 권한이 기준을 충족합니다."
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
