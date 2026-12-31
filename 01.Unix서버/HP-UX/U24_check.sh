#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-24
# @Category    : Unix Server
# @Platform    : HP-UX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

inspect_unix_environment_file() {
    local file="$1" expected_owner="$2" metadata owner mode owner_value expected_value
    [[ -e "$file" || -L "$file" ]] || return 0
    if [[ ! -f "$file" ]] ||
        ! metadata="$(read_unix_file_metadata "$file")" ||
        [[ ! "$metadata" =~ ^([0-7]{4}):(-?[0-9]+)$ ]]; then
        unknown=$((unknown + 1))
        evidence+="- $file: 메타데이터 조회 불가"$'\n'
        return
    fi
    mode="${BASH_REMATCH[1]}" owner="${BASH_REMATCH[2]}"
    unix_uid_number owner_value "$owner"
    unix_uid_number expected_value "$expected_owner"
    checked=$((checked + 1))
    [[ "$file" != */.dtprofile ]] || desktop_checked=$((desktop_checked + 1))
    if (( (owner_value != 0 && owner_value != expected_value) || (8#$mode & 0022) != 0 )); then
        violations=$((violations + 1))
        evidence+="- $file: 권한 $mode, UID $owner (허용 UID 0 또는 $expected_owner)"$'\n'
    elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
        unknown=$((unknown + 1))
        evidence+="- $file: 확장 권한 또는 조회 상태 추가 확인 필요"$'\n'
    fi
}

audit_unix_environment_permissions() {
    local account_file="$1"
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 계정의 홈 환경 설정을 모두 확인할 수 없습니다."
    local env_files=(.bashrc .profile .dtprofile .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout .cshrc .login .logout .tcshrc .kshrc .env .exrc .netrc)
    local account uid home name file evidence="" ls_flags
    local checked=0 desktop_checked=0 violations=0 unknown=0
    ls_flags="$(unix_access_ls_flags)"
    # An unexpanded glob cannot distinguish an empty directory from denied listing.
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        unknown=$((unknown + 1))
        evidence+="- /etc/profile.d: 디렉터리 열람 불가 또는 디렉터리가 아님"$'\n'
    fi
    for file in "$@"; do
        inspect_unix_environment_file "$file" 0
    done
    if [[ -r "$account_file" ]]; then
        while IFS=: read -r account _ uid _ _ home _ || [[ -n "$account$uid$home" ]]; do
            if [[ ! "$uid" =~ ^-?[0-9]+$ || "$home" != /* ]]; then
                unknown=$((unknown + 1))
                evidence+="- $account: UID(${uid:-없음}) 또는 홈 경로(${home:-없음}) 형식 확인 불가"$'\n'
                continue
            fi
            if unix_path_blocked "$home"; then
                unknown=$((unknown + 1))
                evidence+="- $home: 접근 거부로 조회 불가"$'\n'
                continue
            fi
            [[ -d "$home" ]] || continue
            if [[ ! -x "$home" ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            for name in "${env_files[@]}"; do
                inspect_unix_environment_file "$home/$name" "$uid"
            done
        done < <(ciip_account_list passwd "$account_file" homes)
    else
        unknown=$((unknown + 1))
        evidence+="- $account_file: 확인 불가 (읽기 권한 없음)"$'\n'
    fi
    printf -v command_result -- '- 환경 파일: %s건\n- 기준 미충족: %s건\n- 확인 불가: %s건' "$checked" "$violations" "$unknown"
    if [[ -n "$evidence" ]]; then
        command_result+=$'\n'"${evidence%$'\n'}"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="환경 파일에 허용되지 않은 소유자 또는 그룹·기타 사용자 쓰기 권한이 있습니다."
    elif (( checked > desktop_checked && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 시스템 및 로컬 홈의 환경 파일 소유자와 쓰기 권한이 기준을 충족합니다."
    fi
}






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

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_environment_permissions /etc/passwd /etc/profile /etc/environment \
        /etc/bashrc /etc/bash.bashrc /etc/csh.login /etc/csh.cshrc /etc/profile.d/*.sh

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
