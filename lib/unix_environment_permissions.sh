#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"

inspect_unix_environment_file() {
    local file="$1" expected_owner="$2" metadata owner mode
    [[ -e "$file" || -L "$file" ]] || return 0
    if [[ ! -f "$file" ]] ||
        ! metadata="$(read_unix_file_metadata "$file")" ||
        [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        unknown=$((unknown + 1))
        evidence+="$file: 메타데이터 조회 불가"$'\n'
        return
    fi
    mode="${BASH_REMATCH[1]}" owner="${BASH_REMATCH[2]}"
    checked=$((checked + 1))
    if (( (10#$owner != 0 && 10#$owner != 10#$expected_owner) || (8#$mode & 0022) != 0 )); then
        violations=$((violations + 1))
        evidence+="$file: 권한 $mode, UID $owner (허용 UID 0 또는 $expected_owner)"$'\n'
    elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
        unknown=$((unknown + 1))
        evidence+="$file: 확장 권한 또는 조회 상태 추가 확인 필요"$'\n'
    fi
}

audit_unix_environment_permissions() {
    local account_file="$1"
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 계정의 홈 환경 설정을 모두 확인할 수 없습니다."
    local env_files=(.bashrc .profile .bash_profile .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout .cshrc .login .logout .tcshrc .kshrc .env .exrc .netrc)
    local uid home name file evidence="" ls_flags
    local checked=0 violations=0 unknown=0
    ls_flags="$(unix_access_ls_flags)"
    command_executed="시스템 및 로컬 계정 홈 환경 파일의 대상 UID·쓰기 권한 및 ls $ls_flags 확장 권한 표시 조회"
    for file in "$@"; do
        inspect_unix_environment_file "$file" 0
    done
    if [[ -r "$account_file" ]]; then
        while IFS=: read -r _ _ uid _ _ home _; do
            if [[ ! "$uid" =~ ^[0-9]+$ || "$home" != /* ]]; then
                unknown=$((unknown + 1))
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
        done <"$account_file"
    else
        unknown=$((unknown + 1))
    fi
    command_result="환경 파일 ${checked}건, 기준 미충족 ${violations}건, 확인 불가 ${unknown}건"
    if [[ -n "$evidence" ]]; then
        command_result+=$'\n'"${evidence%$'\n'}"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="환경 파일에 허용되지 않은 소유자 또는 그룹·기타 사용자 쓰기 권한이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 시스템 및 로컬 홈의 환경 파일 소유자와 쓰기 권한이 기준을 충족합니다."
    fi
}
