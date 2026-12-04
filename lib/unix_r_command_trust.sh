#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"

audit_unix_r_command_trust() {
    local account_file="$1" trust_file="$2"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 홈의 r 서비스 신뢰 파일을 모두 확인할 수 없습니다."
    command_result=""
    command_executed="hosts.equiv와 로컬 계정 홈의 .rhosts 소유권, 모드, 확장 권한 표시, 와일드카드 조회"
    local files=("$trust_file") expected_owners=(0)
    local uid home file metadata owner mode rules index ls_flags
    ls_flags="$(unix_access_ls_flags)"
    local service_state="${CIIP_R_COMMAND_SERVICE_STATE:-UNKNOWN}"
    local checked=0 violations=0 unknown=0
    case "$service_state" in
        ACTIVE|INACTIVE) ;;
        *) service_state="UNKNOWN" ;;
    esac

    if [[ -r "$account_file" ]]; then
        while IFS=: read -r _ _ uid _ _ home _; do
            if [[ ! "$uid" =~ ^[0-9]+$ || "$home" != /* ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            if [[ -d "$home" && ! -x "$home" ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            files+=("$home/.rhosts")
            expected_owners+=("$uid")
        done <"$account_file"
        for index in "${!files[@]}"; do
            file="${files[index]}"
            [[ -e "$file" || -L "$file" ]] || continue
            if [[ -L "$file" || ! -f "$file" ]] ||
               ! metadata="$(read_unix_file_metadata "$file")" ||
               [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            mode="${BASH_REMATCH[1]}" owner="${BASH_REMATCH[2]}" uid="${expected_owners[index]}"
            if ! rules="$(awk '/^[[:space:]]*#/ { next }
                $1 ~ /^\+|\+$/ || $2 ~ /^\+|\+$/ { wildcards++ }
                END { print wildcards+0 }' "$file" 2>/dev/null)"; then
                unknown=$((unknown + 1))
                continue
            fi
            checked=$((checked + 1))
            if (( (10#$owner != 0 && 10#$owner != 10#$uid) || (8#$mode & ~0600) != 0 || rules > 0 )); then
                violations=$((violations + 1))
            elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
                unknown=$((unknown + 1))
            fi
        done
        command_result="서비스 상태 입력 ${service_state}, 신뢰 파일 ${checked}건, 기준 미충족 ${violations}건, 확인 불가 ${unknown}건"
        if [[ "$service_state" == INACTIVE ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="rlogin, rsh, rexec 서비스가 사용되지 않는 것으로 확인했습니다."
        elif (( violations > 0 )) && [[ "$service_state" == ACTIVE ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="r 서비스가 사용 중이고 신뢰 파일의 소유권·권한 또는 와일드카드 기준을 위반했습니다."
        elif (( violations > 0 )); then
            inspection_summary="신뢰 파일의 소유권·권한 또는 전체 허용 규칙에 문제가 있습니다. r 서비스에서 해당 파일을 사용하는지 확인하세요."
        elif (( unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 기본 경로의 r 서비스 신뢰 파일이 없거나 소유권·권한·전체 허용 규칙 기준을 충족합니다."
        fi
    fi
}
