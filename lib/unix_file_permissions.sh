#!/bin/bash

unix_access_ls_flags() {
    if [[ "$(uname -s)" == AIX ]]; then
        printf '%s\n' -eldnL
    else
        printf '%s\n' -ldnL
    fi
}

unix_file_has_standard_access() {
    local file="$1" ls_flags="$2" listing permissions
    listing="$(LC_ALL=C ls "$ls_flags" "$file" 2>/dev/null)" || return 1
    read -r permissions _ <<< "$listing"
    [[ "$permissions" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.-]?$ ]]
}

read_unix_file_metadata() {
    local file="$1" metadata mask uid links rest index flags=0
    if command -v perl >/dev/null 2>&1; then
        perl -e '
            my @info = stat($ARGV[0]);
            exit 1 unless @info && -f _;
            printf "%04o:%u\n", $info[2] & 07777, $info[4];
        ' "$file" 2>/dev/null
        return
    fi

    [[ -f "$file" ]] && metadata=$(LC_ALL=C ls -ldnL "$file" 2>/dev/null) || return 1
    read -r mask links uid rest <<< "$metadata"
    [[ "$mask" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-] && "$uid" =~ ^[0-9]+$ ]] || return 1
    for ((index=1; index<=9; index++)); do
        case "${mask:index:1}" in
            r|w|x|s|t) flags=$((flags | (1 << (9 - index)))) ;;
        esac
    done
    [[ "${mask:3:1}" == [sS] ]] && flags=$((flags | 04000))
    [[ "${mask:6:1}" == [sS] ]] && flags=$((flags | 02000))
    [[ "${mask:9:1}" == [tT] ]] && flags=$((flags | 01000))
    printf '%04o:%s\n' "$flags" "$uid"
}

audit_unix_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}" metadata mode uid
    local owner_allowed=false
    diagnosis_result="MANUAL"
    status="수동진단"
    command_executed="perl stat 또는 ls로 파일 UID·권한 및 확장 권한 표시 조회"
    if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        inspection_summary="파일 소유자와 권한을 확인할 수 없습니다."
        command_result="$file: 메타데이터 조회 불가"
        return
    fi

    mode="${BASH_REMATCH[1]}" uid="${BASH_REMATCH[2]}"
    command_result="$file: 권한 $mode, UID $uid"
    if [[ "$uid" == 0 ]] ||
       { [[ "$allow_service_owners" == true ]] &&
         [[ "$uid" == "$(id -u bin 2>/dev/null)" || "$uid" == "$(id -u sys 2>/dev/null)" ]]; }; then
        owner_allowed=true
    fi
    if [[ "$owner_allowed" == false ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="파일 소유자 또는 권한이 기준을 충족하지 않습니다."
    elif unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="파일 소유자와 권한이 기준을 충족합니다."
    else
        inspection_summary="파일의 확장 권한 또는 메타데이터 조회 상태를 확인하세요."
        command_result+=" / 확장 권한 또는 조회 상태 추가 확인 필요"
    fi
}

audit_unix_config_files() {
    local allowed="$1" allow_service_owners="$2"
    shift 2
    local file evidence="" checked=0 violations=0 unknown=0
    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" "$allowed" "$allow_service_owners"
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) violations=$((violations + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="$command_result"$'\n'
    done

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="서비스 사용 여부와 실제 설정 경로의 소유자 및 권한을 확인하세요."
    command_executed="perl stat 또는 ls로 서비스 설정의 UID·권한 및 확장 권한 표시 조회"
    command_result="${evidence%$'\n'}"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="소유자 또는 권한 기준을 충족하지 않는 설정 파일이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 설정 파일이 소유자와 권한 기준을 충족합니다."
    fi
}
