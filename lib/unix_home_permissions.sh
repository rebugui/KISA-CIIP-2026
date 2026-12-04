#!/bin/bash

audit_unix_home_permissions() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell listing permissions owner checked=0 violations=0 unknown=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="누락된 홈, 그룹 쓰기 권한 또는 확장 ACL의 실제 접근 권한을 확인해야 합니다."
    command_executed="로컬 passwd 계정의 홈 디렉터리를 ls -ldnL로 조회"

    if [[ -r "$passwd_file" ]]; then
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]{1,10}$ ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            case "$platform:$user:$((10#$uid))" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            if (( 10#$uid != 0 && 10#$uid < uid_min )); then
                continue
            fi
            if [[ "$home" != /* || ! -d "$home" ]] ||
               ! listing=$(LC_ALL=C ls -ldnL "$home" 2>/dev/null); then
                unknown=$((unknown + 1))
                continue
            fi
            read -r permissions _ owner _ <<< "$listing"
            if [[ ! "$permissions" =~ ^d[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][+@.]?$ ||
                  ! "$owner" =~ ^[0-9]{1,10}$ ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            checked=$((checked + 1))
            if (( 10#$owner != 10#$uid )) || [[ "${permissions:8:1}" == w ]]; then
                violations=$((violations + 1))
            elif [[ "${permissions:5:1}" == w || "$permissions" == *+ ]]; then
                unknown=$((unknown + 1))
            fi
        done < "$passwd_file"
    else
        unknown=$((unknown + 1))
    fi

    command_result="확인한 로그인 계정 홈 ${checked}건, 기준 미충족 ${violations}건, 추가 확인 필요 ${unknown}건"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="해당 계정 소유가 아니거나 기타 사용자 쓰기가 허용된 홈 디렉터리가 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 로컬 로그인 계정 홈의 소유권과 쓰기 권한이 기준을 충족합니다."
    fi
}

audit_unix_home_existence() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell probe checked=0 missing=0 unknown=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정의 홈 디렉터리를 모두 확인할 수 없습니다."
    command_executed="로컬 passwd 계정의 홈 디렉터리 존재 여부 확인"

    if [[ -r "$passwd_file" ]]; then
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]{1,10}$ ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            case "$platform:$user:$((10#$uid))" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            if (( 10#$uid != 0 && 10#$uid < uid_min )); then
                continue
            fi
            if [[ "$home" != /* ]]; then
                missing=$((missing + 1))
            elif [[ -d "$home" ]]; then
                checked=$((checked + 1))
            elif [[ -e "$home" ]]; then
                missing=$((missing + 1))
            elif probe=$(perl -MErrno=ENOENT,ENOTDIR -e '
                if (stat($ARGV[0])) { print -d _ ? "directory" : "missing"; }
                elsif ($! == ENOENT || $! == ENOTDIR) { print "missing"; }
            ' "$home" 2>/dev/null); then
                case "$probe" in
                    directory) checked=$((checked + 1)) ;;
                    missing) missing=$((missing + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
        done < "$passwd_file"
    else
        unknown=$((unknown + 1))
    fi

    command_result="로그인 계정 홈 존재 ${checked}건, 유효한 디렉터리 없음 ${missing}건, 확인 불가 ${unknown}건"
    if (( missing > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="유효한 홈 디렉터리가 없는 로컬 로그인 계정이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="대상 로컬 로그인 계정의 홈 디렉터리가 모두 존재합니다."
    fi
}
