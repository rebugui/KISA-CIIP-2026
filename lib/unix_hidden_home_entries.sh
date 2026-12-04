#!/bin/bash

audit_unix_hidden_home_entries() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell physical output seen duplicate
    local searched=0 files=0 directories=0 links=0 errors=0
    local seen_homes=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정 홈의 숨김 항목을 모두 확인할 수 없습니다."
    command_executed="로컬 로그인 계정 홈에서 find -xdev로 숨김 항목 집계"

    if [[ -r "$passwd_file" ]]; then
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]{1,10}$ ]]; then
                errors=$((errors + 1))
                continue
            fi
            case "$platform:$user:$((10#$uid))" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            if (( 10#$uid != 0 && 10#$uid < uid_min )); then
                continue
            fi
            if [[ "$home" != /* ]] ||
               ! physical=$(cd -P "$home" 2>/dev/null && pwd -P && printf "."); then
                errors=$((errors + 1))
                continue
            fi
            physical=${physical%$'\n.'}
            if [[ -z "${physical//\//}" ]]; then
                errors=$((errors + 1))
                continue
            fi
            duplicate=false
            for seen in ${seen_homes[@]+"${seen_homes[@]}"}; do
                if [[ "$seen" == "$physical" ]]; then
                    duplicate=true
                    break
                fi
            done
            [[ "$duplicate" == true ]] && continue
            seen_homes+=("$physical")
            searched=$((searched + 1))

            if ! output=$(set -o pipefail
                find "$physical/." -xdev -name '.*' ! -name . \( -type f -o -type d -o -type l \) \
                    -exec /bin/sh -c '
                        for entry do
                            if [ -L "$entry" ]; then printf "l\n"
                            elif [ -d "$entry" ]; then printf "d\n"
                            elif [ -f "$entry" ]; then printf "f\n"
                            else exit 1
                            fi
                        done
                    ' sh {} + 2>/dev/null |
                    awk '
                        $0 == "f" { files++ }
                        $0 == "d" { directories++ }
                        $0 == "l" { links++ }
                        END { printf "%d:%d:%d", files, directories, links }
                    '
            ); then
                errors=$((errors + 1))
            fi
            if [[ "$output" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                files=$((files + 10#${BASH_REMATCH[1]}))
                directories=$((directories + 10#${BASH_REMATCH[2]}))
                links=$((links + 10#${BASH_REMATCH[3]}))
            else
                errors=$((errors + 1))
            fi
        done < "$passwd_file"
    else
        errors=$((errors + 1))
    fi

    command_result="검색한 로그인 계정 홈 ${searched}개, 숨김 파일 ${files}개, 디렉터리 ${directories}개, 링크 ${links}개, 확인 불가 또는 검색 오류 ${errors}건"
    if (( searched > 0 && files + directories + links == 0 && errors == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="검색한 로컬 홈에서 숨김 파일·디렉터리·링크를 찾지 못했습니다."
    elif (( files + directories + links > 0 )); then
        inspection_summary="발견한 숨김 항목을 기관의 승인 목록 및 설치 내역과 대조하세요."
    fi
}
