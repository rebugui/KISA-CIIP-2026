#!/bin/bash

audit_unix_log_permissions() {
    local path totals files=0 violations=0 links=0 pending=0 traversal_ok=false
    local ls_flags=-ldL owner_flag=-user platform
    local roots=() find_options=(-H)
    platform=$(uname -s)
    case "$platform" in
        AIX) ls_flags=-eldL ;;
        Linux) owner_flag=-uid ;;
        HP-UX)
            if ! find -H . -prune >/dev/null 2>&1; then
                find_options=()
            fi
            ;;
    esac

    for path in "$@"; do
        [[ -e "$path" || -L "$path" ]] || continue
        # Resolve a directory operand without following symlinks within it.
        if [[ -z "${find_options[0]:-}" && -L "$path" && -d "$path" ]]; then
            path="$path/."
        fi
        roots+=("$path")
    done
    command_executed="find ${find_options[*]} ${roots[*]} (파일 소유자 UID와 0644 허용 비트 확인), ls $ls_flags (확장 권한 표시 확인)"
    if [[ "$platform" == Linux ]]; then
        command_executed+=", stat -L (심볼릭 링크가 가리키는 일반 파일의 UID 및 모드 확인)"
    fi

    if [[ -n "${roots[0]:-}" ]]; then
        # Test each forbidden bit individually for native find implementations.
        # Fixed output tokens keep newlines in filenames out of the counts.
        if totals=$(set -o pipefail
            find "${find_options[@]}" "${roots[@]}" \( -type f -exec "$BASH" -c '
                flags=$1
                shift
                for entry do
                    printf "file\n"
                    if listing=$(LC_ALL=C ls "$flags" "$entry"); then
                        read -r mode _ <<< "$listing"
                        case "$mode" in
                            -????????? | -?????????- | -?????????.) ;;
                            *) printf "pending\n" ;;
                        esac
                    else
                        printf "pending\n"
                    fi
                done
            ' ciip-log "$ls_flags" {} + \
                \( ! "$owner_flag" 0 -o -perm -4000 -o -perm -2000 -o -perm -1000 \
                   -o -perm -0100 -o -perm -0020 -o -perm -0010 \
                   -o -perm -0002 -o -perm -0001 \) -exec printf 'violation%.0s\n' {} + \) \
                -o -type l -exec "$BASH" -c '
                    platform=$1
                    shift
                    for entry do
                        printf "link\n"
                        [[ "$platform" == Linux ]] || continue
                        metadata=$(LC_ALL=C stat -Lc "%u:%f" -- "$entry" 2>/dev/null) || continue
                        [[ "$metadata" =~ ^([0-9]+):([[:xdigit:]]{4})$ ]] || continue
                        owner=${BASH_REMATCH[1]}
                        mode=$((16#${BASH_REMATCH[2]}))
                        # Only inspect the linked inode if it is a regular file.
                        if (( (mode & 0170000) == 0100000 )) &&
                           { [[ "$owner" != 0 ]] || (( mode & (07777 & ~0644) )); }; then
                            printf "violation\n"
                        fi
                    done
                ' ciip-log-link "$platform" {} + 2>/dev/null |
            awk '{ n[$1]++ } END { print n["file"]+0, n["violation"]+0, n["link"]+0, n["pending"]+0 }'
        ); then
            traversal_ok=true
        fi
        if ! read -r files violations links pending <<< "$totals" ||
           [[ ! "$files $violations $links $pending" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+$ ]]; then
            files=0 violations=0 links=0 pending=0 traversal_ok=false
        fi
    fi

    command_result="일반 로그 파일 ${files}개, 소유자 또는 권한 위반 ${violations}개, 별도 확인할 심볼릭 링크 ${links}개"
    command_result+=$'\n'"별도 확인할 확장 권한 또는 조회 실패 ${pending}개"
    if [[ "$traversal_ok" == false ]]; then
        command_result+=$'\n'"로그 경로 조회 실패 또는 일부 경로 미확인"
    fi

    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root 소유가 아니거나 0644 허용 범위를 벗어난 로그 파일이 있습니다."
    elif [[ "$traversal_ok" == false ]] || (( files == 0 || links > 0 || pending > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="미확인 로그 경로, 별도 로그 저장 위치 또는 확장 권한을 검토하세요."
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 표준 경로의 로그 파일은 root 소유이며 권한이 0644 범위에 있습니다."
    fi
}
