#!/bin/bash

linux_startup_link_parent_metadata() {
    local link target resolved path parent
    local -A directories=([/]=1)
    for link in "$@"; do
        if ! IFS= read -r -d '' target < <(readlink -z -- "$link") ||
           ! IFS= read -r -d '' resolved < <(realpath -ez -- "$link"); then
            printf 'unresolved-link-parent\n'
            continue
        fi
        [[ "$target" == /* ]] || target="${link%/*}/$target"
        # Inspect both the written route and the resolved route without opening the unit.
        for path in "$target" "$resolved"; do
            parent="${path%/*}"
            while [[ -n "$parent" && ! "${directories[$parent]+present}" ]]; do
                directories["$parent"]=1
                parent="${parent%/*}"
            done
        done
    done
    LC_ALL=C stat -Lc '%u:%a:%F:%t:%T:linked-parent' -- "${!directories[@]}" ||
        printf 'unresolved-link-parent\n'
}

audit_linux_startup_permissions() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="시작 파일을 모두 조회할 수 없습니다."
    command_result=""
    local counts path scan_ok=true library="${BASH_SOURCE[0]}"
    command_executed="SysV 및 systemd 시작 파일·디렉터리, 링크 대상 및 상위 경로의 소유자와 권한 검사"
    local paths=()
    for path in /etc/init.d /etc/rc.d /etc/rc[0-6S].d \
        /etc/systemd/system /etc/systemd/system.control /etc/systemd/system.attached \
        /run/systemd/system /run/systemd/system.control /run/systemd/system.attached /run/systemd/transient \
        /run/systemd/generator.early /run/systemd/generator /run/systemd/generator.late \
        /usr/local/lib/systemd/system /usr/lib/systemd/system; do
        [[ -d "$path" ]] && paths+=("$path")
    done

    if [[ -d /lib/systemd/system && ! /lib/systemd/system -ef /usr/lib/systemd/system ]]; then
        paths+=(/lib/systemd/system)
    fi

    if (( ${#paths[@]} )); then
        counts="$(find -H "${paths[@]}" \( -type l -xtype d -printf 'unscanned-directory\n' \) -o \
            \( \( -type f -o -type l -o -type d \) \
            -exec env LC_ALL=C stat -Lc '%u:%a:%F:%t:%T' -- {} + \
            \( ! -type l -o ! -xtype f -o -exec "$BASH" -c \
                'source "$1"; shift; linux_startup_link_parent_metadata "$@"' bash "$library" {} + \) \) 2>/dev/null |
            awk -F: '
                NF == 5 && $3 == "character special file" && $4 == "1" && $5 == "3" { next }
                NF == 6 && ($6 != "linked-parent" || $3 != "directory") { invalid++; next }
                (NF != 5 && NF != 6) || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-7]+$/ ||
                    $3 !~ /^(directory|regular( empty)? file)$/ { invalid++; next }
                {
                    if ($3 == "directory") directories++
                    else checked++
                    if ($1 != 0) violations++
                    else if ($6 == "linked-parent" && $2 ~ /^[1357][0-7][0-7][2367]$/) parent_review++
                    else if ($2 ~ /[2367]$/) violations++
                    else if ($2 ~ /[2367][0-7]$/) group_writable++
                }
                END { printf "%d:%d:%d:%d:%d:%d", checked, violations, invalid, group_writable, directories, parent_review }
            ')" || scan_ok=false
        if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            local checked="${BASH_REMATCH[1]}" violations="${BASH_REMATCH[2]}" invalid="${BASH_REMATCH[3]}"
            local group_writable="${BASH_REMATCH[4]}" directories="${BASH_REMATCH[5]}" parent_review="${BASH_REMATCH[6]}"
            command_result="시작 파일·링크 대상 ${checked}건, 디렉터리 ${directories}건, 기준 미충족 ${violations}건, 형식 오류 ${invalid}건, 그룹 쓰기 ${group_writable}건, 링크 상위 sticky 경로 검토 ${parent_review}건, 검색 완료 ${scan_ok}"
            if (( violations > 0 )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="root 소유가 아니거나 기타 사용자 쓰기가 허용된 시작 파일 또는 상위 경로가 있습니다."
            elif [[ "$scan_ok" == true ]] && (( checked > 0 && invalid == 0 && group_writable == 0 && parent_review == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="확인한 SysV 및 systemd 시작 파일 및 디렉터리의 소유자와 그룹 및 기타 사용자 쓰기 권한이 기준을 충족합니다."
            elif (( group_writable > 0 )); then
                inspection_summary="쓰기 권한을 가진 그룹의 구성원과 관리 권한을 확인하세요."
            elif (( parent_review > 0 )); then
                inspection_summary="sticky 비트가 있는 링크 상위 경로에서 파일을 바꿀 수 있는 계정을 확인하세요."
            fi
        fi
    fi
}
