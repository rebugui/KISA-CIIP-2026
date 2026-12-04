#!/bin/bash
# Count world-writable entries without using filenames as shell code or output.

audit_unix_world_writable() {
    local exec_end="$1" counts complete=true
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="지정한 범위의 전체 사용자 쓰기 가능 항목을 모두 확인할 수 없습니다."
    command_executed="find / $* -prune으로 원격 경로를 제외한 전체 사용자 쓰기 비트 집계"
    command_result=""

    [[ -x "$BASH" ]] || return 0
    # A failed per-entry -exec predicate needs its own evidence marker.
    counts="$(find / "$@" -prune -o -perm -0002 \( -type f -o -type d \) \
        \( -exec "$BASH" -c '
            for entry do
                if [[ -L "$entry" ]]; then
                    printf "unknown\n"
                elif [[ -f "$entry" ]]; then
                    printf "file\n"
                elif [[ -d "$entry" ]]; then
                    if [[ -k "$entry" ]]; then
                        printf "sticky\n"
                    else
                        printf "directory\n"
                    fi
                else
                    printf "unknown\n"
                fi
            done
        ' ciip-writable {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^file$/ { files++ }
            /^directory$/ { directories++ }
            /^sticky$/ { sticky++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d", files, directories, sticky, unknown }
        ')" || complete=false
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local files="${BASH_REMATCH[1]}" directories="${BASH_REMATCH[2]}"
        local sticky="${BASH_REMATCH[3]}" unknown="${BASH_REMATCH[4]}"
        command_result="전체 사용자 쓰기 가능 파일 ${files}개, 쓰기 가능 디렉터리 ${directories}개, sticky 디렉터리 ${sticky}개, 확인 필요 ${unknown}개, 검색 완료 ${complete}"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            if (( files == 0 && directories == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="검색 범위에서 전체 사용자 쓰기 가능 일반 파일 및 sticky 비트 없는 쓰기 가능 디렉터리가 없습니다."
            else
                inspection_summary="전체 사용자 쓰기가 허용된 파일과 디렉터리의 설정 사유를 승인 내역과 대조하세요."
            fi
        fi
    fi
}
