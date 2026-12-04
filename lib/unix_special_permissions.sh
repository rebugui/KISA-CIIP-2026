#!/bin/bash
# Inventory special mode bits without executing files or logging filenames.

audit_unix_special_permissions() {
    local exec_end="$1" counts complete=true
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 일반 파일의 특수 권한을 모두 확인할 수 없습니다."
    command_executed="find / $* -prune으로 원격 경로를 제외한 SUID·SGID·sticky 파일 집계"
    command_result=""

    [[ -x "$BASH" ]] || return 0
    # A failed per-entry -exec predicate needs its own evidence marker.
    counts="$(find / "$@" -prune -o -type f \
        \( -perm -4000 -o -perm -2000 -o -perm -1000 \) \
        \( -exec "$BASH" -c '
            for entry do
                if [[ -L "$entry" || ! -f "$entry" ]] ||
                    [[ ! -u "$entry" && ! -g "$entry" && ! -k "$entry" ]]; then
                    printf "unknown\n"
                    continue
                fi
                if [[ -u "$entry" ]]; then printf "suid\n"; fi
                if [[ -g "$entry" ]]; then printf "sgid\n"; fi
                if [[ -k "$entry" ]]; then printf "sticky\n"; fi
            done
        ' ciip-special {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^suid$/ { suid++ }
            /^sgid$/ { sgid++ }
            /^sticky$/ { sticky++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d", suid, sgid, sticky, unknown }
        ')" || complete=false
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local suid="${BASH_REMATCH[1]}" sgid="${BASH_REMATCH[2]}"
        local sticky="${BASH_REMATCH[3]}" unknown="${BASH_REMATCH[4]}"
        command_result="일반 파일 SUID ${suid}건, SGID ${sgid}건, sticky ${sticky}건, 확인 필요 ${unknown}건, 검색 완료 ${complete}"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            if (( suid + sgid + sticky == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="검색 범위의 일반 파일에 특수 권한 비트가 없습니다."
            else
                inspection_summary="특수 권한 비트가 설정된 파일의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
            fi
        fi
    fi
}
