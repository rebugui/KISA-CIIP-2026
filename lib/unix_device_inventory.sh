#!/bin/bash
# Inspect device entries without parsing or exposing their names.

audit_unix_device_inventory() {
    local directory="$1" exec_end="$2" counts complete=true
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/dev 파일 시스템을 모두 확인할 수 없습니다."
    command_executed="find ${directory} -xdev로 장치 노드, 일반 파일, 일반 파일 링크 및 끊어진 링크 집계"
    command_result=""

    [[ -d "$directory" && -x "$BASH" ]] || return 0
    counts="$(find "$directory" -xdev \( -type b -o -type c -o -type f -o -type l \) \
        \( -exec "$BASH" -c '
            for entry do
                if [[ -b "$entry" || -c "$entry" ]]; then
                    printf "device\n"
                elif [[ -L "$entry" && ! -e "$entry" ]]; then
                    printf "broken\n"
                elif [[ -L "$entry" && -f "$entry" ]]; then
                    printf "filelink\n"
                elif [[ ! -L "$entry" && -f "$entry" ]]; then
                    printf "file\n"
                fi
            done
        ' ciip-device {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) </dev/null 2>/dev/null |
        awk '
            /^device$/ { devices++ }
            /^file$/ { files++ }
            /^filelink$/ { filelinks++ }
            /^broken$/ { broken++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d:%d", devices, files, filelinks, broken, unknown }
        ')" || complete=false
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local devices="${BASH_REMATCH[1]}" files="${BASH_REMATCH[2]}" filelinks="${BASH_REMATCH[3]}"
        local broken="${BASH_REMATCH[4]}" unknown="${BASH_REMATCH[5]}"
        command_result="/dev 장치 노드 ${devices}개, 일반 파일 ${files}개, 일반 파일 링크 ${filelinks}개, 끊어진 링크 ${broken}개, 확인 필요 ${unknown}개, 검색 완료 ${complete}"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            if (( devices > 0 && files == 0 && filelinks == 0 && broken == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="/dev에서 일반 파일, 일반 파일 링크 또는 끊어진 링크를 발견하지 못했습니다."
            elif (( files > 0 || filelinks > 0 || broken > 0 )); then
                inspection_summary="/dev의 일반 파일, 일반 파일 링크 및 끊어진 링크를 장치 설정과 운영 승인 내역에 대조하세요."
            fi
        fi
    fi
}
