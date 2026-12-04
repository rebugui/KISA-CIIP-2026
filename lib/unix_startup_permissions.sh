#!/bin/bash
# Inspect startup scripts and their directories without running startup code.

audit_unix_startup_permissions() {
    local exec_end="$1"
    shift
    local path counts complete=true ls_flags=-ldnL
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="시스템 시작 스크립트의 소유자와 쓰기 권한을 모두 확인할 수 없습니다."
    [[ "$(uname -s)" == AIX ]] && ls_flags=-eldnL
    command_executed="시작 경로 find -xdev 및 대상의 ls $ls_flags"
    command_result=""

    for path in "$@"; do
        if [[ -d "$path" ]]; then
            roots+=("${path%/}/.")
        elif [[ -f "$path" ]]; then
            roots+=("$path")
        elif [[ -L "$path" || -e "$path" ]]; then
            complete=false
        fi
    done
    (( ${#roots[@]} > 0 )) && [[ -x "$BASH" ]] || return 0

    counts="$(find "${roots[@]}" -xdev \( -type f -o -type d -o -type l \) \
        \( -exec "$BASH" -c '
            ls_flags=$1
            shift
            for entry do
                if ! metadata="$(LC_ALL=C ls "$ls_flags" "$entry" 2>/dev/null)"; then
                    printf "unknown\n"
                    continue
                fi
                read -r mode _ uid _ <<< "$metadata"
                if [[ "$ls_flags" == -eldnL && "${mode:10}" == "-" ]]; then
                    mode=${mode:0:10}
                fi
                if [[ ! "$mode" =~ ^[-d][rwxstST-]{9}[^[:space:]]*$ || ! "$uid" =~ ^[0-9]+$ ]]; then
                    printf "unknown\n"
                    continue
                fi
                if [[ "$mode" == -* ]]; then
                    printf "file\n"
                fi
                if [[ "$uid" != 0 || "${mode:8:1}" == w ]]; then
                    printf "violation\n"
                elif [[ "${mode:5:1}" == w || "${#mode}" -gt 10 || ( -L "$entry" && -d "$entry" ) ]]; then
                    printf "unknown\n"
                fi
            done
        ' ciip-startup "$ls_flags" {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^file$/ { files++ }
            /^violation$/ { violations++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d", files, violations, unknown }
        ')" || complete=false
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local files="${BASH_REMATCH[1]}" violations="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}"
        command_result="시작 파일 ${files}개, 기준 미충족 ${violations}개, 확인 필요 ${unknown}개, 검색 완료 ${complete}"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="시작 경로에 root 소유가 아니거나 기타 사용자가 쓸 수 있는 파일 또는 디렉터리가 있습니다."
        elif [[ "$complete" == true ]] && (( files > 0 && unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 시작 파일과 디렉터리의 소유권 및 쓰기 권한이 기준을 충족합니다."
        fi
    fi
}
