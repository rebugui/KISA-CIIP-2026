#!/bin/bash
# Scan regular files and directories without descending into excluded filesystems.

audit_linux_orphan_ownership() {
    local path device matches total=0 errors=0
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="파일 시스템 검색이 완료되지 않았습니다."
    command_executed="findmnt and find <filesystem> -xdev ( -nouser -o -nogroup )"

    collect_linux_local_scan_roots || errors=$((errors + 1))

    for path in "${roots[@]}"; do
        if ! device="$(stat -Lc '%d' -- "$path" 2>/dev/null)"; then
            errors=$((errors + 1))
            continue
        fi
        # find evaluates mountpoint entries even when -xdev prevents descent.
        if ! matches="$(find "$path" -xdev \( -nouser -o -nogroup \) -printf '%D\n' 2>/dev/null |
                         awk -v device="$device" '"d" $0 == "d" device { count++ } END { print count+0 }')"; then
            errors=$((errors + 1))
        fi
        if [[ "$matches" =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]]; then
            total=$((total + 10#${BASH_REMATCH[1]}))
        else
            errors=$((errors + 1))
        fi
    done
    command_result="검색 시작 경로 ${#roots[@]}개 / 소유자 또는 그룹이 없는 항목 ${total}건 / 검색 오류 ${errors}건"
    if (( total > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="검색 범위에서 소유자 또는 그룹이 없는 파일 시스템 항목이 발견됐습니다."
    elif (( errors == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="검색한 파일 시스템에서 소유자나 그룹이 없는 항목을 발견하지 못했습니다."
    fi
}

audit_unix_orphan_ownership() {
    local exec_end="$1" count=""
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 파일 시스템 검색이 완료되지 않았습니다."
    command_executed="find / $* -prune -o ( -type f -o -type d ) ( -nouser -o -nogroup )"
    command_result="소유자 또는 그룹 미등록 항목 수를 확인할 수 없습니다."
    local total scan_complete=true

    # Count records without exposing paths or treating newlines in a name as separators.
    # A failed per-entry -exec predicate must not lose a match found by -nouser/-nogroup.
    if [[ ! -x /usr/bin/printf || ! -x /bin/sh ]] || ! count="$(find / "$@" -prune -o \( -type f -o -type d \) \
        \( -nouser -o -nogroup \) \
        \( -exec /usr/bin/printf 'orphan%.0s\n' {} "$exec_end" \
           -o -exec /bin/sh -c 'printf "orphan\n"' \; \) 2>/dev/null |
        awk '/^orphan$/ { count++ } END { print count+0 }')"; then
        scan_complete=false
    fi
    if [[ "$count" =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]]; then
        total="${BASH_REMATCH[1]}"
        command_result="로컬 파일·디렉터리의 소유자 또는 그룹 미등록 ${total}건 / 검색 완료 ${scan_complete}"
        if (( 10#$total > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="검색 범위에서 소유자 또는 그룹이 없는 파일이나 디렉터리를 발견했습니다."
        elif [[ "$scan_complete" == true ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="검색한 로컬 파일 시스템에서 소유자나 그룹이 없는 파일 또는 디렉터리를 발견하지 못했습니다."
        fi
    fi
}
