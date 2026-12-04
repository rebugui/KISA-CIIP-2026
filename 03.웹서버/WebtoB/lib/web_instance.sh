#!/bin/bash
# Separate rechecks of co-hosted middleware instances. A named instance can
# combine single and batch records; unidentified targets have no predecessor.
web_instance_scope() {
    local instance="${CIIP_WEB_INSTANCE:-}"
    CIIP_REPORT_INSTANCE=""
    if [[ -z "$instance" ]]; then
        CIIP_HISTORY_UNSCOPED=1
        return 0
    fi
    if [[ ! "$instance" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$ ]]; then
        printf '%s\n' 'CIIP_WEB_INSTANCE에는 대상 도메인·인스턴스를 식별하는 영문, 숫자, 점, 밑줄, 하이픈을 사용하세요.' >&2
        return 1
    fi
    CIIP_HISTORY_UNSCOPED=0
    CIIP_REPORT_INSTANCE="$instance"
    RESULT_DIR_BASE="results/instances/$instance"
}

# Count readable inputs without printing paths or configuration contents.
web_readable_input_count() {
    local file count=0
    for file in "$@"; do
        [[ -f "$file" && ! -L "$file" && -r "$file" ]] || continue
        count=$((count+1))
    done
    printf '%d\n' "$count"
}
