#!/bin/bash
# Gate OS-only evidence before examining this machine's processes or permissions.
catalog_require_server_host() {
    local host="$1" required="$2"
    case "$host" in
        localhost|127.0.0.1|::1|'[::1]') return 0 ;;
    esac
    if [[ -n "$host" && ( "$host" == "$(command_exec hostname 2>/dev/null)" ||
                            "$host" == "$(command_exec hostname -f 2>/dev/null)" ) ]]; then
        return 0
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" 수동진단 MANUAL \
        "대상 DB 서버에서 $required 자료를 확인하세요." \
        "- DB 연결 대상: $host"$'\n'"- 대상 서버 운영체제 증적: 확인 불가 (로컬 서버 여부 미확인)" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
    exit 0
}
