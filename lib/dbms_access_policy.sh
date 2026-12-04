#!/bin/bash
# Inspect a selected, approved copy of the active DB listener configuration.

diagnose_dbms_access_policy() {
    local product="$1"
    shift
    local result="MANUAL" status="수동진단" count evidence="" scan
    local summary="실행 중인 설정 사본과 리스너 주소 체계를 확인하세요."
    if [[ $# -ge 1 && $# -le 2 && "${CIIP_D10_ACTIVE_CONFIG:-0}" == 1 ]] &&
        scan="$(python3 "${LIB_DIR}/dbms_access_policy.py" "$product" "${CIIP_D10_ADDRESS_FAMILY:-}" "$@" 2>/dev/null)"; then
        read -r result count <<< "$scan"
        evidence="확인한 IP 규칙 ${count}개"
        case "$result" in
            GOOD)
                status="양호"
                summary="제공된 설정에서 지정 주소 범위에 대한 접속 제한을 확인했습니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="제공된 설정에서 지정 주소로만 접속을 제한하는 규칙이 적용되지 않습니다."
                ;;
            MANUAL)
                summary="설정 사본 또는 외부 목록으로 지정 주소만 허용되는지 확인할 수 없습니다."
                ;;
        esac
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only database access policy inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
