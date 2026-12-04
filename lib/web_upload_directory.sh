#!/bin/bash
# Inspect an operator-confirmed upload directory and the active document root.

diagnose_web_upload_directory() {
    local upload="$1" document_root="$2" mode
    local result="MANUAL" status="수동진단" evidence=""
    local summary="적용 중인 업로드 경로와 웹 문서 루트의 절대 경로를 지정하세요."

    if [[ "$upload" == /* && "$document_root" == /* ]] &&
        upload="$(cd -- "$upload" 2>/dev/null && pwd -P)" &&
        document_root="$(cd -- "$document_root" 2>/dev/null && pwd -P)"; then
        if [[ "$upload" == "$document_root" ||
              "$upload" == "${document_root%/}/"* ||
              "$document_root" == "${upload%/}/"* ]]; then
            result="VULNERABLE"
            status="취약"
            evidence="업로드 경로와 문서 루트가 겹침"
            summary="업로드 디렉터리가 웹 문서 루트와 분리되어 있지 않습니다."
        elif mode="$(stat -c '%a' "$upload" 2>/dev/null || stat -f '%OLp' "$upload" 2>/dev/null)" &&
            [[ "$mode" =~ ^[0-7]{1,4}$ ]]; then
            evidence="문서 루트와 분리됨, 업로드 디렉터리 모드 ${mode}"
            if (( (8#$mode & 0007) != 0 )); then
                result="VULNERABLE"
                status="취약"
                summary="별도 업로드 디렉터리에 기타 사용자 접근 권한이 있습니다."
            else
                summary="경로 분리와 기타 사용자 권한 제거를 확인했습니다. 웹 경로 매핑과 ACL 및 그룹 접근 권한을 확인하세요."
            fi
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "local upload directory and document root inspection" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
        "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
