#!/bin/bash
# Extract version evidence using the selected product's documented read-only command.

diagnose_web_patch_evidence() {
    local product="$1" home="$2" command="$3" option="$4"
    local output line tail candidate evidence=""
    local -a launcher=()
    if command -v timeout >/dev/null 2>&1; then
        launcher=(timeout -k 1 8)
    elif command -v gtimeout >/dev/null 2>&1; then
        launcher=(gtimeout -k 1 8)
    fi
    local summary="대상 제품의 설치 경로를 지정하고 버전 조회 명령이 실행 가능한지 확인하세요."
    local product_pattern="$product"
    if [[ "$product" == WebtoB ]]; then product_pattern="[Ww][Ee][Bb][Tt][Oo][Bb]"; fi
    local version_pattern="^[[:blank:]]*([Vv]ersion:[[:blank:]]*)?${product_pattern}([[:blank:]]+[Vv]ersion:?)?[[:blank:]]+([0-9]+(\.[0-9]+)*)([[:blank:]]|$)"
    local patch_pattern='(^|[[:blank:]])([Ff]ix[[:blank:]]*#[[:blank:]]*[0-9]+|B[0-9]+|SP[[:blank:]]*[0-9]+)($|[[:blank:]])'
    local webtob_label="^[[:blank:]]*(\\|[[:blank:]]*)?([Vv]ersion=|${product_pattern}[[:blank:]]+[Vv]ersion:)[[:blank:]]*"
    local jeus_build_pattern='^[[:blank:]]*(\([0-9]+(\.[0-9]+){3}-b[0-9]+\))([[:blank:]]|\.?$)'

    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/$command" ]] &&
        output="$(LC_ALL=C ${launcher[@]+"${launcher[@]}"} "${home%/}/bin/$command" "$option" </dev/null 2>/dev/null)"; then
        while IFS= read -r line; do
            if [[ "$product" == WebtoB && "$line" =~ $webtob_label ]]; then
                line="${line#"${BASH_REMATCH[0]}"}"
            fi
            if [[ "$line" =~ $version_pattern ]]; then
                candidate="${BASH_REMATCH[3]}"
                tail="${line#"${BASH_REMATCH[0]}"}"
                if [[ "$product" == JEUS && "$tail" =~ $jeus_build_pattern ]]; then
                    candidate+=" ${BASH_REMATCH[1]}"
                    tail="${tail#"${BASH_REMATCH[0]}"}"
                fi
                while [[ "$tail" =~ $patch_pattern ]]; do
                    candidate+=" ${BASH_REMATCH[2]}"
                    tail="${tail#*"${BASH_REMATCH[2]}"}"
                done
                if [[ -n "$evidence" && "$evidence" != "$candidate" ]]; then
                    evidence=""
                    summary="서로 다른 설치 버전이 출력됐습니다. 실행 중인 서비스가 사용하는 설치 경로와 버전을 확인하세요."
                    break
                fi
                evidence="$candidate"
            fi
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 버전과 실행 중인 서비스의 버전이 일치하는지 확인한 뒤 벤더 보안 권고 및 정기 패치 관리 이력과 대조하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "$command $option" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
