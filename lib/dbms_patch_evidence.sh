#!/bin/bash
# Read installed version evidence from a product's local version command.

diagnose_dbms_patch_evidence() {
    local product="$1" home="$2" command="$3" pattern="$4"
    local output line evidence="" running_snapshot="${5:-}" running_build=""
    local -a launcher=()
    if command -v timeout >/dev/null 2>&1; then
        launcher=(timeout -k 1 8)
    elif command -v gtimeout >/dev/null 2>&1; then
        launcher=(gtimeout -k 1 8)
    fi
    local summary="${product} 설치 경로와 버전 조회 명령의 실행 가능 여부를 확인하세요."

    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/$command" ]] &&
        output="$(LC_ALL=C ${launcher[@]+"${launcher[@]}"} "${home%/}/bin/$command" -v </dev/null 2>/dev/null)"; then
        while IFS= read -r line; do
            if [[ "$line" =~ $pattern ]]; then
                if [[ -n "$evidence" && "$evidence" != "${BASH_REMATCH[1]}" ]]; then
                    evidence=""
                    summary="${product} 버전 명령에 서로 다른 설치 빌드가 표시됩니다. 설치 경로와 실행 빌드를 확인하세요."
                    break
                fi
                evidence="${BASH_REMATCH[1]}"
            fi
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 빌드가 실제 실행 중인 ${product} 버전과 일치하는지 확인하고 해당 빌드를 벤더 보안 권고와 대조하세요."
        fi
    fi

    local source="$command -v"
    if [[ -n "$running_snapshot" ]]; then
        local running_pattern='^[0-9]+([.][0-9]+)+$' installed_build="$evidence"
        if [[ "$product" == Tibero ]]; then
            running_pattern='^[0-9]+$'
            installed_build=""
            if [[ "$evidence" =~ [[:blank:]][Bb]uild[[:blank:]]+([0-9]+)$ ]]; then
                installed_build="${BASH_REMATCH[1]}"
            fi
        fi
        source+=" 및 실행 인스턴스의 버전 조회 증적"
        if [[ -f "$running_snapshot" && -r "$running_snapshot" ]] &&
            running_build="$(LC_ALL=C awk -F ':' -v pattern="$running_pattern" -v bom=$'\xef\xbb\xbf' '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
                /^(\[?ERR-|TB[RS]-)/ { invalid=1 }
                /^CIIP:D25(:|$)/ {
                    if (NF != 5 || $3 != "RUNNING" || $4 !~ pattern || $5 != "END") invalid=1
                    count++
                    version=$4
                }
                END { if (invalid || count != 1) exit 1; print version }
            ' < "$running_snapshot")"; then
            if [[ -z "$installed_build" ]]; then
                summary="설치 빌드 번호를 확인할 수 없어 실행 빌드와 대조할 수 없습니다. 대상 설치에서 빌드 번호를 확인하세요."
            elif [[ "$installed_build" == "$running_build" ]]; then
                summary="설치 빌드와 실행 빌드가 일치합니다. 벤더 보안 권고와 패치 적용 이력을 대조하세요."
            else
                summary="설치 빌드와 실행 빌드가 서로 다릅니다. 증적 대상과 실행 인스턴스의 설치 경로를 확인하세요."
            fi
            evidence="설치 빌드 ${evidence:-확인 불가}"$'\n'"실행 빌드 $running_build"
        else
            summary="동일 대상에서 실행 빌드 증적을 다시 수집하고 조회 결과를 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "$source" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
