#!/bin/bash

diagnose_dbms_audit_policy() {
    local snapshot="$1" state storage policy
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실행 중인 DB에서 audit_policy_inventory.sql을 조회하고 기관 감사 정책 적용 증적을 확인하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if state="$(awk -F ':' -v bom=$'\xef\xbb\xbf' '
            NR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D26" {
                if (NF != 5 || $5 != "END" || $3 in seen) invalid=1
                if ($3 == "STORAGE" && $4 ~ /^(ENABLED|DISABLED|UNKNOWN)$/) storage=$4
                else if ($3 == "POLICY" && $4 ~ /^(MATCH|GAP|UNKNOWN)$/) policy=$4
                else invalid=1
                seen[$3]=1
            }
            END {
                if (invalid || storage == "") exit 1
                print storage, (policy == "" ? "UNKNOWN" : policy)
            }
        ' < "$snapshot")"; then
            read -r storage policy <<< "$state"
            evidence="감사 저장 상태 ${storage}, 기관 정책 적용 확인 ${policy}"
            if [[ "$storage" == DISABLED || "$policy" == GAP ]]; then
                result="VULNERABLE"
                status="취약"
                summary="감사 기록 저장이 비활성화되어 있거나 기관 정책이 충족되지 않았습니다."
            elif [[ "$storage" == ENABLED && "$policy" == MATCH ]]; then
                result="GOOD"
                status="양호"
                summary="감사 저장이 활성화되어 있고 기록 대상과 보관 정책의 적용을 확인했습니다."
            else
                summary="감사 대상, 실제 기록 생성, 저장 위치와 보관 기간을 기관 정책과 대조하세요."
            fi
        else
            summary="감사 상태 조회의 성공 여부와 증적 행의 형식을 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "active audit settings and institutional policy evidence" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
