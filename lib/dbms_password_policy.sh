#!/bin/bash
# Validate a read-only account-policy aggregate from the target database.

diagnose_dbms_password_policy() {
    local snapshot="$1" inventory="$2" policy="$3" stats total limited unlimited unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB에서 ${inventory}을 읽기 전용으로 실행하고 전체 조회 결과를 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if stats="$(awk -F ':' -v item="${ITEM_ID//-/}" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == item {
                if (NF != 7 || $3 != "COUNT" || $7 != "END" || seen++) invalid=1
                for (i=4; i<=6; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                }
                total=$4+0; limited=$5+0; unlimited=$6+0
            }
            END {
                if (invalid || seen != 1 || !total || limited+unlimited > total) exit 1
                printf "%.0f %.0f %.0f %.0f\n", total, limited, unlimited, total-limited-unlimited
            }
        ' < "$snapshot")"; then
            read -r total limited unlimited unknown <<< "$stats"
            evidence="대상 ${total}개, ${policy} ${limited}개, 기준 미충족 ${unlimited}개, 확인 필요 ${unknown}개"
            if (( unlimited )); then
                result="VULNERABLE"
                status="취약"
                summary="${policy} 정책 기준을 충족하지 않는 대상 계정을 확인했습니다."
            elif (( unknown )); then
                summary="일부 계정의 ${policy} 정책을 확인할 수 없습니다."
            else
                result="GOOD"
                status="양호"
                summary="조회한 모든 대상 계정에 ${policy} 정책이 적용됩니다."
            fi
        else
            summary="조회 결과의 행 수와 ${policy} 집계를 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only password policy inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
