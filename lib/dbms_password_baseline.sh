#!/bin/bash

diagnose_dbms_password_baseline() {
    local snapshot="$1" max_days="$2" functions="$3" counts total failed unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="비밀번호 최대 사용 일수, 검증된 복잡도 함수 목록, 전체 SQL 조회 결과를 지정하세요."

    if [[ "$max_days" =~ ^[1-9][0-9]{0,5}$ && -f "$snapshot" && -r "$snapshot" &&
          -f "$functions" && -r "$functions" ]]; then
        if counts="$(awk -F ':' -v max_days="$max_days" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                if ($0 !~ /^[[:alnum:]_$#.]+$/ ||
                    $0 ~ /^(NONE|UNKNOWN|NULL|NULL_VERIFY_FUNCTION)$/) invalid=1
                allowed["function:" $0]=1
                next
            }
            {
                sub(/^[[:blank:]]+/, "")
                sub(/[[:blank:]]+$/, "")
                if ($0 ~ /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/) { invalid=1; next }
                if ($1 != "CIIP" || $2 != "D03") next
                if ($3 == "COUNT" && NF == 5 && $4 ~ /^[1-9][0-9]*$/ && $5 == "END") {
                    count_rows++
                    expected=$4+0
                    next
                }
                if ($3 != "ACCOUNT" || NF != 7 || $7 != "END" || $4 == "" ||
                    $4 ~ /[[:cntrl:]]/ || $4 in seen ||
                    $6 !~ /^[[:alnum:]_$#.]+$/) {
                    invalid=1
                    next
                }
                seen[$4]=1
                total++
                numeric = ($5 ~ /^[0-9]+([.][0-9]+)?$/ && $5+0 > 0)
                if ($5 == "UNLIMITED" || (numeric && $5+0 > max_days) ||
                    $6 ~ /^(NONE|NULL|NULL_VERIFY_FUNCTION)$/) failed++
                else if (!numeric || !(("function:" $6) in allowed)) unknown++
            }
            END {
                if (invalid || count_rows != 1 || expected != total) exit 1
                print total, failed+0, unknown+0
            }
        ' /dev/fd/3 /dev/fd/4 3< "$functions" 4< "$snapshot")"; then
            read -r total failed unknown <<< "$counts"
            evidence="대상 ${total}개, 정책 미충족 ${failed}개, 확인 필요 ${unknown}개"
            if (( failed )); then
                result="VULNERABLE"
                status="취약"
                summary="사용 기간이 기준을 넘거나 복잡도 확인 함수가 설정되지 않은 계정이 있습니다."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="대상 계정의 사용 기간과 검증 함수가 기관 정책과 일치합니다."
            else
                summary="유효 사용 기간 또는 복잡도 검증 함수의 실제 동작을 확인하세요."
            fi
        else
            summary="전체 집계와 계정별 조회 행, 승인 함수 목록의 형식을 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only password lifetime and verification function evidence" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
