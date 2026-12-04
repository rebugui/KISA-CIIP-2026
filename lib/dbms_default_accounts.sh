#!/bin/bash
# Evaluate reviewed lock and password-rotation evidence for installed default accounts.

diagnose_dbms_default_accounts() {
    local snapshot="$1" required_account="${2:-SYS}" counts total unchanged unknown missing
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB 기본 계정의 현재 잠금 상태와 초기 비밀번호 변경 이력을 확인하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(awk -F ':' -v required_account="$required_account" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D01" {
                if ($3 == "COUNT" && NF == 5 && $4 ~ /^[1-9][0-9]*$/ && length($4) <= 10 && $5 == "END") {
                    count_seen++
                    expected=$4+0
                    next
                }
                if (NF != 5 || $5 != "END" || $4 == "" || $4 ~ /[[:cntrl:]]/ ||
                    $3 !~ /^(LOCKED|CHANGED|UNCHANGED|UNKNOWN)$/ || $4 in seen) {
                    invalid=1
                    next
                }
                seen[$4]=1
                total++
                if ($3 == "UNCHANGED") unchanged++
                if ($3 == "UNKNOWN") unknown++
            }
            END {
                if (invalid || count_seen != 1 || total != expected || !("SYS" in seen)) exit 1
                print total, unchanged+0, unknown+0, !(required_account in seen)
            }
        ' < "$snapshot")"; then
            read -r total unchanged unknown missing <<< "$counts"
            evidence="기본 계정 ${total}개, 초기 비밀번호 유지 ${unchanged}개, 확인 필요 ${unknown}개"
            if (( unchanged )); then
                result="VULNERABLE"
                status="취약"
                summary="잠기지 않은 기본 계정이 초기 비밀번호를 계속 사용합니다."
            elif (( missing )); then
                summary="기본 관리자 계정 ${required_account}의 상태와 초기 비밀번호 변경 이력을 추가 확인하세요."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 모든 기본 계정이 잠겨 있거나 초기 비밀번호가 변경되었습니다."
            fi
        else
            summary="전체 기본 계정의 행 수와 SYS 포함 여부 및 증적 형식을 확인하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "default account status and rotation evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
