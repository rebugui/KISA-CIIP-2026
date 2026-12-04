#!/bin/bash
# Interpret aggregate PUBLIC grant evidence from a catalog-wide read-only query.

diagnose_dbms_public_grants() {
    local snapshot="$1" allow_admin_count="${2:-1}" counts admin total
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB의 전체 카탈로그에서 public_grant_inventory.sql을 읽기 전용으로 실행하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(awk -F ':' -v allow_admin_count="$allow_admin_count" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D18" {
                if (NF != 6 || $3 != "COUNT" || $6 != "END" || seen++) invalid=1
                for (i=4; i<=5; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                }
                admin=$4+0; total=$5+0
            }
            END {
                if (invalid || seen != 1 || admin > total || (!allow_admin_count && admin)) exit 1
                printf "%.0f %.0f\n", admin, total
            }
        ' < "$snapshot")"; then
            read -r admin total <<< "$counts"
            evidence="PUBLIC 보호 대상 역할 ${admin}건, 전체 점검 대상 권한 ${total}건"
            if (( admin )); then
                result="VULNERABLE"
                status="취약"
                summary="PUBLIC에 관리자 또는 보호 대상 객체 접근 역할이 부여되어 있습니다."
            elif (( total )); then
                summary="PUBLIC 권한의 역할 상속 및 보호 대상 객체 접근 범위를 확인하세요."
            else
                result="GOOD"
                status="양호"
                summary="조회한 카탈로그에서 점검 대상 PUBLIC 권한이 확인되지 않았습니다."
            fi
        else
            summary="D-18 집계의 형식과 조회 성공 여부를 확인하세요."
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only PUBLIC grant inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
