#!/bin/bash
# Evaluate operator-collected CSQL catalog evidence without loading credentials.

diagnose_cubrid_accounts() {
    local evidence_file="${CIIP_CUBRID_ACCOUNT_EVIDENCE:-}"
    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}"
    local policy_file="$1" expected_label="$2"
    local counts observed excess count_rows
    local bom=$'\xef\xbb\xbf'
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB에서 collect_account_evidence.sh로 증적을 수집한 뒤 CIIP_CUBRID_ACCOUNT_EVIDENCE에 파일을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" ]]; then
        local target_pattern='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
        if [[ ! "$target" =~ $target_pattern ]]; then
            summary="CIIP_CUBRID_EVIDENCE_TARGET에 수집할 때 사용한 database[@host]를 지정하세요."
        elif ! LC_ALL=C awk -F '\t' -v target="$target" -v pattern="$target_pattern" -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                /^[[:space:]]*ERROR:/ { client_error=1 }
                $1 == "CIIP-CUBRID" {
                    sub(/\r$/, "", $3)
                    if (NF != 3 || $2 != "TARGET" || $3 !~ pattern ||
                        ("db:" $3) != ("db:" target)) invalid=1
                    seen++
                }
                END { exit (invalid || seen != 1 || client_error) }
            ' < "$evidence_file"; then
            summary="증적의 대상 DB 표기와 CSQL 조회 오류를 확인한 뒤 증적을 다시 수집하세요."
        elif [[ "$ITEM_ID" == D-01 ]]; then
            if counts="$(awk -F '\t' -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                $1 == "D-01" {
                sub(/\r$/, "", $3)
                if (NF != 3 || $2 !~ /^(DBA|PUBLIC)$/ ||
                    $3 !~ /^(NO_PASSWORD|REVIEW_INITIAL_PASSWORD_AND_POLICY)$/ ||
                    $2 in states) invalid=1
                states[$2]=$3
            } END {
                if (invalid || !("DBA" in states) || !("PUBLIC" in states)) exit 1
                if (states["DBA"] == "NO_PASSWORD" && states["PUBLIC"] == "NO_PASSWORD") print "DBA, PUBLIC"
                else if (states["DBA"] == "NO_PASSWORD") print "DBA"
                else if (states["PUBLIC"] == "NO_PASSWORD") print "PUBLIC"
            }' < "$evidence_file")"; then
                if [[ -n "$counts" ]]; then
                    result="VULNERABLE"
                    status="취약"
                    evidence="${counts} 비밀번호 미설정"
                    summary="DBA 세션에서 수집한 카탈로그에서 비밀번호가 설정되지 않은 기본 계정을 확인했습니다."
                else
                    summary="기본 계정의 초기 비밀번호 변경 이력과 계정 상태를 확인하세요."
                fi
            else
                summary="D-01의 DBA 및 PUBLIC 카탈로그 증적을 완전하게 다시 수집하세요."
            fi
        elif [[ "$ITEM_ID" == D-18 ]]; then
            if counts="$(awk -F '\t' -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                $1 == "D-18" {
                sub(/\r$/, "", $0)
                if (NF != 3 || $3 !~ /^(-1|0|[1-9][0-9]*)$/ ||
                    ($2 != "PUBLIC_DBA_ROLE" && $2 != "PUBLIC_TABLE_GRANTS") ||
                    ($2 == "PUBLIC_DBA_ROLE" && $3 !~ /^(-1|0|1)$/) ||
                    $2 in values) invalid=1
                values[$2]=$3
            } END {
                if (invalid || !("PUBLIC_DBA_ROLE" in values) ||
                    !("PUBLIC_TABLE_GRANTS" in values)) exit 1
                if ((values["PUBLIC_DBA_ROLE"] == "-1") != (values["PUBLIC_TABLE_GRANTS"] == "-1")) exit 1
                print values["PUBLIC_DBA_ROLE"], values["PUBLIC_TABLE_GRANTS"]
            }' < "$evidence_file")"; then
                read -r observed excess <<< "$counts"
                if [[ "$observed" == -1 ]]; then
                    summary="DBA 이외의 세션에서 수집했습니다. 승인된 DBA 세션에서 전체 권한 증적을 다시 수집하세요."
                elif [[ "$observed" != 0 ]]; then
                    result="VULNERABLE"
                    status="취약"
                    summary="PUBLIC 그룹에 DBA 권한이 부여되어 있습니다."
                elif [[ "$excess" != 0 ]]; then
                    summary="PUBLIC에 부여된 사용자 테이블 및 뷰 권한을 업무 승인 목록과 대조하세요."
                else
                    result="GOOD"
                    status="양호"
                    summary="수집한 카탈로그 증적에서 PUBLIC의 DBA 그룹 권한 및 사용자 테이블 권한이 확인되지 않았습니다."
                fi
                if [[ "$observed" != -1 ]]; then
                    evidence="PUBLIC의 DBA 그룹 포함 ${observed}건, 사용자 테이블 및 뷰 권한 ${excess}건"
                fi
            else
                summary="D-18 조회 결과 두 행을 모두 수집하고 중복 또는 잘못된 값이 있는지 확인하세요."
            fi
        elif [[ -f "$policy_file" && -r "$policy_file" ]]; then
            if counts="$(awk -F '\t' -v item="$ITEM_ID" -v label="$expected_label" -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/\r$/, "", $0) }
                FILENAME == ARGV[1] {
                    if ($0 == "" || NF != 1 || $0 ~ /[[:cntrl:]]/) invalid=1
                    approved["account:" $0]=1
                    next
                }
                $1 == item {
                    if ($2 == "ACCOUNT_COUNT" && $3 != label) {
                        if (NF != 3 || $3 !~ /^[1-9][0-9]*$/ || count_rows++) invalid=1
                        expected=$3+0
                        next
                    }
                    if (NF != 3 || $2 == "" || $3 != label || $2 ~ /[[:cntrl:]]/) {
                        invalid=1
                        next
                    }
                    key="account:" $2
                    if (key in seen) invalid=1
                    seen[key]=1
                    observed++
                    if (!(key in approved)) excess++
                }
                END {
                    if (invalid || (count_rows && observed != expected) || !("account:DBA" in seen) ||
                        (item == "D-02" && !("account:PUBLIC" in seen))) exit 1
                    print observed+0, excess+0, count_rows+0
                }
            ' /dev/fd/3 /dev/fd/4 3< "$policy_file" 4< "$evidence_file")"; then
                read -r observed excess count_rows <<< "$counts"
                evidence="확인한 계정 ${observed}개, 승인 목록에 없는 계정 ${excess}개"
                if (( excess )); then
                    result="VULNERABLE"
                    status="취약"
                    summary="수집한 증적에 승인 목록에 없는 계정이 포함되어 있습니다."
                elif (( ! count_rows )); then
                    summary="전체 계정 건수가 없는 이전 형식의 증적입니다. 최신 수집기로 다시 수집하세요."
                else
                    result="GOOD"
                    status="양호"
                    summary="수집한 계정이 모두 제공된 승인 목록에 포함됩니다."
                fi
            else
                summary="증적 또는 승인 목록 형식을 확인하고 기본 계정이 포함된 전체 조회 결과를 다시 수집하세요."
            fi
        else
            summary="대상 DB에 적용되는 승인 계정 목록을 한 줄에 한 계정씩 제공하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "csql read-only catalog evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
