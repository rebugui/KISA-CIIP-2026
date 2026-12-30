#!/bin/bash
# @Last Updated: 2026-12-27
# @Severity: 상
# KISA CIIP 2026 | CUBRID | D-04 | 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 현재 카탈로그 형식에 맞는 계정 증적을 TSV로 출력합니다.
source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1

if [[ "${1:-}" == --collect-account-evidence ]]; then
    shift
    collect_account_evidence "$@"
    exit
fi



# Evaluate operator-collected CSQL catalog evidence without loading credentials.

diagnose_cubrid_accounts() {
    local evidence_file="${CIIP_CUBRID_ACCOUNT_EVIDENCE:-}"
    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}"
    local policy_file="$1" expected_label="$2"
    local counts observed excess count_rows
    local bom=$'\xef\xbb\xbf'
    local result="MANUAL" status="수동진단" evidence="- 관리자 계정 증적과 승인 목록: 대조 불가"
    local summary="대상 DB에서 D04_check.sh --collect-account-evidence 명령으로 증적을 수집한 뒤 CIIP_CUBRID_ACCOUNT_EVIDENCE에 파일을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" ]]; then
        local target_pattern='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
        if [[ ! "$target" =~ $target_pattern ]]; then
            summary="CIIP_CUBRID_EVIDENCE_TARGET에 수집할 때 사용한 database[@host]를 지정하세요."
        elif ! cubrid_valid_account_rows "$evidence_file" "$target"; then
            summary="필수 도구 및 파일 읽기 상태, 대상 DB 표기와 TSV 형식, CSQL 조회 결과를 확인하고 다시 수집하세요."
        elif [[ -f "$policy_file" && -r "$policy_file" ]]; then
            if counts="$(awk -F '\t' -v item="$ITEM_ID" -v label="$expected_label" -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/\r$/, "", $0) }
                FILENAME == ARGV[1] {
                    if ($0 !~ /[^[:space:]]/ || NF != 1 || $0 ~ /[[:cntrl:]]/) invalid=1
                    policy_rows++
                    approved["account:" toupper($0)]=1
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
                    key="account:" toupper($2)
                    if (key in seen) invalid=1
                    seen[key]=1
                    observed++
                    # DBA is the built-in administrator and the group itself.
                    if (!(key in approved) && key != "account:DBA") names[++excess]=$2
                }
                END {
                    if (!policy_rows || invalid || (count_rows && observed != expected) || !("account:DBA" in seen) ||
                        (item == "D-02" && !("account:PUBLIC" in seen))) exit 1
                    print observed+0, excess+0, count_rows+0
                    for (i=1; i<=excess; i++) print names[i]
                }
            ' /dev/fd/3 /dev/fd/4 3< "$policy_file" 4< "$evidence_file")"; then
                read -r observed excess count_rows <<< "$counts"
                printf -v evidence -- '- 확인한 계정: %s개\n- 승인 목록에 없는 계정: %s개' "$observed" "$excess"
                if (( count_rows && excess )); then
                    local name display
                    while IFS= read -r name; do
                        ciip_display_name display "$name"
                        evidence+=$'\n'"- 미승인 관리자 계정: $display"
                    done <<< "${counts#*$'\n'}"
                fi
                if (( ! count_rows )); then
                    summary="전체 계정 건수가 없는 이전 형식의 증적입니다. 최신 수집기로 다시 수집하세요."
                elif (( excess )); then
                    result="VULNERABLE"
                    status="취약"
                    summary="수집한 증적에 승인 목록에 없는 계정이 포함되어 있습니다."
                else
                    result="GOOD"
                    status="양호"
                    summary="수집한 계정이 모두 제공된 승인 목록에 포함됩니다."
                fi
            else
                summary="증적 또는 승인 목록 형식을 확인하고 기본 계정이 포함된 전체 조회 결과를 다시 수집하세요."
                cubrid_unreviewed_accounts "$evidence_file" "승인 미확인 관리자 계정" "$expected_label"
            fi
        else
            summary="대상 DB에 적용되는 승인 계정 목록을 한 줄에 한 계정씩 제공하세요."
            cubrid_unreviewed_accounts "$evidence_file" "승인 미확인 관리자 계정" "$expected_label"
        fi
    fi

    cubrid_account_sources "$evidence_file" "$policy_file"
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

dbms_check() {
    diagnose_cubrid_accounts "${CIIP_CUBRID_APPROVED_DBA_ACCOUNTS:-}" REVIEW_DBA_AUTHORIZATION
}
dbms_run "$@"
