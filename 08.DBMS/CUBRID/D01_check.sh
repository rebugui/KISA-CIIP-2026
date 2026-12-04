#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-01 | 기본 계정의 비밀번호, 정책 등을 변경하여 사용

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
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB에서 D01_check.sh --collect-account-evidence 명령으로 증적을 수집한 뒤 CIIP_CUBRID_ACCOUNT_EVIDENCE에 파일을 지정하세요."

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
        else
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
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "csql read-only catalog evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

dbms_check() {
    diagnose_cubrid_accounts "" ""
}
dbms_run "$@"
