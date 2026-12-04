#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-18 | PUBLIC 권한 검토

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
    local summary="대상 DB에서 D18_check.sh --collect-account-evidence 명령으로 증적을 수집한 뒤 CIIP_CUBRID_ACCOUNT_EVIDENCE에 파일을 지정하세요."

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
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "csql read-only catalog evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-18"
ITEM_NAME="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

dbms_check() {
    diagnose_cubrid_accounts "" ""
}
dbms_run "$@"
