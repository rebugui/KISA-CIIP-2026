#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | Tibero | D-06 | DB 사용자 계정을 개별적으로 부여하여 사용
# D06_check.sh --print-sql로 전체 계정을 조회하고 접근 승인 및 실제 로그인 기록을 대조합니다.
# 사용 유형 증적은 헤더 없이 계정명<TAB>INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN 형식입니다.
# NON_INTERACTIVE는 사람의 로그인에 사용되지 않는 서비스 계정 또는 로그인 불가 계정입니다.
# 사용자 공유 여부를 증명할 수 없는 계정은 UNKNOWN으로 기록합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Capture the complete result in the authorized database session.
SELECT 'CIIP:D02:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM DBA_USERS
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USERNAME || ':END'
FROM DBA_USERS;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


# Cross-check observed login use against a complete DB account export.
# Separate required account names with newlines.

diagnose_dbms_account_sharing() {
    local catalog="$1" usage="$2" anchor="${3-SYS}" counts total reviewed shared
    local result="MANUAL" status="수동진단" evidence="- 계정과 사용 유형: 대조 불가"
    local summary="동일한 DB의 전체 계정 조회 및 실제 사용 구분 증적을 지정하세요."

    if [[ -f "$catalog" && -r "$catalog" && -f "$usage" && -r "$usage" ]]; then
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -F '\t' '
            BEGIN { bom="\357\273\277" }
            FILENAME == ARGV[2] && FNR == 1 { catalog_invalid=invalid }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                sub(/^[[:blank:]]+/, "")
                sub(/[[:blank:]]+$/, "")
                if ($0 ~ /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ || $0 == "CIIP:D02") invalid=1
                if ($0 !~ /^CIIP:D02:/) next
                if ($0 ~ /^CIIP:D02:COUNT:[1-9][0-9]*:END$/) {
                    if (count_seen++) invalid=1
                    sub(/^CIIP:D02:COUNT:/, "")
                    sub(/:END$/, "")
                    expected=$0+0
                } else if ($0 ~ /^CIIP:D02:ACCOUNT:.+:END$/) {
                    sub(/^CIIP:D02:ACCOUNT:/, "")
                    sub(/:END$/, "")
                    key="account:" $0
                    if ($0 ~ /[[:cntrl:]]/ || key in accounts) invalid=1
                    accounts[key]=1
                    total++
                    names[total]=$0
                } else if ($0 ~ /^CIIP:D02:LOCKED:.+:END$/) {
                    sub(/^CIIP:D02:LOCKED:/, "")
                    sub(/:END$/, "")
                    key="account:" $0
                    if ($0 ~ /[[:cntrl:]]/ || key in locked) invalid=1
                    locked[key]=1
                } else {
                    invalid=1
                }
                next
            }
            {
                key="account:" $1
                if (key in listed) repeated[key]=1
                listed[key]=1
                if (NF != 2 || !(key in accounts) || key in classified ||
                    $2 !~ /^(INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN)$/) {
                    invalid=1
                    next
                }
                classified[key]=$2
                if ($2 != "UNKNOWN") reviewed++
                if ($2 == "SHARED") shared++
            }
            END {
                for (key in locked) if (!(key in accounts)) invalid=catalog_invalid=1
                if (catalog_invalid || count_seen != 1 || expected != total) exit 1
                required_count=split(ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"], required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in accounts)) exit 1
                }
                if (invalid) {
                    for (i=1; i<=total; i++)
                        if (("account:" names[i]) in repeated) print "- 사용 유형 중복 계정: " names[i]
                    exit 1
                }
                print total, reviewed+0, shared+0
                for (i=1; i<=total; i++) {
                    type=classified["account:" names[i]]
                    if (type=="SHARED") print "- 공유 계정: " names[i]
                    else if (type=="UNKNOWN") print "- 사용 구분 확인 필요: " names[i]
                    else if (type=="") print "- 사용 구분 미제출: " names[i]
                }
            }
        ' /dev/fd/3 /dev/fd/4 3< "$catalog" 4< "$usage")"; then
            read -r total reviewed shared <<< "$counts"
            printf -v evidence -- '- 전체 계정: %s개\n- 사용 확인: %s개\n- 공유 계정: %s개' "$total" "$reviewed" "$shared"
            if [[ "$counts" == *$'\n'* ]]; then evidence+=$'\n'"${counts#*$'\n'}"; fi
            if (( shared )); then
                result="VULNERABLE"
                status="취약"
                summary="여러 사람이 같은 DB 로그인 계정을 사용하고 있습니다."
            elif (( reviewed == total )); then
                result="GOOD"
                status="양호"
                summary="전체 DB 계정에서 확인된 사용자 공유 로그인이 없습니다."
            else
                summary="사용 유형을 확인하지 못한 계정의 실제 접근 기록을 검토하세요."
            fi
        else
            if [[ "$counts" == "- 사용 유형 중복 계정: "* ]]; then evidence+=$'\n'"$counts"; fi
            summary="계정 조회 오류, 증적의 범위와 행 수, 사용 유형 파일의 중복 또는 불일치를 확인하세요."
        fi
    fi

    if [[ -z "${total:-}" ]]; then inventory_display "$catalog" D02 "계정 (사용 구분 미확인)"; fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정을 개별적으로 부여하여 사용"
GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

dbms_check() {
    diagnose_dbms_account_sharing "${CIIP_TIBERO_ACCOUNT_EVIDENCE:-}" \
        "${CIIP_TIBERO_ACCOUNT_USAGE_EVIDENCE:-}"
}
tibero_run "$@"
