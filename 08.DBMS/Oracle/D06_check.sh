#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : DB 사용자 계정을 개별적으로 부여하여 사용
# @Description : DB 접근 시 사용자별로 서로 다른 계정을 사용하는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

# Cross-check observed login use against a complete DB account export.
# Separate required account names with newlines.

diagnose_dbms_account_sharing() {
    local catalog="$1" usage="$2" anchor="${3-SYS}" counts total reviewed shared
    local result="MANUAL" status="수동진단" evidence="- 계정 공유 여부: 확인 불가"
    local summary="동일한 DB의 전체 계정 조회 및 실제 사용 구분 증적을 지정하세요."

    if [[ ! -f "$usage" || ! -r "$usage" ]]; then usage=/dev/null; fi
    if [[ -f "$catalog" && -r "$catalog" ]]; then
        if [[ "$usage" != /dev/null ]]; then dbms_submission "$usage"; fi
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" CIIP_BOM=$'\xef\xbb\xbf' awk -F '\t' '
            BEGIN { bom=ENVIRON["CIIP_BOM"] }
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
            evidence="- 전체 계정: ${total}개"$'\n'"- 사용 확인 계정: ${reviewed}개"$'\n'"- 공유 계정: ${shared}개"
            if [[ "$counts" == *$'\n'* ]]; then evidence+=$'\n'"${counts#*$'\n'}"; fi
            if [[ "$usage" == /dev/null ]]; then
                evidence+=$'\n- 사용 구분 자료: 미제공'
            elif (( shared )); then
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
        elif [[ "$usage" != /dev/null ]]; then
            if [[ "$counts" == "- 사용 유형 중복 계정: "* ]]; then evidence+=$'\n'"$counts"; fi
            summary="계정 조회 오류, 증적의 범위와 행 수, 사용 유형 파일의 중복 또는 불일치를 확인하세요."
        fi
    fi

    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

query_account_usage_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
-- Run with visibility of DBA_USERS in the target Oracle service.
WITH accounts AS (
    -- 11g has no ORACLE_MAINTAINED; the name then resolves to the constant in compat.
    SELECT u.USERNAME FROM SYS.DBA_USERS u
    CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
    WHERE (EXISTS (SELECT 1 FROM SYS.DBA_USERS m
                   WHERE m.USERNAME = u.USERNAME AND ORACLE_MAINTAINED = 'N')
           OR USERNAME IN ('SYS', 'SYSTEM')
           OR (ACCOUNT_STATUS NOT LIKE '%LOCKED%' OR ACCOUNT_STATUS LIKE '%LOCKED(TIMED)%'))
      AND AUTHENTICATION_TYPE <> 'NONE'
)
SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM accounts
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USERNAME || ':END' FROM accounts;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-06
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_account_usage_inventory
    exit 0
fi

ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정을 개별적으로 부여하여 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

# 서비스별로 계정명<TAB>사용 유형 증적을 지정합니다.
# 사용 유형은 INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN입니다.
diagnose() (
    local usage="${CIIP_ORACLE_ACCOUNT_USAGE_EVIDENCE:-}" snapshot
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_account_usage_inventory > "$snapshot"; then
            diagnose_dbms_account_sharing "$snapshot" "$usage" ""
            return
        fi
    fi
    diagnose_dbms_account_sharing "" "$usage" ""
)

diagnose
