#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : DB 사용자 계정을 개별적으로 부여하여 사용
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

diagnose_dbms_account_sharing() {
    local catalog="$1" usage="$2" anchor="${3-SYS}" counts total reviewed shared
    local result="MANUAL" status="수동진단" evidence="- 계정 공유 여부: 확인 불가 (계정 목록 또는 사용 구분 자료 부족)"
    local summary="동일한 DB의 전체 계정 조회 및 실제 사용 구분 증적을 지정하세요."

    local missing="미제출"
    if [[ -n "$usage" ]]; then missing="지정한 파일을 읽지 못함"; fi

    # Without usage records the accounts are still listed as unreviewed.
    [[ -f "$usage" && -r "$usage" ]] || usage=/dev/null
    if [[ -f "$catalog" && -r "$catalog" ]]; then
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -F '\t' -v bom=$'\xef\xbb\xbf' '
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
                    ordered[++total]=key
                } else {
                    invalid=1
                }
                next
            }
            {
                key="account:" $1
                if (NF != 2 || !(key in accounts) || key in classified ||
                    $2 !~ /^(INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN)$/) {
                    if (key in classified) repeated[key]=1
                    invalid_usage=1
                    next
                }
                classified[key]=$2
                if ($2 != "UNKNOWN") reviewed++
                if ($2 == "SHARED") shared++
            }
            END {
                if (invalid || count_seen != 1 || expected != total) exit 1
                required_count=split(ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"], required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in accounts)) exit 1
                }
                if (invalid_usage) {
                    for (i=1; i<=total; i++)
                        if (ordered[i] in repeated) print "- 사용 유형 중복 계정: " substr(ordered[i],9)
                    exit 1
                }
                print total, reviewed+0, shared+0
                for (i=1; i<=total; i++) {
                    key=ordered[i]
                    if (classified[key]=="SHARED") print "공유 계정: " substr(key,9)
                    else if (!classified[key] || classified[key]=="UNKNOWN") print "사용 미확인 계정: " substr(key,9)
                }
            }
        ' /dev/fd/3 /dev/fd/4 3< "$catalog" 4< "$usage")"; then
            read -r total reviewed shared <<< "$counts"
            evidence="- 전체 계정: ${total}개"$'\n'"- 사용 확인: ${reviewed}개"$'\n'"- 공유 계정: ${shared}개"
            if [[ "$usage" == /dev/null ]]; then evidence="- 전체 계정: ${total}개"$'\n'"- 사용 구분 자료: $missing"; fi
            if [[ "$counts" == *$'\n'* ]]; then
                local line display
                while IFS= read -r line; do
                    ciip_display_name display "$line"
                    evidence+=$'\n'"- $display"
                done <<< "${counts#*$'\n'}"
            fi
            if (( shared )); then
                result="VULNERABLE"
                status="취약"
                summary="여러 사람이 같은 DB 로그인 계정을 사용하고 있습니다."
            elif [[ "$usage" == /dev/null ]]; then :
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

    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정을 개별적으로 부여하여 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

pg_item_query() {
    printf '%s\n' "WITH accounts AS (SELECT rolname FROM pg_catalog.pg_roles WHERE rolcanlogin)
        SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM accounts
        UNION ALL
        SELECT 'CIIP:D02:ACCOUNT:' || rolname || ':END' FROM accounts
        WHERE rolname !~ '[[:cntrl:]]';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() (
    local usage="${CIIP_POSTGRESQL_ACCOUNT_USAGE_EVIDENCE:-}" snapshot
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    local query="$(pg_item_query)"

    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if [[ -f "$usage" && -r "$usage" ]]; then dbms_submission "$usage"; fi
        # Bash 3.2 exits the script when a function called with a variable prefix fails, so run it in a subshell.
        if (PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
            "${connection[@]}" -d postgres -c "$query" </dev/null >"$snapshot" 2>/dev/null); then
            diagnose_dbms_account_sharing "$snapshot" "$usage" ""
            return
        fi
    else
        command_none "조회 결과 저장 공간을 준비하지 못함"
    fi
    diagnose_dbms_account_sharing "" "$usage" ""
)

diagnose
