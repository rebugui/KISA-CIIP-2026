#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
# @Description : 기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_password_baseline_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
-- Resolve the effective resources for unlocked password accounts in the target container.
WITH profile_settings AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_LIFE_TIME' THEN LIMIT END) AS lifetime,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_GRACE_TIME' THEN LIMIT END) AS grace,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_VERIFY_FUNCTION' THEN LIMIT END) AS verify_function
    FROM SYS.DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_LIFE_TIME', 'PASSWORD_GRACE_TIME', 'PASSWORD_VERIFY_FUNCTION')
    GROUP BY PROFILE
), settings AS (
    SELECT u.USERNAME,
           CASE WHEN u.AUTHENTICATION_TYPE <> 'PASSWORD' THEN 'UNKNOWN' ELSE
           COALESCE(CASE WHEN p.lifetime = 'DEFAULT' THEN d.lifetime ELSE p.lifetime END,
                    'UNKNOWN') END AS lifetime,
           CASE WHEN u.AUTHENTICATION_TYPE <> 'PASSWORD' THEN 'UNKNOWN' ELSE
           COALESCE(CASE WHEN p.grace = 'DEFAULT' THEN d.grace ELSE p.grace END,
                    'UNKNOWN') END AS grace,
           CASE WHEN u.AUTHENTICATION_TYPE <> 'PASSWORD' THEN 'UNKNOWN' ELSE
           COALESCE(CASE WHEN p.verify_function = 'DEFAULT' THEN d.verify_function ELSE p.verify_function END,
                    'UNKNOWN') END AS verify_function
    FROM SYS.DBA_USERS u
    LEFT JOIN profile_settings p ON p.PROFILE = u.PROFILE
    LEFT JOIN profile_settings d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE <> 'NONE'
      AND (u.ACCOUNT_STATUS NOT LIKE '%LOCKED%' OR u.ACCOUNT_STATUS LIKE '%LOCKED(TIMED)%')
)
SELECT 'CIIP:D03:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM settings
UNION ALL
SELECT 'CIIP:D03:ACCOUNT:' || USERNAME || ':' || REPLACE(lifetime, ',', '.') || ':' || verify_function || ':END'
FROM settings
UNION ALL
SELECT 'CIIP:D03:GRACE:' || USERNAME || ':' || REPLACE(grace, ',', '.') || ':END'
FROM settings;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-03
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_password_baseline_inventory
    exit 0
fi

diagnose_dbms_password_baseline() {
    local snapshot="$1" max_days="$2" functions="$3" counts total failed unknown
    local result="MANUAL" status="수동진단" evidence="- 비밀번호 사용 기간 및 복잡도 정책 대조: 확인 불가"
    local summary="비밀번호 최대 사용 일수, 검증된 복잡도 함수 목록, 전체 SQL 조회 결과를 지정하세요."

    local policy_ready=0
    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if [[ ! "$max_days" =~ ^[1-9][0-9]{0,5}$ ]]; then max_days=""; fi
        if [[ -n "$max_days" && -f "$functions" && -r "$functions" ]]; then
            policy_ready=1
            dbms_submission "$functions"
        else
            functions=/dev/null
        fi
        if counts="$(CIIP_MAX_DAYS="$max_days" CIIP_BOM=$'\xef\xbb\xbf' awk -F ':' '
            BEGIN { max_days=ENVIRON["CIIP_MAX_DAYS"]; bom=ENVIRON["CIIP_BOM"] }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { if (FILENAME == ARGV[1]) policy_invalid=1; else invalid=1; next }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                if ($0 !~ /^[[:alnum:]_$#.]+$/ ||
                    $0 ~ /^(NONE|UNKNOWN|NULL|NULL_VERIFY_FUNCTION)$/) policy_invalid=1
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
                if ($3 == "GRACE" && NF == 6 && $6 == "END" && !($4 in grace) && $5 ~ /^([0-9]*[.]?[0-9]+|UNLIMITED|UNKNOWN)$/) {
                    grace[$4]=$5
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
                names[total]=$4
                numeric = ($5 ~ /^[0-9]+([.][0-9]+)?$/ && $5+0 > 0)
                days=(numeric ? $5 "일" : ($5=="UNLIMITED" ? "무제한" : "확인 불가"))
                details[total]=$4 ", 사용 기간 " days ", 검증 함수 " $6
                if ($5 == "UNLIMITED" || (numeric && max_days != "" && $5+0 > max_days+0) ||
                    $6 ~ /^(NONE|NULL|NULL_VERIFY_FUNCTION)$/) bad[total]=1
                else if (max_days == "" || !numeric || !(("function:" $6) in allowed)) unsure[total]=1
            }
            END {
                for (name in grace) if (!(name in seen)) invalid=1
                # 유예 기간이 무제한이면 사용 기간이 지나도 같은 비밀번호로 계속 로그인할 수 있다.
                # 유예 기간 행이 없는 이전 제출 자료는 양호로 판정하지 않는다.
                for (i=1; i<=total; i++) {
                    value=((names[i] in grace) ? grace[names[i]] : "")
                    if (value == "UNLIMITED") bad[i]=1
                    else if (value !~ /^[0-9]*[.]?[0-9]+$/) unsure[i]=1
                    if (bad[i]) failed++
                    else if (policy_invalid || unsure[i]) unknown++
                    shown=(value == "UNLIMITED" ? "무제한" : (value ~ /[0-9]/ ? value "일" : "확인 불가"))
                    details[i]=details[i] ", 만료 유예 " shown
                }
                if (invalid || count_rows != 1 || expected != total) exit 1
                print total, failed+0, unknown+0
                for (i=1; i<=total; i++) print details[i]
            }
        ' /dev/fd/3 /dev/fd/4 3< "$functions" 4< "$snapshot")"; then
            read -r total failed unknown <<< "$counts"
            evidence="- 비밀번호 최대 사용 기간: ${max_days}일"$'\n'"- 대상 계정: ${total}개"$'\n'"- 정책 미충족 계정: ${failed}개"$'\n'"- 확인 필요 계정: ${unknown}개"
            if (( ! policy_ready )); then
                evidence="- 대상 계정: ${total}개"$'\n- 기관 기준: 승인 미확인'
            fi
            if (( failed )); then
                result="VULNERABLE"
                status="취약"
                summary="사용 기간이 기준을 넘거나, 만료 유예 기간이 무제한이거나, 복잡도 확인 함수가 설정되지 않은 계정이 있습니다."
            elif (( policy_ready && ! unknown )); then
                result="GOOD"
                status="양호"
                summary="대상 계정의 사용 기간과 검증 함수가 기관 정책과 일치하고, 만료 유예 기간에 제한이 있습니다."
            else
                summary="유효 사용 기간, 만료 유예 기간 또는 복잡도 검증 함수의 실제 동작을 확인하세요."
            fi
            local line display
            while IFS= read -r line; do
                ciip_display_name display "$line"
                evidence+=$'\n'"- 계정: $display"
            done <<< "${counts#*$'\n'}"
        elif (( policy_ready )); then
            summary="전체 집계와 계정별 조회 행, 승인 함수 목록의 형식을 확인하세요."
        fi
    fi

    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 정책 설정"

diagnose() (
    local max_days="${CIIP_ORACLE_PASSWORD_POLICY_MAX_DAYS:-}"
    local functions="${CIIP_ORACLE_PASSWORD_POLICY_APPROVED_FUNCTIONS:-}" snapshot
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_password_baseline_inventory > "$snapshot"; then
            diagnose_dbms_password_baseline "$snapshot" "$max_days" "$functions"
            return
        fi
    fi
    diagnose_dbms_password_baseline "" "$max_days" "$functions"
)

diagnose
