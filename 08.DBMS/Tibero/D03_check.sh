#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-03 | 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
# D03_check.sh --print-sql을 읽기 전용으로 실행한 전체 결과를 사용합니다.
# 기관 최대 일수와 실제 규칙을 검증한 함수 이름 목록을 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Tibero 6/7. Use full DBA catalog visibility and resolve DEFAULT profile resources.
WITH profile_settings AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_LIFE_TIME' THEN "LIMIT" END) AS lifetime,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_GRACE_TIME' THEN "LIMIT" END) AS grace,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_VERIFY_FUNCTION' THEN "LIMIT" END) AS verify_function
    FROM DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_LIFE_TIME', 'PASSWORD_GRACE_TIME', 'PASSWORD_VERIFY_FUNCTION')
    GROUP BY PROFILE
), settings AS (
    SELECT u.USERNAME, TO_CHAR(u.EXPIRY_DATE, 'YYYY-MM-DD') AS expiry,
           COALESCE(CASE WHEN p.grace = 'DEFAULT' THEN d.grace ELSE p.grace END, 'UNKNOWN') AS grace,
           COALESCE(CASE WHEN p.lifetime = 'DEFAULT' THEN d.lifetime ELSE p.lifetime END,
                    'UNKNOWN') AS lifetime,
           COALESCE(CASE WHEN p.verify_function = 'DEFAULT' THEN d.verify_function ELSE p.verify_function END,
                    'UNKNOWN') AS verify_function
    FROM DBA_USERS u
    LEFT JOIN profile_settings p ON p.PROFILE = COALESCE(u.PROFILE, 'DEFAULT')
    LEFT JOIN profile_settings d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
)
SELECT 'CIIP:D03:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM settings
UNION ALL
SELECT 'CIIP:D03:ACCOUNT:' || USERNAME || ':' || lifetime || ':' || verify_function || ':END'
FROM settings
UNION ALL
SELECT 'CIIP:D03:GRACE:' || USERNAME || ':' || grace || ':END'
FROM settings
UNION ALL
SELECT 'CIIP:D03:EXPIRY:' || USERNAME || ':' || expiry || ':END'
FROM settings WHERE expiry IS NOT NULL;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


diagnose_dbms_password_baseline() {
    local snapshot="$1" max_days="$2" functions="$3" counts total failed unknown
    local result="MANUAL" status="수동진단" evidence="- 비밀번호 정책: 대조 불가"
    local summary="비밀번호 최대 사용 일수, 검증된 복잡도 함수 목록, 전체 SQL 조회 결과를 지정하세요."

    if [[ ! "$max_days" =~ ^[1-9][0-9]{0,5}$ ]]; then max_days=""; fi
    if [[ ! -f "$functions" || ! -r "$functions" ]]; then functions=/dev/null; fi
    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(CIIP_DAYS="$max_days" awk -F ':' '
            function valid_date(s,    a,y,m,d,days) {
                if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) return 0
                split(s,a,"-")
                y=a[1]+0; m=a[2]+0; d=a[3]+0
                if (y < 1 || m < 1 || m > 12 || d < 1) return 0
                days=(m==4 || m==6 || m==9 || m==11) ? 30 : 31
                if (m==2) days=28 + (y%4==0 && (y%100!=0 || y%400==0))
                return d <= days
            }
            BEGIN { max_days=ENVIRON["CIIP_DAYS"]; bom="\357\273\277" }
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
                if ($3 == "EXPIRY" && NF == 6 && $6 == "END" && !($4 in expiry)) {
                    expiry[$4]=$5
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
                lifetime[total]=$5
                verify[total]=$6
                numeric = ($5 ~ /^[0-9]+([.][0-9]+)?$/ && $5+0 > 0)
                over=(numeric && max_days != "" && $5+0 > max_days+0)
                missing=($6 ~ /^(NONE|NULL|NULL_VERIFY_FUNCTION)$/)
                if ($5 == "UNLIMITED" || over || missing) bad[total]=1
                else if (max_days == "" || !numeric || !(("function:" $6) in allowed)) unsure[total]=1
                if ($5 == "UNLIMITED") reason[total]=", 사용 기간 무제한"
                if (over) reason[total]=", 사용 기간 초과"
                if (missing) reason[total]=reason[total] ", 검증 함수 미설정"
            }
            END {
                for (name in grace) if (!(name in seen)) invalid=1
                for (name in expiry) if (!(name in seen)) invalid=1
                # 유예 기간이 무제한이고 만료일도 9999년이면 비밀번호가 만료되지 않는다.
                for (i=1; i<=total; i++) {
                    value=((names[i] in grace) ? grace[names[i]] : "")
                    present=(names[i] in expiry)
                    date=(present ? expiry[names[i]] : "없음 또는 미제출")
                    if (present && !valid_date(date)) {
                        unsure[i]=1
                        date="확인 불가 (날짜 형식 오류)"
                    } else if (value == "UNLIMITED" && date ~ /^9999-/) {
                        bad[i]=1
                        reason[i]=reason[i] ", 비밀번호가 만료되지 않음"
                    }
                    else if (value !~ /^[0-9]*[.]?[0-9]+$/) unsure[i]=1
                    if (bad[i]) failed++
                    else if (policy_invalid || unsure[i]) unknown++
                    shown=(value == "UNLIMITED" ? "무제한" : (value ~ /[0-9]/ ? value "일" : "확인 불가"))
                    life=lifetime[i]
                    if (life ~ /^[0-9]+([.][0-9]+)?$/) life=life "일"
                    else if (life !~ /[^[:space:]]/) life="확인 불가 (빈 값)"
                    note=(bad[i] ? reason[i] : (policy_invalid || unsure[i] ? ", 확인 필요" : ""))
                    details[i]=names[i] ", 사용 기간 " life ", 검증 함수 " verify[i] ", 만료 유예 " shown ", 만료일 " date note
                }
                if (invalid || count_rows != 1 || expected != total) exit 1
                print total, failed+0, unknown+0
                for (i=1; i<=total; i++) print details[i]
            }
        ' /dev/fd/3 /dev/fd/4 3< "$functions" 4< "$snapshot")"; then
            read -r total failed unknown <<< "$counts"
            printf -v evidence -- '- 대상: %s개\n- 정책 미충족: %s개\n- 확인 필요: %s개' "$total" "$failed" "$unknown"
            if [[ -n "$max_days" ]]; then evidence+=$'\n'"- 최대 사용 기간 기준: ${max_days}일"; fi
            local line display
            while IFS= read -r line; do
                ciip_display_name display "$line"
                evidence+=$'\n'"- 계정: $display"
            done <<< "${counts#*$'\n'}"
            if (( failed )); then
                result="VULNERABLE"
                status="취약"
                summary="사용 기간이 기준을 넘거나, 만료되지 않거나, 복잡도 확인 함수가 설정되지 않은 계정이 있습니다."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="대상 계정의 사용 기간과 검증 함수가 기관 정책과 일치하고, 만료 유예 기간에 제한이 있습니다."
            else
                summary="유효 사용 기간, 만료 유예 기간 또는 복잡도 검증 함수의 실제 동작을 확인하세요."
            fi
        else
            summary="전체 집계와 계정별 조회 행, 승인 함수 목록의 형식을 확인하세요."
            inventory_display "$snapshot" D03 "계정" "$max_days"
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정"
GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 정책 설정"

dbms_check() {
    diagnose_dbms_password_baseline "${CIIP_TIBERO_PASSWORD_POLICY_EVIDENCE:-}" \
        "${CIIP_TIBERO_PASSWORD_POLICY_MAX_DAYS:-}" \
        "${CIIP_TIBERO_PASSWORD_POLICY_APPROVED_FUNCTIONS:-}"
}
tibero_run "$@"
