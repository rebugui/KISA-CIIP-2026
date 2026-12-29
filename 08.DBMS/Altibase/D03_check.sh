#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-03 | 비밀번호 사용 기간 및 복잡 도를 기관의 정책에 맞도록 설정
# D03_check.sh --print-sql을 읽기 전용으로 실행한 전체 결과를 사용합니다.
# 기관 최대 일수와 실제 규칙을 검증한 함수 이름 목록을 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- SYSTEM_ owns the system catalog and cannot open a normal database session.
-- Altibase 7.3. Use full catalog visibility. Output policy settings only.
WITH settings AS (
    SELECT USER_NAME,
           CASE WHEN PASSWORD_LIMIT_FLAG = 'T' AND PASSWORD_LIFE_TIME > 0
                    THEN TRIM(TO_CHAR(PASSWORD_LIFE_TIME))
                WHEN PASSWORD_LIMIT_FLAG = 'T' AND PASSWORD_LIFE_TIME = 0
                    THEN 'UNLIMITED'
                WHEN PASSWORD_LIMIT_FLAG = 'F'
                    THEN 'UNLIMITED'
                ELSE 'UNKNOWN' END AS lifetime,
           CASE WHEN PASSWORD_LIMIT_FLAG = 'T'
                    THEN COALESCE(PASSWORD_VERIFY_FUNCTION, 'NONE')
                WHEN PASSWORD_LIMIT_FLAG = 'F'
                    THEN 'NONE'
                ELSE 'UNKNOWN' END AS verify_function
    FROM SYSTEM_.DBA_USERS_
    WHERE USER_TYPE = 'U' AND USER_NAME <> 'SYSTEM_'
)
SELECT 'CIIP:D03:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM settings
UNION ALL
SELECT 'CIIP:D03:ACCOUNT:' || USER_NAME || ':' || lifetime || ':' || verify_function || ':END'
FROM settings
UNION ALL
SELECT 'CIIP:D03:CASE_SENSITIVE:' || TRIM(VALUE1) || ':END'
FROM V$PROPERTY WHERE NAME = 'CASE_SENSITIVE_PASSWORD';
ALTIBASE_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


diagnose_dbms_password_baseline() {
    local snapshot="$1" max_days="$2" functions="$3" counts total failed unknown case_sensitive
    local result="MANUAL" status="수동진단" evidence=""
    local summary="비밀번호 최대 사용 일수, 검증된 복잡도 함수 목록, 전체 SQL 조회 결과를 지정하세요."

    if [[ "$max_days" =~ ^[1-9][0-9]{0,5}$ && -f "$snapshot" && -r "$snapshot" &&
          -f "$functions" && -r "$functions" ]]; then
        if counts="$(CIIP_DAYS="$max_days" awk -F ':' '
            BEGIN { max_days=ENVIRON["CIIP_DAYS"]; bom="\357\273\277" }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                if ($0 !~ /^[[:alnum:]_$#.]+$/ ||
                    $0 ~ /^(NONE|UNKNOWN|NULL|NULL_VERIFY_FUNCTION)$/) invalid=1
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
                if ($3 == "CASE_SENSITIVE") {
                    if (case_seen++ || NF != 5 || $4 !~ /^[01]$/ || $5 != "END") invalid=1
                    case_mode=$4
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
                numeric = ($5 ~ /^[0-9]+([.][0-9]+)?$/ && $5+0 > 0)
                if ($5 == "UNLIMITED" || (numeric && $5+0 > max_days) ||
                    $6 ~ /^(NONE|NULL|NULL_VERIFY_FUNCTION)$/) failed++
                else if (!numeric || !(("function:" $6) in allowed)) unknown++
            }
            END {
                if (invalid || count_rows != 1 || expected != total || !("SYS" in seen)) exit 1
                print total, failed+0, unknown+0, (case_seen ? case_mode : "UNKNOWN")
            }
        ' /dev/fd/3 /dev/fd/4 3< "$functions" 4< "$snapshot")"; then
            read -r total failed unknown case_sensitive <<< "$counts"
            printf -v evidence -- '- 대상: %s개\n- 정책 미충족: %s개\n- 확인 필요: %s개\n- CASE_SENSITIVE_PASSWORD: %s' \
                "$total" "$failed" "$unknown" "$case_sensitive"
            if (( failed )); then
                result="VULNERABLE"
                status="취약"
                summary="사용 기간이 기준을 넘거나 복잡도 확인 함수가 설정되지 않은 계정이 있습니다."
            elif (( ! unknown )) && [[ "$case_sensitive" == 1 ]]; then
                result="GOOD"
                status="양호"
                summary="대상 계정의 사용 기간과 검증 함수가 기관 정책과 일치합니다."
            else
                summary="유효 사용 기간, 복잡도 검증 함수 및 실행 중인 CASE_SENSITIVE_PASSWORD 값을 기관 정책과 대조하세요."
            fi
        else
            summary="SYS를 포함한 전체 계정 집계, 대소문자 구분 설정 및 승인 함수 목록을 확인하세요."
        fi
    fi

    inventory_display "$snapshot" D03 "계정" "$max_days"
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용 기간 및 복잡 도를 기관의 정책에 맞도록 설정"
GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡 도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡 도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 정책 설정"

altibase_check() {
    diagnose_dbms_password_baseline "${CIIP_ALTIBASE_PASSWORD_POLICY_EVIDENCE:-}" \
        "${CIIP_ALTIBASE_PASSWORD_POLICY_MAX_DAYS:-}" \
        "${CIIP_ALTIBASE_PASSWORD_POLICY_APPROVED_FUNCTIONS:-}"
}
altibase_run "$@"
