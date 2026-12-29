#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | Tibero | D-09 | 일정 횟수의 로그인 실패 시 이에 대한 잠금 정책 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Tibero. Resolve inherited DEFAULT limits for database password accounts.
WITH configured_limits AS (
    SELECT PROFILE, CASE WHEN COUNT(*) = 1 THEN MAX("LIMIT") END AS attempts
    FROM DBA_PROFILES
    WHERE RESOURCE_NAME = 'FAILED_LOGIN_ATTEMPTS' AND RESOURCE_TYPE = 'PASSWORD'
    GROUP BY PROFILE
), account_limits AS (
    SELECT CASE WHEN p.attempts = 'DEFAULT' THEN d.attempts ELSE p.attempts END AS attempts
    FROM DBA_USERS u
    LEFT JOIN configured_limits p ON p.PROFILE = COALESCE(u.PROFILE, 'DEFAULT')
    LEFT JOIN configured_limits d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
)
SELECT 'CIIP:D09:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN REGEXP_LIKE(attempts, '^[1-9][0-9]*$') THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN attempts = 'UNLIMITED' THEN 1 END))) || ':END'
       AS CIIP_EVIDENCE
FROM account_limits;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


# Validate a read-only account-policy aggregate from the target database.

diagnose_dbms_password_policy() {
    local snapshot="$1" inventory="$2" policy="$3" stats total limited unlimited unknown
    local result="MANUAL" status="수동진단" evidence="- ${policy}: 집계 확인 불가"
    local summary="대상 DB에서 ${inventory}을 읽기 전용으로 실행하고 전체 조회 결과를 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if stats="$(CIIP_ITEM="${ITEM_ID//-/}" awk -F ':' '
            BEGIN { item=ENVIRON["CIIP_ITEM"]; bom="\357\273\277" }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == item {
                if (NF != 7 || $3 != "COUNT" || $7 != "END" || seen++) invalid=1
                for (i=4; i<=6; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                }
                total=$4+0; limited=$5+0; unlimited=$6+0
            }
            END {
                if (invalid || seen != 1 || !total || limited+unlimited > total) exit 1
                printf "%.0f %.0f %.0f %.0f\n", total, limited, unlimited, total-limited-unlimited
            }
        ' < "$snapshot")"; then
            read -r total limited unlimited unknown <<< "$stats"
            printf -v evidence -- '- 대상: %s개\n- %s: %s개\n- 기준 미충족: %s개\n- 확인 필요: %s개' \
                "$total" "$policy" "$limited" "$unlimited" "$unknown"
            if (( unlimited )); then
                result="VULNERABLE"
                status="취약"
                summary="${policy} 정책 기준을 충족하지 않는 대상 계정을 확인했습니다."
            elif (( unknown )); then
                summary="일부 계정의 ${policy} 정책을 확인할 수 없습니다."
            else
                result="GOOD"
                status="양호"
                summary="조회한 모든 대상 계정에 ${policy} 정책이 적용됩니다."
            fi
        else
            summary="조회 결과의 행 수와 ${policy} 집계를 확인하세요."
        fi
    fi

    if [[ -n "${total:-}" ]]; then evidence+=$'\n- 계정 명세: 이름은 제출 자료에 없음'; fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-09"
ITEM_NAME="일정 횟수의 로그인 실패 시 이에 대한 잠금 정책 설정"
GUIDELINE_PURPOSE="일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함"
GUIDELINE_THREAT="일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인 시도 횟수를 제한하는 값을 설정한 경우"
GUIDELINE_CRITERIA_BAD="로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="로그인 시도 횟수 제한 값 설정"

dbms_check() {
    diagnose_dbms_password_policy "${CIIP_TIBERO_LOGIN_LIMIT_EVIDENCE:-}" 'D09_check.sh --print-sql 출력 SQL' "로그인 실패 횟수 제한"
}
tibero_run "$@"
