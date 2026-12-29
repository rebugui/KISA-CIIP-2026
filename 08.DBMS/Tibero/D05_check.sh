#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | Tibero | D-05 | 비밀번호 재사용에 대한 제약 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Tibero 6/7. Resolve DEFAULT for both reuse resources before evaluation.
WITH configured_limits AS (
    SELECT PROFILE,
           CASE WHEN COUNT(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN 1 END) = 1
                THEN MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN "LIMIT" END)
           END AS reuse_time,
           CASE WHEN COUNT(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN 1 END) = 1
                THEN MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN "LIMIT" END)
           END AS reuse_max
    FROM DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_REUSE_TIME', 'PASSWORD_REUSE_MAX')
    GROUP BY PROFILE
), account_limits AS (
    SELECT CASE WHEN p.reuse_time = 'DEFAULT' THEN d.reuse_time ELSE p.reuse_time END AS reuse_time,
           CASE WHEN p.reuse_max = 'DEFAULT' THEN d.reuse_max ELSE p.reuse_max END AS reuse_max
    FROM DBA_USERS u
    LEFT JOIN configured_limits p ON p.PROFILE = COALESCE(u.PROFILE, 'DEFAULT')
    LEFT JOIN configured_limits d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
), classified AS (
    SELECT CASE
        WHEN reuse_time = 'UNLIMITED' AND reuse_max = 'UNLIMITED' THEN 'UNRESTRICTED'
        WHEN (reuse_time = 'UNLIMITED' OR
              REGEXP_LIKE(reuse_time, '^([1-9][0-9]*([.][0-9]+)?|0?[.]0*[1-9][0-9]*)$'))
         AND (reuse_max = 'UNLIMITED' OR REGEXP_LIKE(reuse_max, '^[1-9][0-9]*$')) THEN 'RESTRICTED'
        ELSE 'UNKNOWN'
    END AS policy
    FROM account_limits
)
SELECT 'CIIP:D05:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'UNRESTRICTED' THEN 1 END))) ||
       ':END' AS CIIP_EVIDENCE
FROM classified;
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

ITEM_ID="D-05"
ITEM_NAME="비밀번호 재사용에 대한 제약 설정"
GUIDELINE_PURPOSE="비밀번호 재사용 제약 설정 적용 여부를 점검하여 비밀번호 변경 시 이전 비밀번호 재사용을 제약하여 형식적인 비밀번호 변경을 원천적으로 차단하기 위함"
GUIDELINE_THREAT="비밀번호 재사용 제약 설정이 적용되어 있지 않을 경우 비밀번호 변경 전 사용했던 비밀번호를 재사용함으로써 비인가자의 계정 비밀번호 추측 공격에 대한 시간을 더 많이 허용하여 비밀번호 유출 위험이 증가함"
GUIDELINE_CRITERIA_GOOD="비밀번호 재사용 제한 설정을 적용한 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 재사용 제한 설정을 적용하지 않은 경우"
GUIDELINE_REMEDIATION="PASSWORD _REUSE _TIME, PASSWORD _REUSE _MAX 파라미터 설정"

dbms_check() {
    diagnose_dbms_password_policy "${CIIP_TIBERO_PASSWORD_REUSE_EVIDENCE:-}" 'D05_check.sh --print-sql 출력 SQL' "비밀번호 재사용 제한"
}
tibero_run "$@"
