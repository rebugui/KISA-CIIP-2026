#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-05
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 비밀번호 재사용에 대한 제약 설정
# @Description : 비밀번호 변경 시 이전 비밀번호를 재사용할 수 없도록 비밀번호 제약 설정이 되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_password_reuse_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
-- Resolve DEFAULT before applying Oracle reuse semantics.
WITH configured_limits AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN LIMIT END) AS reuse_time,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN LIMIT END) AS reuse_max
    FROM SYS.DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_REUSE_TIME', 'PASSWORD_REUSE_MAX')
    GROUP BY PROFILE
), account_limits AS (
    SELECT CASE WHEN u.AUTHENTICATION_TYPE <> 'PASSWORD' THEN 'UNKNOWN'
                WHEN p.reuse_time = 'DEFAULT' THEN d.reuse_time ELSE p.reuse_time END AS reuse_time,
           CASE WHEN u.AUTHENTICATION_TYPE <> 'PASSWORD' THEN 'UNKNOWN'
                WHEN p.reuse_max = 'DEFAULT' THEN d.reuse_max ELSE p.reuse_max END AS reuse_max
    FROM SYS.DBA_USERS u
    LEFT JOIN configured_limits p ON p.PROFILE = u.PROFILE
    LEFT JOIN configured_limits d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE <> 'NONE'
      AND (u.ACCOUNT_STATUS NOT LIKE '%LOCKED%' OR u.ACCOUNT_STATUS LIKE '%LOCKED(TIMED)%')
), normalized AS (
    SELECT reuse_time, reuse_max,
           CASE WHEN REGEXP_LIKE(reuse_time, '^([0-9]+([.,][0-9]+)?|[.,][0-9]+)$')
                THEN NVL(TO_NUMBER(REGEXP_SUBSTR(reuse_time, '^[0-9]+')), 0) END AS days,
           CASE WHEN REGEXP_LIKE(reuse_max, '^[0-9]+$')
                THEN TO_NUMBER(reuse_max) END AS changes
    FROM account_limits
), classified AS (
    SELECT CASE
        WHEN reuse_time = 'UNLIMITED' AND reuse_max = 'UNLIMITED' THEN 'UNRESTRICTED'
        -- Any configured positive limit restricts reuse.
        WHEN (changes > 0 OR (REGEXP_LIKE(reuse_time, '^[0-9]*([.,][0-9]+)?$') AND REGEXP_LIKE(reuse_time, '[1-9]')))
          AND (reuse_time = 'UNLIMITED' OR days IS NOT NULL)
          AND (reuse_max = 'UNLIMITED' OR changes IS NOT NULL) THEN 'RESTRICTED'
        WHEN days IS NOT NULL AND changes IS NOT NULL THEN 'UNRESTRICTED'
        WHEN days = 0 AND reuse_max = 'UNLIMITED' THEN 'UNRESTRICTED'
        WHEN changes = 0 AND reuse_time = 'UNLIMITED' THEN 'UNRESTRICTED'
        ELSE 'UNKNOWN'
    END AS policy
    FROM normalized
)
SELECT 'CIIP:D05:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'UNRESTRICTED' THEN 1 END))) ||
       ':END' AS CIIP_EVIDENCE
FROM classified;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-05
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_password_reuse_inventory
    exit 0
fi

# Validate a read-only account-policy aggregate from the target database.

diagnose_dbms_password_policy() {
    local snapshot="$1" inventory="$2" policy="$3" stats total limited unlimited unknown
    local result="MANUAL" status="수동진단" evidence="- ${policy} 적용 계정: 확인 불가"
    local summary="대상 DB에서 ${inventory}을 읽기 전용으로 실행하고 전체 조회 결과를 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if stats="$(CIIP_CODE="${ITEM_ID//-/}" CIIP_BOM=$'\xef\xbb\xbf' awk -F ':' '
            BEGIN { item=ENVIRON["CIIP_CODE"]; bom=ENVIRON["CIIP_BOM"] }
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
            evidence="- 대상 계정: ${total}개"$'\n'"- ${policy} 적용 계정: ${limited}개"$'\n'"- 기준 미충족 계정: ${unlimited}개"$'\n'"- 확인 필요 계정: ${unknown}개"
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

    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-05"
ITEM_NAME="비밀번호 재사용에 대한 제약 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="비밀번호 재사용 제약 설정 적용 여부를 점검하여 비밀번호 변경 시 이전 비밀번호 재사용을 제약하여 형식적인 비밀번호 변경을 원천적으로 차단하기 위함"
GUIDELINE_THREAT="비밀번호 재사용 제약 설정이 적용되어 있지 않을 경우 비밀번호 변경 전 사용했던 비밀번호를 재사용함으로써 비인가자의 계정 비밀번호 추측 공격에 대한 시간을 더 많이 허용하여 비밀번호 유출 위험이 증가함"
GUIDELINE_CRITERIA_GOOD="비밀번호 재사용 제한 설정을 적용한 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 재사용 제한 설정을 적용하지 않은 경우"
GUIDELINE_REMEDIATION="PASSWORD _REUSE _TIME, PASSWORD _REUSE _MAX 파라미터 설정"

diagnose() (
    local snapshot
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_password_reuse_inventory > "$snapshot"; then
            diagnose_dbms_password_policy "$snapshot" "이 항목의 비밀번호 재사용 조회문" "비밀번호 재사용 제한"
            return
        fi
    fi
    diagnose_dbms_password_policy "" "이 항목의 비밀번호 재사용 조회문" "비밀번호 재사용 제한"
)

diagnose
