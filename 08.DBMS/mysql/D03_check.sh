#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 비밀번호사용기간및복잡도를기관의정책에맞도록설정
# @Description : 비밀번호 사용기간 및 복잡도 설정 유무를 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-03"
ITEM_NAME="비밀번호사용기간및복잡도를기관의정책에맞도록설정"
SEVERITY="중"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡 도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡 도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 정책 설정"

# 기관 정책의 최대 사용 일수와 최소 비밀번호 길이를 지정합니다.
mysql_item_sql() {
    cat <<'SQL'
WITH accounts AS (
    SELECT COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) AS days
    FROM mysql.user
    WHERE account_locked = 'N'
      AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')
      AND User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
), settings AS (
    SELECT SUBSTRING(LOWER(VARIABLE_NAME), 19) AS setting, VARIABLE_VALUE AS value
    FROM performance_schema.global_variables
    WHERE LEFT(LOWER(VARIABLE_NAME),18) IN ('validate_password.', 'validate_password_')
), complexity AS (
    SELECT COUNT(*) AS entries, COUNT(DISTINCT setting) AS unique_entries,
           MAX(IF(setting='policy',UPPER(value),NULL)) AS policy,
           MAX(IF(setting='length',value,NULL)) AS minimum_length,
           MAX(IF(setting='number_count',value,NULL)) AS digits,
           MAX(IF(setting='mixed_case_count',value,NULL)) AS letters,
           MAX(IF(setting='special_char_count',value,NULL)) AS symbols
    FROM settings WHERE setting IN ('policy','length','number_count','mixed_case_count','special_char_count')
)
SELECT (SELECT COUNT(*) FROM accounts),
       (SELECT COUNT(*) FROM accounts WHERE days IS NULL OR days = 0),
       (SELECT COALESCE(MAX(days),0) FROM accounts),
       CASE WHEN entries=0 THEN 'ABSENT' WHEN entries!=unique_entries THEN 'UNKNOWN'
            ELSE COALESCE(policy,'UNKNOWN') END,
       COALESCE(minimum_length,0), COALESCE(digits,0), COALESCE(letters,0),
       COALESCE(symbols,0), unique_entries FROM complexity;
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

diagnose() {
    local max_days="${CIIP_MYSQL_PASSWORD_MAX_DAYS:-}" min_length="${CIIP_MYSQL_PASSWORD_MIN_LENGTH:-}"
    local stats total unlimited longest policy length digits letters symbols entries
    local result="MANUAL" status="수동진단" evidence=""
    local summary="기관의 최대 사용 일수와 최소 비밀번호 길이, 대상 MySQL 조회 권한을 확인하세요."
    if stats=$(mysql_item_rows); then
        mysql_rows_ready=1
        IFS=$'\t' read -r total unlimited longest policy length digits letters symbols entries <<< "$stats"
        evidence="활성 비밀번호 계정 ${total}개, 사용기간 무제한 ${unlimited}개, 최장 사용기간 ${longest}일, 복잡도 정책 ${policy}, 최소 길이 ${length}"
        if [[ "$max_days" =~ ^[1-9][0-9]{0,4}$ && "$min_length" =~ ^[1-9][0-9]{0,3}$ ]] && (( total > 0 )); then
            if (( unlimited > 0 || longest > 10#$max_days )) || [[ "$policy" == LOW ]] ||
               { [[ "$policy" == MEDIUM || "$policy" == STRONG ]] && (( entries == 5 && (length < 10#$min_length || !digits || !letters || !symbols) )); }; then
                result="VULNERABLE"; status="취약"
                summary="비밀번호 사용 기간 또는 복잡도가 지정된 정책을 충족하지 않습니다."
            elif [[ "$policy" == MEDIUM || "$policy" == STRONG ]] && (( entries == 5 )); then
                result="GOOD"; status="양호"
                summary="대상 계정의 사용 기간 및 MySQL 복잡도 설정이 지정된 기준에 부합합니다."
            else
                summary="서버 복잡도 정책의 전체 설정이나 외부 정책을 확인하세요."
            fi
        fi
    else
        evidence="비밀번호 사용 기간·복잡도 판정에 필요한 조회 결과를 확보하지 못했습니다."
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "MySQL password expiration and validation settings" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
