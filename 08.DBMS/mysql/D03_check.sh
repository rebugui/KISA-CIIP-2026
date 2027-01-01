#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
# @Description : 비밀번호 사용기간 및 복잡도 설정 유무를 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 정책 설정"

# 기관 정책의 최대 사용 일수(CIIP_MYSQL_PASSWORD_MAX_DAYS), 최소 길이(CIIP_MYSQL_PASSWORD_MIN_LENGTH),
# 문자 종류별 최소 개수(CIIP_MYSQL_PASSWORD_MIN_NUMBER_COUNT, _MIN_MIXED_CASE_COUNT,
# _MIN_SPECIAL_CHAR_COUNT; 요구하지 않는 종류는 0)를 지정합니다.
mysql_item_sql() {
    cat <<'SQL'
WITH accounts AS (
    SELECT COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) AS days
    FROM mysql.user
    WHERE account_locked = 'N'
      AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')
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
       COALESCE(symbols,0), unique_entries,
       (SELECT COUNT(*) FROM mysql.user WHERE account_locked = 'N'
          AND plugin NOT IN ('caching_sha2_password','sha256_password','mysql_native_password',
                             'auth_socket','unix_socket','mysql_no_login'))
FROM complexity;
SQL
}

mysql_item_sql57() {
    cat <<'SQL'
SELECT (SELECT COUNT(*) FROM (SELECT COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) AS days
      FROM mysql.user
      WHERE account_locked = 'N'
        AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')) AS accounts),
       (SELECT COUNT(*) FROM (SELECT COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) AS days
      FROM mysql.user
      WHERE account_locked = 'N'
        AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')) AS accounts WHERE days IS NULL OR days = 0),
       (SELECT COALESCE(MAX(days),0) FROM (SELECT COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) AS days
      FROM mysql.user
      WHERE account_locked = 'N'
        AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')) AS accounts),
       CASE WHEN entries=0 THEN 'ABSENT' WHEN entries!=unique_entries THEN 'UNKNOWN'
            ELSE COALESCE(policy,'UNKNOWN') END,
       COALESCE(minimum_length,0), COALESCE(digits,0), COALESCE(letters,0),
       COALESCE(symbols,0), unique_entries,
       (SELECT COUNT(*) FROM mysql.user WHERE account_locked = 'N'
          AND plugin NOT IN ('caching_sha2_password','sha256_password','mysql_native_password',
                             'auth_socket','unix_socket','mysql_no_login'))
FROM (
    SELECT COUNT(*) AS entries, COUNT(DISTINCT setting) AS unique_entries,
           MAX(IF(setting='policy',UPPER(value),NULL)) AS policy,
           MAX(IF(setting='length',value,NULL)) AS minimum_length,
           MAX(IF(setting='number_count',value,NULL)) AS digits,
           MAX(IF(setting='mixed_case_count',value,NULL)) AS letters,
           MAX(IF(setting='special_char_count',value,NULL)) AS symbols
    FROM (SELECT SUBSTRING(LOWER(VARIABLE_NAME), 19) AS setting, VARIABLE_VALUE AS value
          FROM performance_schema.global_variables
          WHERE LEFT(LOWER(VARIABLE_NAME),18) IN ('validate_password.', 'validate_password_')) AS settings
    WHERE setting IN ('policy','length','number_count','mixed_case_count','special_char_count')
) AS complexity;
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# Keep the institution's inputs separate from the server's settings.
password_requirement() {
    local shown
    [[ -n "$2" ]] || return 0
    ciip_display_name shown "$2"
    if [[ "$2" =~ $3 ]]; then
        evidence+=$'\n'"- 기관 $1: $shown$4"
    else
        evidence+=$'\n'"- 기관 $1: $shown (형식 오류)"
    fi
}

diagnose() {
    local max_days="${CIIP_MYSQL_PASSWORD_MAX_DAYS:-}" min_length="${CIIP_MYSQL_PASSWORD_MIN_LENGTH:-}"
    local stats total unlimited longest policy length digits letters symbols entries external mysql_display_submitted
    local min_numbers="${CIIP_MYSQL_PASSWORD_MIN_NUMBER_COUNT:-}" min_mixed="${CIIP_MYSQL_PASSWORD_MIN_MIXED_CASE_COUNT:-}"
    local min_symbols="${CIIP_MYSQL_PASSWORD_MIN_SPECIAL_CHAR_COUNT:-}" count_re='^(0|[1-9][0-9]{0,3})$'
    local classes_ready=0 days_ready=0 length_ready=0 over=0 enforced_digits enforced_letters enforced_symbols below=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="기관의 최대 사용 일수와 최소 비밀번호 길이, 대상 MySQL 조회 권한을 확인하세요."
    if mysql_item_rows stats; then
        mysql_rows_ready=1
        IFS=$'\t' read -r total unlimited longest policy length digits letters symbols entries external <<< "$stats"
        evidence="- 활성 비밀번호 계정: ${total}개"$'\n'"- 사용 기간 무제한: ${unlimited}개"
        evidence+=$'\n'"- 최장 사용 기간: ${longest}일"$'\n'"- 복잡도 정책: ${policy}"
        evidence+=$'\n'"- 최소 길이: ${length}"$'\n'"- 숫자 최소 개수: ${digits}개"
        evidence+=$'\n'"- 대·소문자 각각 최소 개수: ${letters}개"$'\n'"- 특수문자 최소 개수: ${symbols}개"
        evidence+=$'\n'"- 외부 인증 계정 수: ${external:-미확인}"
        password_requirement "최대 사용 기간" "$max_days" '^[1-9][0-9]{0,4}$' 일
        password_requirement "최소 길이" "$min_length" '^[1-9][0-9]{0,3}$' 자
        password_requirement "숫자 최소 개수" "$min_numbers" "$count_re" 개
        password_requirement "대·소문자 각각 최소 개수" "$min_mixed" "$count_re" 개
        password_requirement "특수문자 최소 개수" "$min_symbols" "$count_re" 개
        mysql_details evidence "계정" "SELECT CONCAT(User, '@', Host, ': ', plugin, ', 사용 기간 ',
                IF(plugin IN ('auth_socket','unix_socket','mysql_no_login'), '해당 없음 (비밀번호를 쓰지 않음)',
                   IF(plugin NOT IN ('caching_sha2_password','sha256_password','mysql_native_password'), '외부 인증 정책 확인 필요',
                      IF(COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime) = 0, '무제한',
                         CONCAT(COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime), '일')))))
            FROM mysql.user WHERE account_locked = 'N' ORDER BY User, Host"
        if (( total > 0 )); then
            if [[ "$max_days" =~ ^[1-9][0-9]{0,4}$ ]]; then days_ready=1; fi
            if [[ "$min_length" =~ ^[1-9][0-9]{0,3}$ ]]; then length_ready=1; fi
            # 사용 기간 무제한(미설정)은 기관 최대 사용 일수를 넘긴 것으로 봅니다. 기준이 없으면 판정하지 않습니다.
            if (( days_ready && unlimited > 0 )); then over=1; fi
            if (( days_ready )) && (( longest > 10#$max_days )); then over=1; fi
            # LOW 정책은 길이만 검사하므로 문자 종류별 설정값은 적용되지 않습니다.
            enforced_digits=$digits enforced_letters=$letters enforced_symbols=$symbols
            if [[ "$policy" == LOW ]]; then enforced_digits=0 enforced_letters=0 enforced_symbols=0; fi
            if [[ "$min_numbers" =~ $count_re && "$min_mixed" =~ $count_re && "$min_symbols" =~ $count_re ]]; then
                classes_ready=1
            fi
            if [[ "$policy" =~ ^(LOW|MEDIUM|STRONG)$ ]] && (( entries == 5 )); then
                if (( length_ready )) && (( length < 10#$min_length )); then below=1; fi
                # 유효하게 입력한 문자 종류 기준은 개별로도 미달을 확정합니다.
                if [[ "$min_numbers" =~ $count_re ]] && (( enforced_digits < 10#$min_numbers )); then below=1; fi
                if [[ "$min_mixed" =~ $count_re ]] && (( enforced_letters < 10#$min_mixed )); then below=1; fi
                if [[ "$min_symbols" =~ $count_re ]] && (( enforced_symbols < 10#$min_symbols )); then below=1; fi
            fi
            if (( over || below )); then
                result="VULNERABLE"; status="취약"
                summary="비밀번호 사용 기간 또는 복잡도가 지정된 정책을 충족하지 않습니다."
            elif [[ ! "$policy" =~ ^(LOW|MEDIUM|STRONG)$ ]] || (( entries != 5 )); then
                summary="서버 복잡도 정책의 전체 설정이나 외부 정책을 확인하세요."
            elif (( ! days_ready || ! length_ready )); then
                summary="현재 설정을 기관 정책과 대조하세요. 자동 판정하려면 CIIP_MYSQL_PASSWORD_MAX_DAYS와 CIIP_MYSQL_PASSWORD_MIN_LENGTH를 1 이상의 정수로 지정하세요."
            elif (( ! classes_ready )); then
                summary="현재 복잡도 설정을 기관 정책과 대조하세요. 자동 판정하려면 CIIP_MYSQL_PASSWORD_MIN_NUMBER_COUNT, CIIP_MYSQL_PASSWORD_MIN_MIXED_CASE_COUNT, CIIP_MYSQL_PASSWORD_MIN_SPECIAL_CHAR_COUNT를 0 이상의 정수로 모두 지정하세요."
            elif [[ "${external:-}" == 0 ]]; then
                result="GOOD"; status="양호"
                summary="대상 계정의 사용 기간 및 MySQL 복잡도 설정이 지정된 기준에 부합합니다."
            else
                summary="외부 인증 계정의 비밀번호 정책을 확인하세요."
            fi
        fi
    else
        evidence="- 비밀번호 사용 기간·복잡도: 확인 불가 (유효한 조회 결과 없음)"
    fi
    if ! command -v mysql >/dev/null 2>&1; then evidence+=$'\n- mysql: 명령 없음'; fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
