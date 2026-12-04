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
diagnose() {
    local max_days="${CIIP_MYSQL_PASSWORD_MAX_DAYS:-}" min_length="${CIIP_MYSQL_PASSWORD_MIN_LENGTH:-}"
    local stats variables complexity total noncompliant
    local result="MANUAL" status="수동진단" evidence=""
    local summary="기관의 최대 사용 일수와 최소 비밀번호 길이, 대상 MySQL 조회 권한을 확인하세요."
    if [[ "$max_days" =~ ^[1-9][0-9]{0,4}$ && "$min_length" =~ ^[1-9][0-9]{0,3}$ ]] &&
       stats="$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "
           SELECT COUNT(*),
                  COUNT(CASE WHEN COALESCE(password_lifetime, @@GLOBAL.default_password_lifetime)
                                  NOT BETWEEN 1 AND $max_days THEN 1 END)
           FROM mysql.user
           WHERE account_locked = 'N'
             AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')
             AND user NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
       " 2>/dev/null)" && [[ "$stats" =~ ^([0-9]{1,9})$'\t'([0-9]{1,9})$ ]]; then
        total=$((10#${BASH_REMATCH[1]}))
        noncompliant=$((10#${BASH_REMATCH[2]}))
        if (( total && noncompliant <= total )); then
            evidence="활성 비밀번호 계정 ${total}개, 기간 기준 미충족 ${noncompliant}개"
            summary="활성 복잡도 정책을 확인하세요."
            complexity="UNKNOWN"
            if variables="$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "SHOW GLOBAL VARIABLES LIKE 'validate_password%'" 2>/dev/null)"; then
                complexity="$(awk -F '\t' -v minimum="$min_length" '
                    $1 ~ /^validate_password[._]/ {
                        key=substr($1, 19)
                        if (key in values) duplicate=1
                        values[key]=$2
                    }
                    END {
                        if (duplicate) {print "UNKNOWN"; exit}
                        policy=toupper(values["policy"])
                        if (policy == "") {print "ABSENT"; exit}
                        if (policy == "LOW") {print "GAP"; exit}
                        if (policy != "MEDIUM" && policy != "STRONG") {print "UNKNOWN"; exit}
                        if (values["length"] !~ /^[0-9]+$/ ||
                            values["number_count"] !~ /^[0-9]+$/ ||
                            values["mixed_case_count"] !~ /^[0-9]+$/ ||
                            values["special_char_count"] !~ /^[0-9]+$/) {print "UNKNOWN"; exit}
                        print (values["length"]+0 >= minimum && values["number_count"]+0 > 0 &&
                               values["mixed_case_count"]+0 > 0 && values["special_char_count"]+0 > 0) ?
                              "MATCH" : "GAP"
                    }
                ' <<< "$variables")"
            fi
            evidence+=". 복잡도 검사 ${complexity}"
            if (( noncompliant )) || [[ "$complexity" == GAP ]]; then
                result="VULNERABLE"
                status="취약"
                summary="비밀번호 사용 기간 또는 복잡도가 지정된 정책을 충족하지 않습니다."
            elif [[ "$complexity" == MATCH ]]; then
                result="GOOD"
                status="양호"
                summary="대상 계정의 사용 기간 및 MySQL 복잡도 설정이 지정된 기준에 부합합니다."
            elif [[ "$complexity" == ABSENT ]]; then
                summary="MySQL 내부 검증 설정을 확인하지 못했습니다. 외부에서 적용하는 복잡도 정책이 있는지 확인하세요."
            fi
        fi
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ ! "$max_days" =~ ^[1-9][0-9]{0,4}$ || ! "$min_length" =~ ^[1-9][0-9]{0,3}$ ]]; then
            evidence="기관의 최대 사용 일수 또는 최소 비밀번호 길이가 없거나 입력 범위를 벗어났습니다."
        elif ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 서버 설정을 조회하지 못했습니다."
        else
            evidence="비밀번호 사용 기간·복잡도 판정에 필요한 조회 결과를 확보하지 못했습니다."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "MySQL password expiration and validation settings" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
