#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-26
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
# @Description : 감사 로깅 활성화로 보안 이벤트 추적
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-26"
ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

mysql_item_sql() { mysql_audit_sql; }

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# CIIP_MYSQL_AUDIT_POLICY_REVIEW는 실제 기록 생성, 필수 이벤트 및 보존을
# 기관 정책과 대조한 결과입니다. MATCH, GAP 또는 UNKNOWN을 지정합니다.
diagnose() {
    local stats general slow audit destination sql_log_off
    local policy="${CIIP_MYSQL_AUDIT_POLICY_REVIEW:-UNKNOWN}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실행 중인 MySQL의 감사 설정과 기관 정책 적용 증적을 확인하세요."
    if stats="$(mysql_item_rows)" &&
        [[ "$stats" =~ ^([01])$'\t'([01])$'\t'([01])$'\t'([A-Z,]+)$'\t'([01])$ ]]; then
        mysql_rows_ready=1
        general="${BASH_REMATCH[1]}"
        slow="${BASH_REMATCH[2]}"
        audit="${BASH_REMATCH[3]}"
        destination="${BASH_REMATCH[4]}"
        sql_log_off="${BASH_REMATCH[5]}"
        evidence="- 일반 로그: ${general}"$'\n'"- 느린 쿼리 로그: ${slow}"
        evidence+=$'\n'"- 감사 플러그인 활성: ${audit}"$'\n'"- 로그 출력 대상: ${destination}"
        evidence+=$'\n'"- 전역 sql_log_off: ${sql_log_off}"
        if [[ -n "${CIIP_MYSQL_AUDIT_POLICY_REVIEW:-}" ]]; then
            local shown
            ciip_display_name shown "$policy"
            evidence+=$'\n'"- 담당자 검토 (감사 정책): $shown"
            case "$policy" in
                MATCH) evidence+=" (충족)" ;;
                GAP) evidence+=" (미충족)" ;;
                UNKNOWN) evidence+=" (미확인)" ;;
                *) evidence+=" (형식 오류)" ;;
            esac
        fi
        if [[ "$policy" == GAP ]]; then
            result="VULNERABLE"
            status="취약"
            summary="필수 감사 이벤트, 기록 생성 또는 보존에서 기관 정책 미충족을 확인했습니다."
        elif [[ "$policy" == MATCH ]] && (( audit || (general && !sql_log_off) )); then
            result="GOOD"
            status="양호"
            summary="활성화된 로그 구성과 기관 감사 정책 적용을 확인했습니다."
        elif (( general && sql_log_off && !audit )); then
            summary="전역 sql_log_off 설정으로 새 세션의 일반 로그가 기본적으로 기록되지 않습니다. 별도 감사 기록과 보존을 확인하세요."
        else
            summary="필수 이벤트의 실제 기록과 보존을 확인하세요. 외부 감사 저장소를 사용하는 경우 해당 증적도 확인하세요."
        fi
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="- mysql: 명령 없음"$'\n'"- 로그 및 감사 플러그인: 확인 불가"
        else
            evidence="- 로그 및 감사 플러그인: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
