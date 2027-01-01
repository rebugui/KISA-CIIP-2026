#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 원격에서 DB 서버로의 접속 제한
# @Description : 지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

mysql_item_sql() {
    cat <<'SQL'
SELECT CONCAT_WS('|', @@GLOBAL.skip_networking, @@GLOBAL.bind_address,
    COALESCE(@@GLOBAL.admin_address, ''),
    EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
            WHERE PLUGIN_NAME = 'mysqlx' AND PLUGIN_STATUS = 'ACTIVE'),
    COALESCE((SELECT VARIABLE_VALUE FROM performance_schema.global_variables
              WHERE VARIABLE_NAME = 'mysqlx_bind_address'), ''),
    (SELECT COUNT(*) FROM mysql.user WHERE account_locked = 'N' AND Host IN ('%', '')),
    -- localhost나 IP 하나로 제한하지 않은 활성 계정
    (SELECT COUNT(*) FROM mysql.user WHERE account_locked = 'N' AND Host <> 'localhost'
        AND Host NOT REGEXP '^([0-9]{1,3}[.]){3}[0-9]{1,3}$'
        AND Host NOT REGEXP '^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*$'));
SQL
}

mysql_item_sql57() { mysql_item_sql | sed "s/COALESCE(@@GLOBAL.admin_address, ''),/'',/"; }

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

local_bind() {
    local value="$1" address colons
    local expanded_loopback='^(0{1,4}:){7}0{0,3}1$'
    local compressed_loopback='^(0{1,4}(:0{1,4})*)?::(0{1,4}:)*0{0,3}1$'
    local -a addresses
    [[ -n "$value" && "$value" != *, && "$value" != ,* && "$value" != *,,* ]] || return 1
    IFS=, read -r -a addresses <<< "$value"
    for address in "${addresses[@]}"; do
        if [[ "$address" == localhost || "$address" =~ ^127(\.[0-9]{1,3}){3}$ || "$address" =~ $expanded_loopback ]]; then
            continue
        fi
        colons="${address//[^:]/}"
        [[ "$address" =~ $compressed_loopback && ${#colons} -le 7 ]] || return 1
    done
}

diagnose() {
    local stats skip bind admin x_active x_bind wildcard broad exposure=0 admin_exposure=0 unresolved=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL의 일반·관리·X 프로토콜 리스너와 접근 정책을 확인하세요."
    local mysql_display_submitted=0
    if mysql_item_rows stats &&
        [[ "$stats" =~ ^([01])\|([^\|[:cntrl:]]+)\|([^\|[:cntrl:]]*)\|([01])\|([^\|[:cntrl:]]*)\|([0-9]{1,9})(\|([0-9]{1,9}))?$ ]]; then
        mysql_rows_ready=1
        skip="${BASH_REMATCH[1]}"
        bind="${BASH_REMATCH[2]}"
        admin="${BASH_REMATCH[3]}"
        x_active="${BASH_REMATCH[4]}"
        x_bind="${BASH_REMATCH[5]}"
        wildcard=$((10#${BASH_REMATCH[6]}))
        broad="${BASH_REMATCH[8]}"
        if [[ "$skip" == 0 ]] && ! local_bind "$bind"; then exposure=1; fi
        if [[ -n "$admin" ]] && ! local_bind "$admin"; then admin_exposure=1; fi
        # skip_networking closes the X Plugin TCP port as well.
        if [[ "$x_active" == 1 && "$skip" == 0 ]]; then
            if [[ -z "$x_bind" ]]; then
                unresolved=1
            elif ! local_bind "$x_bind"; then
                exposure=1
            fi
        fi
        evidence="- 비루프백 일반·X 리스너 (1이면 확인됨): ${exposure}"
        evidence+=$'\n'"- 비루프백 관리 리스너 (1이면 확인됨): ${admin_exposure}"
        evidence+=$'\n'"- 리스너 추가 확인 필요 (1이면 필요): ${unresolved}"
        evidence+=$'\n'"- 모든 호스트 허용 활성 계정: ${wildcard}개"
        if [[ -n "$broad" ]]; then evidence+=$'\n'"- 특정 IP 하나로 제한하지 않은 활성 계정: ${broad}개"; fi
        evidence+=$'\n'"- skip_networking: ${skip}"$'\n'"- bind_address: ${bind}"$'\n'"- admin_address: ${admin:-미지정}"
        evidence+=$'\n'"- X 플러그인 활성: ${x_active}"$'\n'"- mysqlx_bind_address: ${x_bind:-미지정}"
        mysql_details evidence "계정과 허용 호스트" "SELECT CONCAT(User, '@', Host, IF(Host = '', ' (모든 호스트)', '')) FROM mysql.user WHERE account_locked = 'N' ORDER BY User, Host"
        if (( exposure && wildcard )); then
            result="VULNERABLE"
            status="취약"
            summary="MySQL 설정에 비루프백 일반 또는 X 리스너와 모든 호스트를 허용하는 활성 계정이 함께 있습니다."
        elif (( admin_exposure )); then
            summary="비루프백 관리 리스너에 대한 SERVICE_CONNECTION_ADMIN 유효 권한과 허용 접속 경로를 확인하세요."
        elif (( ! exposure && ! unresolved )); then
            result="GOOD"
            status="양호"
            summary="확인한 MySQL 리스너가 비활성화되어 있거나 루프백으로 제한됩니다."
        elif (( ! unresolved )) && [[ "$broad" == 0 ]]; then
            result="GOOD"
            status="양호"
            summary="모든 활성 계정의 접속 위치가 localhost 또는 지정된 IP로 제한됩니다."
        else
            summary="실제 원격 경로와 허용 호스트, 방화벽 접근 정책을 확인하세요."
        fi
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="- mysql: 명령 없음"$'\n'"- 리스너 주소·허용 호스트: 확인 불가"
        else
            evidence="- 리스너 주소·허용 호스트: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
