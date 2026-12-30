#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-25
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : Oracle 보안패치 적용 현황 및 최신 버전 사용 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_patch_version_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
SELECT DISTINCT 'CIIP:D25:VERSION:SYS:' || version_full || ':END'
FROM sys.gv_$instance;
ORACLE_SQL
}

# version_full exists from 18c. The older column has no patch level, so it is shown only.
query_base_version() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
SELECT DISTINCT 'CIIP:D25BASE:' || version || ':END' FROM sys.gv_$instance;
ORACLE_SQL
}

query_patch_status_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH latest_actions AS (
    SELECT action, status,
           DENSE_RANK() OVER (PARTITION BY patch_uid ORDER BY action_time DESC NULLS LAST, install_id DESC) AS latest
    FROM sys.dba_registry_sqlpatch
)
SELECT 'CIIP:D25:PATCH:SYS:' ||
       COUNT(CASE WHEN latest = 1 AND (status IS NULL OR status <> 'SUCCESS') THEN 1 END) || ':' ||
       COUNT(CASE WHEN latest = 1 AND status = 'SUCCESS' AND (action IS NULL OR action <> 'APPLY') THEN 1 END) || ':END'
FROM latest_actions
HAVING COUNT(*) > 0;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-25
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_patch_version_inventory
    query_patch_status_inventory
    exit 0
fi

ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

diagnose() {
    local approved="${CIIP_ORACLE_APPROVED_BUILD:-}"
    local output versions patch version count="" non_apply=""
    local number='(0|[1-9][0-9]{0,14})'
    local sys_version=false sys_patch=false
    local result="MANUAL" status="수동진단" evidence="- 실행 빌드: 확인 불가"
    local summary="실행 중인 인스턴스의 전체 빌드 번호를 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_patch_version_inventory)"; then
        versions="$(awk '/^CIIP:D25:VERSION:/{print}' <<< "$output")"
        if [[ "$versions" =~ ^CIIP:D25:VERSION:(SYS:)?([0-9]+(\.[0-9]+){4}):END$ ]]; then
            version="${BASH_REMATCH[2]}"
            [[ -z "${BASH_REMATCH[1]}" ]] || sys_version=true
            evidence="- 실행 빌드: ${version}"
            if [[ "$sys_version" == false ]]; then evidence+=$'\n- 구형 증적의 실행 빌드 조회 소유자: 확인 불가'; fi
            summary="벤더 권고와 대조한 승인 빌드 및 SQL 패치 적용 이력을 확인하세요."
            if output="$(run_oracle_sql query_patch_status_inventory)"; then
                patch="$(awk '/^CIIP:D25:PATCH:/{print}' <<< "$output")"
            else
                patch=""
            fi
            if [[ "$patch" =~ ^CIIP:D25:PATCH:(SYS:)?${number}:${number}:END$ ]]; then
                count="${BASH_REMATCH[2]}"
                non_apply="${BASH_REMATCH[3]}"
                [[ -z "${BASH_REMATCH[1]}" ]] || sys_patch=true
                evidence+=$'\n'"- 패치별 최신 SQL 작업의 비성공 기록: ${count}건"$'\n'"- 성공한 롤백 등 적용 이외 작업: ${non_apply}건"
                if [[ "$sys_patch" == false ]]; then evidence+=$'\n- 구형 증적의 패치 조회 소유자: 확인 불가'; fi
            elif [[ "$patch" =~ ^CIIP:D25:PATCH:${number}:END$ ]]; then
                count="${BASH_REMATCH[1]}"
                evidence+=$'\n'"- 패치별 최신 SQL 작업의 비성공 기록: ${count}건"$'\n- 구형 증적의 적용·롤백 구분: 없음'
            else
                count=""
                evidence+=$'\n- SQL 패치 이력: 조회 불가 또는 적용 기록 없음'
            fi

            if [[ "$approved" =~ ^[0-9]+(\.[0-9]+){4}$ ]]; then
                evidence+=$'\n'"- 기관 승인 빌드: ${approved}"
            fi
            if [[ "${count:-0}" != 0 ]]; then
                summary="비성공 SQL 패치 작업이 있습니다. 벤더 권고 패치 ID, 적용·롤백 로그 및 대체 패치 인벤토리로 현재 적용 상태를 확인하세요."
            elif [[ "${non_apply:-0}" != 0 ]]; then
                summary="패치별 최신 작업에 성공한 롤백 등 적용 이외 작업이 있습니다. 벤더 보안 권고와 대체 패치의 실제 적용 상태를 확인하세요."
            elif [[ "$approved" =~ ^[0-9]+(\.[0-9]+){4}$ && "$version" != "$approved" ]]; then
                summary="실행 빌드와 기관 승인 빌드가 다릅니다. 대상 버전의 벤더 보안 권고와 현재 패치 인벤토리에서 필수 패치 및 대체 패치 적용 여부를 확인하세요."
            elif [[ "$sys_version" == false || ( -n "$count" && "$sys_patch" == false ) ]]; then
                summary="SYS 소유 시스템 뷰에서 새 증적 SQL로 실행 빌드와 패치 이력을 다시 조회하세요."
            elif [[ "$version" == "$approved" && "$count" == 0 && "$non_apply" == 0 ]]; then
                result="GOOD" status="양호"
                summary="실행 빌드가 기관의 승인 빌드와 일치하며 최신 SQL 패치 이력에서 비성공 또는 롤백 기록이 확인되지 않았습니다."
            fi
        else
            summary="인스턴스에서 단일 Oracle 빌드를 확인하지 못했습니다. 인스턴스별 버전과 패치 이력을 확인하세요."
        fi
    # Only an unknown column shows that the login worked, so this never repeats a failed login.
    elif [[ -s "${CIIP_COMMAND_LOG:-}.text" ]] && grep -q 'ORA-00904' "$CIIP_COMMAND_LOG.text" &&
         output="$(run_oracle_live_sql query_base_version)" &&
         versions="$(sed -n 's/^CIIP:D25BASE:\([0-9][0-9.]*\):END[[:space:]]*$/- 실행 버전: \1 (패치 수준 미확인)/p' <<< "$output")" &&
         [[ -n "$versions" ]]; then
        evidence+=" (이 버전에는 전체 빌드 번호 열이 없음)"$'\n'"$versions"
        summary="전체 빌드 번호를 조회할 수 없는 구버전입니다. 지원 종료 여부와 설치된 패치 목록을 벤더 보안 권고와 대조하세요."
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
