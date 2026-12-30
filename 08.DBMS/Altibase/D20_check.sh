#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | Altibase | D-20 | 인가되지 않은 Object Owner의 제한
# 전체 카탈로그에서 D20_check.sh --print-sql을 실행한 결과를 사용합니다.
# 승인 소유자 파일에 계정명을 한 줄에 하나씩 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- Execute with full catalog visibility. Reports owners of grantable object types.
WITH object_owner_ids AS (
    SELECT USER_ID FROM SYSTEM_.SYS_TABLES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_PROCEDURES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_PACKAGES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_DIRECTORIES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_LIBRARIES_
), object_owners AS (
    SELECT DISTINCT u.USER_NAME AS owner_name
    FROM object_owner_ids o
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = o.USER_ID
)
SELECT 'CIIP:D20:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM object_owners
UNION ALL
SELECT 'CIIP:D20:ACCOUNT:' || owner_name || ':END' FROM object_owners;
ALTIBASE_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants
    local evidence_id="${5:-${ITEM_ID//-/}}"
    local policy_input="$policy_file" policy_available=1
    local field="ACCOUNT" anchor="SYS" label="계정" allow_empty=0
    if [[ "$ITEM_ID" == D-04 ]]; then
        field="GRANT"
        anchor="SYS|BUILTIN"
        label="권한 부여"
    elif [[ "$ITEM_ID" == D-11 ]]; then
        anchor=""
        label="시스템 테이블 접근 주체"
    elif [[ "$ITEM_ID" == D-17 ]]; then
        anchor=""
        label="감사 저장소 접근 주체"
    elif [[ "$ITEM_ID" == D-20 ]]; then
        anchor=""
        label="객체 소유자"
    elif [[ "$ITEM_ID" == D-21 ]]; then
        anchor=""
        label="객체 권한 재부여 주체"
        allow_empty=1
        if [[ -z "$policy_file" && "${4:-0}" == 1 ]]; then
            policy_input=/dev/null
            policy_available=0
        fi
    fi
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -z "$policy_file" ]]; then
        # 가이드는 객체 소유자가 SYS, SYSTEM_ 같은 관리자 계정으로 제한되면 양호로 본다.
        if [[ -f "$evidence_file" && -r "$evidence_file" ]] &&
           counts="$(altibase_inventory_counts "$anchor" "$evidence_id" "$field" 0 0 /dev/null "$evidence_file")"; then
            observed="${counts%% *}"
            evidence="- 확인한 ${label}: ${observed}건"$'\n'"- 기본 계정(SYS, SYSTEM_)이 아닌 객체 소유자: 0건"
            if [[ "${CIIP_ALTIBASE_LIVE:-}" == 1 ]]; then
                result="GOOD"
                status="양호"
                summary="객체 소유자가 제품 기본 계정뿐입니다."
            elif [[ "${CIIP_ALTIBASE_LIVE:-}" == 0 ]]; then
                summary="지정한 승인 목록을 읽지 못해 양호를 확정하지 않았습니다. 조회 결과에는 제품 기본 계정이 소유한 객체만 있습니다."
            else
                summary="DBA 제출 자료만으로는 양호를 확정할 수 없습니다. 조회 결과에는 제품 기본 계정이 소유한 객체만 있습니다."
            fi
        fi
    elif [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if counts="$(altibase_inventory_counts "$anchor" "$evidence_id" "$field" "$allow_empty" "$policy_available" "$policy_input" "$evidence_file")"; then
            read -r observed excess public_grants <<< "$counts"
            printf -v evidence -- '- 확인한 %s: %s건\n- 승인 목록에 없는 항목: %s건' "$label" "$observed" "$excess"
            if (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                printf -v evidence -- '- 확인한 %s: %s건\n- PUBLIC 재부여 권한: %s건' "$label" "$observed" "$public_grants"
                if (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ -z "${observed:-}" ]]; then
        inventory_display "$evidence_file" "$evidence_id" "$label (승인 미확인)"
    elif [[ "$counts" == *$'\n'* ]]; then
        evidence+=$'\n'"${counts#*$'\n'}"
    fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-20"
ITEM_NAME="인가되지 않은 Object Owner의 제한"
GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"

altibase_check() {
    diagnose_dbms_account_inventory "${CIIP_ALTIBASE_OBJECT_OWNER_EVIDENCE:-}" \
        "${CIIP_ALTIBASE_APPROVED_OBJECT_OWNERS:-}"
}
altibase_run "$@"
