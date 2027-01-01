#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | Tibero | D-21 | 인가되지 않은 GRANTOPTION 사용 제한
# 전체 카탈로그에서 D21_check.sh --print-sql을 실행한 결과를 사용합니다.
# 승인 관리자 파일에 계정명을 한 줄에 하나씩 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Execute in an authorized session with full DBA catalog visibility.
WITH object_grants AS (
    SELECT DISTINCT p.GRANTEE AS name, p.PRIVILEGE AS privilege_name, p.OWNER AS owner_name, p.TABLE_NAME AS object_name
    FROM DBA_TAB_PRIVS p
    WHERE p.GRANTABLE = 'YES'
      AND p.OWNER NOT IN ('SYS', 'MDSYS', 'ORDPLUGINS', 'ORDSYS', 'SYSTEM', 'WMSYS', 'SDB', 'LBACSYS')
      AND NOT EXISTS (SELECT 1 FROM DBA_ROLES r WHERE r.ROLE = p.GRANTEE)
      AND NOT EXISTS (
          SELECT 1 FROM DBA_ROLE_PRIVS r
          WHERE r.GRANTEE = p.GRANTEE AND r.GRANTED_ROLE = 'DBA' AND p.GRANTEE <> 'PUBLIC'
      )
), grantees AS (
    SELECT DISTINCT name FROM object_grants
)
SELECT 'CIIP:D21:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM grantees
UNION ALL
SELECT 'CIIP:D21:ACCOUNT:' || name || ':END' FROM grantees
UNION ALL
SELECT 'CIIP:D21GRANT:' || name || ' ' || privilege_name || ' ' || owner_name || '.' || object_name || ':END' FROM object_grants;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants policy_error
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
    local result="MANUAL" status="수동진단" evidence="- ${label}: 집계 확인 불가"
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if counts="$(tibero_inventory_counts "$anchor" "$evidence_id" "$field" "$allow_empty" "$policy_available" "$policy_input" "$evidence_file")"; then
            read -r observed excess public_grants policy_error <<< "$counts"
            evidence="- 확인한 ${label}: ${observed}건"
            if (( policy_available )); then evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"; fi
            # D-21: 직접 부여는 승인 목록에 있어도 취약 (ROLE 경유는 조회에서 제외).
            if [[ "$ITEM_ID" == D-21 ]] && (( observed )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건"
                if (( public_grants )); then evidence+=$'\n'"- PUBLIC 재부여 권한: ${public_grants}건"; fi
                if [[ "$policy_error" == 1 ]]; then
                    evidence+=$'\n- 승인 목록: 형식 오류 (승인 여부 미확인)'
                elif (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="ROLE이 아닌 직접 WITH GRANT OPTION 부여를 확인했습니다. 승인 목록 등재 여부와 관계없이 취약입니다."
            elif (( public_grants )); then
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
                # DBA 제출 자료만으로는 양호로 판정하지 않습니다.
                summary="제출한 전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다. DBA 제출 자료만으로는 양호로 판정하지 않으므로 대상 DB에서 직접 확인하세요."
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
    # Review rows only. The counts above never use them, so older submissions still work.
    if [[ "${observed:-0}" != 0 ]]; then
        evidence+=$'\n'"$(LC_ALL=C awk '
            { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
            /^CIIP:D21GRANT:.+:END$/ {
                $0=substr($0, 15); sub(/:END$/, "")
                gsub(/[[:cntrl:]]/, "?"); print "- 재부여할 수 있는 권한(계정 권한 객체): " $0; found=1
            }
            END { if (!found) print "- 재부여할 수 있는 권한과 객체: 제출 자료에 없음" }
        ' "$evidence_file")"
    fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-21"
ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

dbms_check() {
    diagnose_dbms_account_inventory "${CIIP_TIBERO_GRANT_OPTION_EVIDENCE:-}" \
        "${CIIP_TIBERO_GRANT_OPTION_APPROVED_ADMINS:-}" "" 1
}
tibero_run "$@"
