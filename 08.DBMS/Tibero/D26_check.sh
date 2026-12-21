#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-26 | 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
# D26_check.sh --print-sql의 CIIP 상태 행을 사용합니다.
# 감사 대상, 실제 기록 생성, 저장 및 보존을 승인된 기관 정책과 대조합니다.
# 전체 적용은 MATCH, 미수립·미적용은 GAP, 증적 부족은 UNKNOWN으로 표기합니다.
# 검토 결과를 CIIP:D26:POLICY:<결과>:END 형식으로 상태 행에 추가합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Run in an authorized read-only session on the target instance.
SELECT 'CIIP:D26:STORAGE:' ||
       CASE WHEN UPPER(TRIM(VALUE)) = 'NONE' THEN 'DISABLED'
            WHEN UPPER(TRIM(VALUE)) IN ('OS', 'DB', 'DB_EXTENDED') THEN 'ENABLED'
            ELSE 'UNKNOWN' END || ':END' AS CIIP_EVIDENCE
FROM VT_PARAMETER WHERE NAME = 'AUDIT_TRAIL';

SELECT NAME, VALUE FROM VT_PARAMETER
WHERE NAME IN ('AUDIT_TRAIL', 'AUDIT_SYS_OPERATIONS', 'AUDIT_FILE_DEST', 'AUDIT_FILE_SIZE');
SELECT * FROM DBA_PRIV_AUDIT_OPTS;
SELECT * FROM DBA_OBJ_AUDIT_OPTS;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


diagnose_dbms_audit_policy() {
    local snapshot="$1" state storage policy
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실행 중인 DB에서 D26_check.sh --print-sql 출력 SQL을 조회하고 기관 감사 정책 적용 증적을 확인하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if state="$(awk -F ':' -v bom=$'\xef\xbb\xbf' '
            NR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D26" {
                if (NF != 5 || $5 != "END" || $3 in seen) invalid=1
                if ($3 == "STORAGE" && $4 ~ /^(ENABLED|DISABLED|UNKNOWN)$/) storage=$4
                else if ($3 == "POLICY" && $4 ~ /^(MATCH|GAP|UNKNOWN)$/) policy=$4
                else invalid=1
                seen[$3]=1
            }
            END {
                if (invalid || storage == "") exit 1
                print storage, (policy == "" ? "UNKNOWN" : policy)
            }
        ' < "$snapshot")"; then
            read -r storage policy <<< "$state"
            evidence="감사 저장 상태 ${storage}, 기관 정책 적용 확인 ${policy}"
            if [[ "$storage" == DISABLED || "$policy" == GAP ]]; then
                result="VULNERABLE"
                status="취약"
                summary="감사 기록 저장이 비활성화되어 있거나 기관 정책이 충족되지 않았습니다."
            elif [[ "$storage" == ENABLED && "$policy" == MATCH ]]; then
                result="GOOD"
                status="양호"
                summary="감사 저장이 활성화되어 있고 기록 대상과 보관 정책의 적용을 확인했습니다."
            else
                summary="감사 대상, 실제 기록 생성, 저장 위치와 보관 기간을 기관 정책과 대조하세요."
            fi
        else
            summary="감사 상태 조회의 성공 여부와 증적 행의 형식을 확인하세요."
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "active audit settings and institutional policy evidence" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-26"
ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

dbms_check() {
    diagnose_dbms_audit_policy "${CIIP_TIBERO_AUDIT_POLICY_EVIDENCE:-}"
}
tibero_run "$@"
