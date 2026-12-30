#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-18 | 응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- Use a session with full metadata visibility. Export only the final count row.
-- Altibase 7.3 does not support granting roles to PUBLIC.
SELECT 'CIIP:D18:COUNT:0:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM (
    SELECT GRANTEE_ID FROM SYSTEM_.SYS_GRANT_OBJECT_ WHERE GRANTEE_ID = 0
    UNION ALL
    SELECT GRANTEE_ID FROM SYSTEM_.SYS_GRANT_SYSTEM_ WHERE GRANTEE_ID = 0
) public_grants;
ALTIBASE_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


# Interpret aggregate PUBLIC grant evidence from a catalog-wide read-only query.

diagnose_dbms_public_grants() {
    local snapshot="$1" allow_admin_count="${2:-1}" counts admin total
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB의 전체 카탈로그에서 D18_check.sh --print-sql 출력 SQL을 읽기 전용으로 실행하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(CIIP_ALLOW_ADMIN="$allow_admin_count" awk -F ':' '
            BEGIN { allow_admin_count=ENVIRON["CIIP_ALLOW_ADMIN"]+0; bom="\357\273\277" }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D18" {
                if (NF != 6 || $3 != "COUNT" || $6 != "END" || seen++) invalid=1
                for (i=4; i<=5; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                }
                admin=$4+0; total=$5+0
            }
            END {
                if (invalid || seen != 1 || admin > total || (!allow_admin_count && admin)) exit 1
                printf "%.0f %.0f\n", admin, total
            }
        ' < "$snapshot")"; then
            read -r admin total <<< "$counts"
            printf -v evidence -- '- PUBLIC 보호 대상 역할: %s건\n- 전체 점검 대상 권한: %s건' "$admin" "$total"
            if (( admin )); then
                result="VULNERABLE"
                status="취약"
                summary="PUBLIC에 관리자 또는 보호 대상 객체 접근 역할이 부여되어 있습니다."
            elif (( total )); then
                summary="PUBLIC 권한의 역할 상속 및 보호 대상 객체 접근 범위를 확인하세요."
            else
                result="GOOD"
                status="양호"
                summary="조회한 카탈로그에서 점검 대상 PUBLIC 권한이 확인되지 않았습니다."
            fi
        else
            summary="D-18 집계의 형식과 조회 성공 여부를 확인하세요."
        fi
    fi
    if [[ -n "${total:-}" ]] && { [[ "$result" != GOOD ]] || [[ -z "${CIIP_ALTIBASE_NAMES:-}" ]]; }; then
        evidence+="$(altibase_names_display "PUBLIC 권한 명세" "PUBLIC에 부여된 권한" "$total")"
    fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-18"
ITEM_NAME="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

# The Altibase query counts object and system privileges, with a fixed zero role count.
altibase_check() {
    diagnose_dbms_public_grants "${CIIP_ALTIBASE_PUBLIC_GRANT_EVIDENCE:-}" 0
}
altibase_run "$@"
