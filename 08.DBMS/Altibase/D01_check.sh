#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-01 | 기본 계정의 비밀번호, 정책 등을 변경하여 사용
# D01_check.sh --print-sql과 설치 기본 계정 목록 및 비밀번호 변경 기록을 대조합니다.
# CIIP:D01:COUNT:<행 수>:END 뒤에 CIIP:D01:<상태>:<계정명>:END를 기록합니다.
# 영구 잠금은 LOCKED, 초기 비밀번호 변경 확인은 CHANGED, 잠기지 않은 초기
# 비밀번호 사용 확인은 UNCHANGED, 증적 부족 또는 일시 잠금은 UNKNOWN입니다.
# 계정별 한 행을 사용하고 모든 설치 기본 계정과 SYS를 포함합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'ALTIBASE_SQL'
-- Read-only evidence. Select no credential columns.
SELECT u.USER_NAME, l.ACCOUNT_STATUS
FROM SYSTEM_.SYS_USERS_ u
LEFT JOIN SYSTEM_.SYS_PASSWORD_LIMITS_ l ON l.USER_ID = u.USER_ID
WHERE u.USER_TYPE = 'U'
ORDER BY u.USER_NAME;
ALTIBASE_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


# Evaluate reviewed lock and password-rotation evidence for installed default accounts.

diagnose_dbms_default_accounts() {
    local snapshot="$1" required_account="${2:-SYS}" counts total unchanged unknown missing
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB 기본 계정의 현재 잠금 상태와 초기 비밀번호 변경 이력을 확인하고 증적을 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if counts="$(awk -F ':' -v required_account="$required_account" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D01" {
                if ($3 == "COUNT" && NF == 5 && $4 ~ /^[1-9][0-9]*$/ && length($4) <= 10 && $5 == "END") {
                    count_seen++
                    expected=$4+0
                    next
                }
                if (NF != 5 || $5 != "END" || $4 !~ /[^[:space:]]/ || $4 ~ /[[:cntrl:]]/ ||
                    $3 !~ /^(LOCKED|CHANGED|UNCHANGED|UNKNOWN)$/ || $4 in seen) {
                    invalid=1
                    next
                }
                seen[$4]=1
                total++
                if ($3 == "UNCHANGED") unchanged++
                if ($3 == "UNKNOWN") unknown++
            }
            END {
                if (invalid || count_seen != 1 || total != expected || !("SYS" in seen)) exit 1
                print total, unchanged+0, unknown+0, !(required_account in seen)
            }
        ' < "$snapshot")"; then
            read -r total unchanged unknown missing <<< "$counts"
            evidence="기본 계정 ${total}개, 초기 비밀번호 유지 ${unchanged}개, 확인 필요 ${unknown}개"
            if (( unchanged )); then
                result="VULNERABLE"
                status="취약"
                summary="잠기지 않은 기본 계정이 초기 비밀번호를 계속 사용합니다."
            elif (( missing )); then
                summary="기본 관리자 계정 ${required_account}의 상태와 초기 비밀번호 변경 이력을 추가 확인하세요."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 모든 기본 계정이 잠겨 있거나 초기 비밀번호가 변경되었습니다."
            fi
        else
            summary="전체 기본 계정의 행 수와 SYS 포함 여부 및 증적 형식을 확인하세요."
        fi
    fi

    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "default account status and rotation evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

altibase_check() {
    diagnose_dbms_default_accounts "${CIIP_ALTIBASE_DEFAULT_ACCOUNT_EVIDENCE:-}" SYSTEM_
}
altibase_run "$@"
