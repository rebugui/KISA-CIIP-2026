#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-08 | 안전한 암호화 알고리즘 사용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Execute on each target instance in a session with full catalog visibility.
-- Export only the framed aggregate rows. Never export password values.
SELECT 'CIIP:D08:LEVEL:' || TRIM(VALUE) || ':END' AS CIIP_EVIDENCE
FROM VT_PARAMETER WHERE NAME = '_CRYPTO_LEVEL';

SELECT 'CIIP:D08:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN PASSWORD = 'SHADOW PASSWORD' THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN PASSWORD IS NOT NULL
                                   AND PASSWORD <> 'SHADOW PASSWORD' THEN 1 END))) || ':END'
       AS CIIP_EVIDENCE
FROM DBA_USERS;

-- Separate storage-encryption evidence from the KISA Tibero example.
SELECT "TS#", ENCRYPTIONALG, ENCRYPTEDTS FROM V$ENCRYPTED_TABLESPACES;
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


ITEM_ID="D-08"
ITEM_NAME="안전한 암호화 알고리즘 사용"
GUIDELINE_PURPOSE="안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함"
GUIDELINE_THREAT="SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="SHA-256 이상의 암호화 알고리즘 적용"

diagnose() {
    local snapshot="${CIIP_TIBERO_PASSWORD_HASH_EVIDENCE:-}"
    local stats level counts total shadow other
    local result="MANUAL" status="수동진단" evidence="- 활성 해시 설정: 확인 불가"
    local summary="대상 인스턴스에서 D08_check.sh --print-sql 출력 SQL을 읽기 전용으로 실행하고 CIIP 집계를 지정하세요."

    if [[ -f "$snapshot" && -r "$snapshot" ]]; then
        if stats="$(awk -F ':' '
            BEGIN { bom="\357\273\277" }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, ""); sub(/^[[:blank:]]+/, ""); sub(/[[:blank:]]+$/, "") }
            /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ { invalid=1; next }
            $1 == "CIIP" && $2 == "D08" {
                if ($3 == "LEVEL" && NF == 5 && $4 ~ /^[01]$/ && $5 == "END") {
                    levels++
                    level=$4
                } else if ($3 == "COUNT" && NF == 7 && $7 == "END") {
                    counts++
                    for (i=4; i<=6; i++) {
                        if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>10) invalid=1
                    }
                    total=$4+0; shadow=$5+0; other=$6+0
                } else {
                    invalid=1
                }
            }
            END {
                if (invalid || levels != 1 || counts > 1 || shadow+other > total) exit 1
                printf "%d %d %.0f %.0f %.0f\n", level, counts, total, shadow, other
            }
        ' < "$snapshot")"; then
            read -r level counts total shadow other <<< "$stats"
            evidence="- _CRYPTO_LEVEL: ${level}"
            if (( counts )); then
                printf -v evidence '%s\n- 전체 계정: %s개\n- SHA-256 저장 표시: %s개\n- 기타 저장 표시: %s개' \
                    "$evidence" "$total" "$shadow" "$other"
                evidence+=$'\n- 계정 명세: 이름은 제출 자료에 없음'
            else
                evidence+=$'\n- 계정 집계: 미수집'
            fi
            if (( level == 0 )); then
                result="VULNERABLE"
                status="취약"
                summary="대상 인스턴스의 활성 비밀번호 해시 설정이 MD5입니다."
            elif (( total && total == shadow )); then
                result="GOOD"
                status="양호"
                summary="활성 해시 설정이 SHA-256이고 전체 조회 계정의 저장 형식이 일치합니다."
            else
                summary="활성 설정은 SHA-256입니다. 기존 계정의 변환 또는 외부 인증 여부를 확인하세요."
            fi
        else
            summary="활성 해시 설정과 계정 집계의 조회 성공 여부를 확인하세요."
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

dbms_check() {
    diagnose
}
tibero_run "$@"
