#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-25 | 주기적 보안 패치 및 벤더 권고 사항 적용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 승인된 DB 세션에서 실행할 읽기 전용 증적 SQL을 출력합니다.
if [[ $# == 1 && $1 == --print-sql ]]; then
    cat <<'TIBERO_SQL'
-- Run in a read-only session on the same Tibero instance being inspected.
SELECT 'CIIP:D25:RUNNING:' || TRIM(VALUE) || ':END' AS CIIP_EVIDENCE
FROM V$VERSION
WHERE NAME = 'BUILD_NUMBER';
TIBERO_SQL
    exit 0
fi

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


# Read installed version evidence from a product's local version command.

diagnose_dbms_patch_evidence() {
    local product="$1" home="$2" command="$3" pattern="$4"
    local output line evidence="" running_snapshot="${5:-}" running_build=""
    local -a launcher=()
    if command -v timeout >/dev/null 2>&1; then
        launcher=(timeout -k 1 8)
    elif command -v gtimeout >/dev/null 2>&1; then
        launcher=(gtimeout -k 1 8)
    fi
    local summary="${product} 설치 경로와 버전 조회 명령의 실행 가능 여부를 확인하세요."

    local availability=""
    if [[ "$home" != /* || "$home" == / ]]; then
        availability="- 설치 경로: 확인 불가"
    elif [[ ! -x "${home%/}/bin/$command" ]]; then
        availability="- $command: 실행 불가"
    fi
    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/$command" ]] &&
        output="$(command_exec LC_ALL=C ${launcher[@]+"${launcher[@]}"} "${home%/}/bin/$command" -v </dev/null 2>/dev/null)"; then
        while IFS= read -r line; do
            if [[ "$line" =~ $pattern ]]; then
                if [[ -n "$evidence" && "$evidence" != "${BASH_REMATCH[1]}" ]]; then
                    evidence=""
                    summary="${product} 버전 명령에 서로 다른 설치 빌드가 표시됩니다. 설치 경로와 실행 빌드를 확인하세요."
                    break
                fi
                evidence="${BASH_REMATCH[1]}"
            fi
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 빌드가 실제 실행 중인 ${product} 버전과 일치하는지 확인하고 해당 빌드를 벤더 보안 권고와 대조하세요."
        fi
    fi

    if [[ -n "$running_snapshot" ]]; then
        local running_pattern='^[0-9]+([.][0-9]+)+$' installed_build="$evidence"
        if [[ "$product" == Tibero ]]; then
            running_pattern='^[0-9]+$'
            installed_build=""
            if [[ "$evidence" =~ [[:blank:]][Bb]uild[[:blank:]]+([0-9]+)$ ]]; then
                installed_build="${BASH_REMATCH[1]}"
            fi
        fi
        if [[ -f "$running_snapshot" && -r "$running_snapshot" ]] &&
            running_build="$(LC_ALL=C awk -F ':' -v pattern="$running_pattern" -v bom=$'\xef\xbb\xbf' '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
                /^(\[?ERR-|TB[RS]-)/ { invalid=1 }
                /^CIIP:D25(:|$)/ {
                    if (NF != 5 || $3 != "RUNNING" || $4 !~ pattern || $5 != "END") invalid=1
                    count++
                    version=$4
                }
                END { if (invalid || count != 1) exit 1; print version }
            ' < "$running_snapshot")"; then
            if [[ -z "$installed_build" ]]; then
                summary="설치 빌드 번호를 확인할 수 없어 실행 빌드와 대조할 수 없습니다. 대상 설치에서 빌드 번호를 확인하세요."
            elif [[ "$installed_build" == "$running_build" ]]; then
                summary="설치 빌드와 실행 빌드가 일치합니다. 벤더 보안 권고와 패치 적용 이력을 대조하세요."
            else
                summary="설치 빌드와 실행 빌드가 서로 다릅니다. 증적 대상과 실행 인스턴스의 설치 경로를 확인하세요."
            fi
        else
            running_build=""
            summary="동일 대상에서 실행 빌드 증적을 다시 수집하고 조회 결과를 확인하세요."
        fi
    fi

    evidence="- 설치 빌드: ${evidence:-확인 불가}"
    if [[ -n "$availability" ]]; then evidence+=$'\n'"$availability"; fi
    evidence+=$'\n'"- 실행 빌드: ${running_build:-확인 불가}"
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

dbms_check() {
    diagnose_dbms_patch_evidence Tibero "${TB_HOME:-}" tbboot '^[[:blank:]]*(Tibero[[:blank:]]+[0-9]+(\.[0-9]+)*[[:blank:]]+\(DB[[:blank:]]+[0-9]+(\.[0-9]+)+([[:blank:]]+[a-zA-Z0-9_.-]+)*\)([[:blank:]]+[Bb]uild[[:blank:]]+[0-9]+)?)[[:blank:]]*$' \
        "${CIIP_TIBERO_RUNNING_BUILD_EVIDENCE:-}"
}
tibero_run "$@"
