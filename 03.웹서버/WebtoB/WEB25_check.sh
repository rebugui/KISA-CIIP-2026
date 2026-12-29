#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-25 | 주기적 보안 패치 및 벤더 권고 사항 적용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1


# Extract version evidence using the selected product's documented read-only command.

diagnose_web_patch_evidence() {
    local product="$1" home="$2" command="$3" option="$4"
    local output line tail candidate evidence=""
    local -a launcher=()
    if command -v timeout >/dev/null 2>&1; then
        launcher=(timeout -k 1 8)
    elif command -v gtimeout >/dev/null 2>&1; then
        launcher=(gtimeout -k 1 8)
    fi
    local summary="대상 제품의 설치 경로를 지정하고 버전 조회 명령이 실행 가능한지 확인하세요."
    local product_pattern="$product"
    if [[ "$product" == WebtoB ]]; then product_pattern="[Ww][Ee][Bb][Tt][Oo][Bb]"; fi
    local version_pattern="^[[:blank:]]*([Vv]ersion:[[:blank:]]*)?${product_pattern}([[:blank:]]+[Vv]ersion:?)?[[:blank:]]+([0-9]+(\.[0-9]+)*)([[:blank:]]|$)"
    local patch_pattern='(^|[[:blank:]])([Ff]ix[[:blank:]]*#[[:blank:]]*[0-9]+|B[0-9]+|SP[[:blank:]]*[0-9]+)($|[[:blank:]])'
    local webtob_label="^[[:blank:]]*(\\|[[:blank:]]*)?([Vv]ersion=|${product_pattern}[[:blank:]]+[Vv]ersion:)[[:blank:]]*"
    local jeus_build_pattern='^[[:blank:]]*(\([0-9]+(\.[0-9]+){3}-b[0-9]+\))([[:blank:]]|\.?$)'

    command_none "설치 경로 미지정 또는 실행 파일 없음"
    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/$command" ]] &&
        output="$(command_exec LC_ALL=C ${launcher[@]+"${launcher[@]}"} "${home%/}/bin/$command" "$option" </dev/null 2>/dev/null)"; then
        while IFS= read -r line; do
            if [[ "$product" == WebtoB && "$line" =~ $webtob_label ]]; then
                line="${line#"${BASH_REMATCH[0]}"}"
            fi
            if [[ "$line" =~ $version_pattern ]]; then
                candidate="${BASH_REMATCH[3]}"
                tail="${line#"${BASH_REMATCH[0]}"}"
                if [[ "$product" == JEUS && "$tail" =~ $jeus_build_pattern ]]; then
                    candidate+=" ${BASH_REMATCH[1]}"
                    tail="${tail#"${BASH_REMATCH[0]}"}"
                fi
                while [[ "$tail" =~ $patch_pattern ]]; do
                    candidate+=" ${BASH_REMATCH[2]}"
                    tail="${tail#*"${BASH_REMATCH[2]}"}"
                done
                if [[ -n "$evidence" && "$evidence" != "$candidate" ]]; then
                    evidence=""
                    summary="서로 다른 설치 버전이 출력됐습니다. 실행 중인 서비스가 사용하는 설치 경로와 버전을 확인하세요."
                    break
                fi
                evidence="$candidate"
            fi
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 버전과 실행 중인 서비스의 버전이 일치하는지 확인한 뒤 벤더 보안 권고 및 정기 패치 관리 이력과 대조하세요."
        fi
    fi

    evidence="- $product 버전: ${evidence:-확인 불가}"
    if [[ "$home" != /* || "$home" == / ]]; then
        evidence+=$'\n- 설치 경로: 미지정 또는 확인 불가'
    elif [[ ! -x "${home%/}/bin/$command" ]]; then
        evidence+=$'\n'"- $command: 명령 없음 또는 실행 불가"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
# Select one WebtoB installation before collecting installation-scoped evidence.

webtob_install_home() {
    local home="" candidate
    for candidate in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}" "${WEBTOBDIR:-}"; do
        [[ -n "$candidate" ]] || continue
        candidate="${candidate%/}"
        candidate="${candidate:-/}"
        if [[ -n "$home" && "$home" != "$candidate" ]]; then
            return 1
        fi
        home="$candidate"
    done
    printf '%s' "$home"
}

ITEM_ID="WEB-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="주기적인 최신 보안 패치를 통해 보안성 및 시스템 안정성을 확보하기 위함"
GUIDELINE_THREAT="주기적으로 최신 보안 패치를 적용하지 않을 경우, 알려진 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="최신 보안 패치가 적용되어 있으며, 패치 적용 정책을 수립하여 주기적인 패치 관리를 하는 경우"
GUIDELINE_CRITERIA_BAD="최신 보안 패치가 적용되어 있지 않거나 패치 적용 정책을 수립 및 주기적인 패치 관리를 하지 않는 경우"
GUIDELINE_REMEDIATION="패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수립 및 적용하도록 설정"

home="$(webtob_install_home)" || home=""
if [[ -n "$home" && -n "${WEBTOB_HOME:-${WEBTOB6_HOME_PATH:-}}" ]]; then
    if [[ -x "$home/bin/webtob" ]]; then
        diagnose_web_patch_evidence WebtoB "$home" webtob -v
    else
        diagnose_web_patch_evidence WebtoB "$home" wsadmin --version
    fi
else
    diagnose_web_patch_evidence WebtoB "$home" wscfl -v
fi
