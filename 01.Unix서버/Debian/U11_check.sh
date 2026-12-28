#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-24
# ============================================================================
# [점검 항목 상세]
# @ID          : U-11
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 사용자 shell 점검
# @Description : 로그인이 불필요한 계정(daemon, bin, sys, adm 등)에 쉘 부여 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_system_account_shells() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 시스템 계정 셸을 확인할 수 없습니다."
    local counts uid_min
    command_executed="/etc/passwd의 시스템 계정(UID가 UID_MIN 미만 및 가이드 목록) 로그인 셸 분류"

    uid_min="$(command_ran "awk (UID_MIN) /etc/login.defs"; awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"

    # 가이드가 지정한 계정에 로그인 셸이 있으면 취약이다. 그 밖의 시스템·서비스 계정은 서버만으로
    # 로그인 필요 여부를 알 수 없으므로 수동진단한다. 기본 설치의 sync·shutdown·halt 전용 셸은 예외다.
    if counts="$(command_ran "awk -F: (시스템 계정 셸 분류) /etc/passwd"; awk -F: -v uid_min="$uid_min" '
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid++; next }
        { records++ }
        $1 == "root" { next }
        { named = ($1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/) }
        named || $3 + 0 < uid_min + 0 || $1 ~ /^(oracle|postgres|mysql|mariadb|tibero|altibase)$/ {
            checked++
            if ($7 ~ /^(\/usr)?(\/s?bin\/(false|nologin))$/ || $7 == "/dev/null") next
            if ($1 == "sync" && $7 ~ /^(\/usr)?\/bin\/sync$/) next
            if (($1 == "shutdown" || $1 == "halt") && ($7 == "/sbin/" $1 || $7 == "/usr/sbin/" $1)) next
            if (named) {
                interactive++
                names = names (names == "" ? "" : ",") $1
            } else {
                review++
                review_names = review_names (review_names == "" ? "" : ",") $1
            }
        }
        END { printf "%d:%d:%d:%d:%d:%s:%s", records, checked, interactive, review, invalid, names, review_names }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+):([^:]*):(.*)$ ]]; then
        local records="${BASH_REMATCH[1]}" checked="${BASH_REMATCH[2]}"
        local interactive="${BASH_REMATCH[3]}" review="${BASH_REMATCH[4]}"
        local invalid="${BASH_REMATCH[5]}" names="${BASH_REMATCH[6]}" review_names="${BASH_REMATCH[7]}"
        command_result="점검 계정 ${checked}개(UID_MIN ${uid_min}), 가이드 지정 계정 차단 셸 미설정 ${interactive}개, 로그인 필요 확인 대상 ${review}개, 형식 오류 ${invalid}건"
        [[ -z "$names" ]] || command_result+=$'\n'"차단 셸 미설정 계정(가이드 지정): ${names}"
        [[ -z "$review_names" ]] || command_result+=$'\n'"로그인 필요 여부 확인 계정: ${review_names}"
        if (( interactive > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="로그인이 불필요한 가이드 지정 계정에 로그인 차단 셸이 설정되지 않았습니다."
        elif [[ -e /etc/login.defs && ! -r /etc/login.defs ]]; then
            inspection_summary="/etc/login.defs를 읽을 수 없어 시스템 계정 범위를 확정할 수 없습니다."
        elif (( review > 0 )); then
            inspection_summary="로그인 셸이 있는 시스템·서비스 계정의 로그인 필요 여부를 담당자가 확인하세요: ${review_names}"
        elif (( records > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="로컬 시스템 계정에 로그인 차단 셸(또는 sync·shutdown·halt 전용 셸)이 적용되어 있습니다."
        fi
    fi

}


ITEM_ID="U-11"
ITEM_NAME="사용자 shell 점검"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="로그인이 불필요한 계정에 부여된 쉘을 제거하여, 로그인이 필요하지 않은 계정을 통한 시스템 명령어를 실행하지 못하게 하기 위함"
GUIDELINE_THREAT="로그인이 불필요한 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여되지 않은 경우"
GUIDELINE_REMEDIATION="로그인이 필요하지 않은 계정에 대해 /bin/false(/sbin/nologin)쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================


diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_system_account_shells
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    verify_result_saved "${ITEM_ID}"

    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
