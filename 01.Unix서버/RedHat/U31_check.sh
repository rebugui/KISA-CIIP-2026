#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-31
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 중
# @Title       : 홈 디렉토리 소유자 및 권한 설정
# @Description : 홈 디렉터리 소유자가 해당 계정이고 타사용자 쓰기 권한이 없는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-31"
ITEM_NAME="홈 디렉토리 소유자 및 권한 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자 홈 디렉토리 내 설정 파일이 비인가자에 의한 변조를 방지하기 위함"
GUIDELINE_THREAT="홈 디렉토리 내 설정 파일 변조 시 정상적인 서비스 이용이 제한될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="홈 디렉토리 소유자가 해당 계정이고, 타 사용자 쓰기 권한이 제거된 경우"
GUIDELINE_CRITERIA_BAD="홈 디렉토리 소유자가 해당 계정이 아니거나, 타 사용자 쓰기 권한이 부여된 경우"
GUIDELINE_REMEDIATION="사용자별 홈 디렉토리 소유주를 해당 계정으로 변경하고, 타 사용자의 쓰기 권한 제거하도록 설정 (/etc/passwd 파일에서 홈 디렉토리 확인, 사용자 홈 디렉토리 외 개별적으로 만들어 사용하는 사용자 디렉토리 존재 여부 확인하여 점검)"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    local -a reference_homes=()
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 로그인 계정의 홈 디렉터리 권한을 모두 확인할 수 없습니다."
    local command_result="- 로그인 계정 홈: 확인 불가 (/etc/passwd 읽기 불가)" command_executed=""
    local uid_min uid home shell metadata owner mode permissions listing checked=0 violations=0 unknown=0 group_only=0

    uid_min="$(command_exec awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"
    local account display issues="" unknown_list="" group_list=""
    if [[ -e /etc/login.defs && ! -r /etc/login.defs ]]; then
        unknown=$((unknown + 1))
        unknown_list+=$'\n  - /etc/login.defs (읽기 불가)'
    fi
    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r account _ uid _ _ home shell || [[ -n "$uid$home$shell" ]]; do
            reference_homes+=("$account:$uid:$home:$shell")
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            ciip_display_name display "$account ($home)"
            if [[ ! "$uid" =~ ^[0-9]+$ ]]; then
                unknown=$((unknown + 1))
                unknown_list+=$'\n'"  - $display (UID 확인 불가)"
                continue
            fi
            if (( 10#$uid != 0 && 10#$uid < 10#$uid_min )); then
                case "${shell##*/}" in
                    ''|sh|bash|rbash|dash|ash|ksh|zsh|csh|tcsh|fish) ;;
                    *) continue ;;
                esac
            fi
            if [[ "$home" != /* || ! -d "$home" ]] ||
               ! metadata="$(command_exec stat -Lc '%u:%a' -- "$home" 2>/dev/null)" ||
               [[ ! "$metadata" =~ ^([0-9]+):([0-7]{1,4})$ ]]; then
                unknown=$((unknown + 1))
                unknown_list+=$'\n'"  - $display (디렉터리·메타데이터 확인 불가)"
                continue
            fi
            owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}"
            checked=$((checked + 1))
            if (( 10#$owner != 10#$uid || (8#$mode & 0002) != 0 )); then
                violations=$((violations + 1))
                issues+=$'\n'"  - $display (계정 UID $uid, 소유 UID $owner, 권한 $mode)"
            elif listing="$(command_exec LC_ALL=C ls -ldL -- "$home" 2>/dev/null)"; then
                read -r permissions _ <<< "$listing"
                if [[ "$permissions" == *+ ]]; then
                    unknown=$((unknown + 1))
                    unknown_list+=$'\n'"  - $display (확장 ACL 확인 필요)"
                elif (( (8#$mode & 0020) != 0 )); then
                    # 가이드 조치(chmod o-w)는 기타 사용자 쓰기만 없애므로 그룹 쓰기는 참고로 표시한다.
                    group_only=$((group_only + 1))
                    group_list+=$'\n'"  - $display (권한 $mode)"
                fi
            else
                unknown=$((unknown + 1))
                unknown_list+=$'\n'"  - $display (권한 표시 조회 실패)"
            fi
        done < <(ciip_account_list passwd /etc/passwd homes)
        command_result="- 조회한 로그인 계정 홈: ${checked}건"$'\n'"- 소유권·권한 기준 미충족: ${violations}건$issues"
        command_result+=$'\n'"- 확인 불가: ${unknown}건$unknown_list"
        command_result+=$'\n'"- 그룹 쓰기 허용(판정 제외): ${group_only}건$group_list"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="해당 계정 소유가 아니거나 기타 사용자 쓰기가 허용된 홈 디렉터리가 있습니다."
        elif (( checked > 0 && unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 로그인 계정의 홈 디렉터리 소유권과 기타 사용자 쓰기 권한이 기준을 충족합니다."
        elif (( unknown > 0 )); then
            inspection_summary="누락된 홈 디렉터리 및 확장 ACL에서 다른 사용자의 쓰기 가능 여부를 확인하세요."
        fi
    fi

    ciip_account_gate --homes /etc/passwd passwd
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
