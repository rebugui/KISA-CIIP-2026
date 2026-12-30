#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-63
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : sudo 명령어 접근 관리
# @Description : sudoers 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

unix_access_ls_flags() {
    if [[ "$(command_exec uname -s)" == AIX ]]; then
        printf '%s\n' -eldnL
    else
        printf '%s\n' -ldnL
    fi
}

unix_file_has_standard_access() {
    local file="$1" ls_flags="$2" listing permissions
    listing="$(command_exec LC_ALL=C ls "$ls_flags" "$file" 2>/dev/null)" || return 1
    read -r permissions _ <<< "$listing"
    [[ "$permissions" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.-]?$ ]]
}

read_unix_file_metadata() {
    local file="$1" metadata mask uid links rest index flags=0
    [[ -f "$file" ]] && metadata=$(command_exec LC_ALL=C ls -ldnL "$file" 2>/dev/null) || return 1
    read -r mask links uid rest <<< "$metadata"
    [[ "$mask" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-] && "$uid" =~ ^[0-9]+$ ]] || return 1
    for ((index=1; index<=9; index++)); do
        case "${mask:index:1}" in
            r|w|x|s|t) flags=$((flags | (1 << (9 - index)))) ;;
        esac
    done
    [[ "${mask:3:1}" == [sS] ]] && flags=$((flags | 04000))
    [[ "${mask:6:1}" == [sS] ]] && flags=$((flags | 02000))
    [[ "${mask:9:1}" == [tT] ]] && flags=$((flags | 01000))
    printf '%04o:%s\n' "$flags" "$uid"
}

audit_unix_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}" metadata mode uid
    local owner_allowed=false
    diagnosis_result="MANUAL"
    status="수동진단"
    if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        inspection_summary="파일 소유자와 권한을 확인할 수 없습니다."
        if [[ -x "${file%/*}" && ! -e "$file" && ! -L "$file" ]]; then
            inspection_summary="$file 파일이 없어 소유자와 권한을 확인할 수 없습니다."
            command_none "$file 파일 없음"
            command_result="- $file: 파일 없음"
        else
            command_none "$file 조회 실패 또는 일반 파일 아님"
            command_result="- $file: 확인 불가 (일반 파일 아님 또는 소유자·권한 조회 실패)"
        fi
        return
    fi

    mode="${BASH_REMATCH[1]}" uid="${BASH_REMATCH[2]}"
    command_result="- $file: 권한 $mode, 소유자 UID $uid"
    if [[ "$uid" == 0 ]] ||
       { [[ "$allow_service_owners" == true ]] &&
         [[ "$uid" == "$(command_exec id -u bin 2>/dev/null)" || "$uid" == "$(command_exec id -u sys 2>/dev/null)" ]]; }; then
        owner_allowed=true
    fi
    if [[ "$owner_allowed" == false ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="파일 소유자 또는 권한이 기준을 충족하지 않습니다."
    elif unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="파일 소유자와 권한이 기준을 충족합니다."
    else
        inspection_summary="파일의 확장 권한 또는 메타데이터 조회 상태를 확인하세요."
        command_result+=$'\n'"- 확장 권한(ACL 등): 확인 필요 (표준 권한 표시가 아니거나 조회 실패)"
    fi
}



ITEM_ID="U-63"
ITEM_NAME="sudo 명령어 접근 관리"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자가 관리자 권한을 남용하여 시스템 손상, 악성 코드 실행, 민감한 데이터 유출 등의 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="sudo 명령어 접근을 제한하지 않을 경우, 비인가자가 관리자 권한으로 허가되지 않은 명령어를 사용하여 루트 권한 오용, 악성 코드 실행, 데이터 유출 등의 시도를 할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/etc/sudoers 파일 소유자가 root이고, 파일 권한이 0640의 허용 비트 범위인 경우"
GUIDELINE_CRITERIA_BAD="/etc/sudoers 파일 소유자가 root가 아니거나, 파일 권한이 0640의 허용 비트 범위를 벗어난 경우"
GUIDELINE_REMEDIATION="/etc/sudoers 파일 소유자 및 권한 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result
    audit_unix_root_file "/etc/sudoers" 0640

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
