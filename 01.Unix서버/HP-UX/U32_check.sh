#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-32
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 중
# @Title       : 홈 디렉토리로 지정한 디렉토리의 존재 관리
# @Description : /etc/passwd에 설정된 홈 디렉토리가 실제로 존재하는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

audit_unix_home_existence() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell probe checked=0 missing=0 unknown=0
    local details="" name path prior
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정의 홈 디렉터리를 모두 확인할 수 없습니다."
    command_none "$passwd_file 읽기 불가로 홈 경로 확인 불가"
    if [[ -r "$passwd_file" ]]; then
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]{1,10}$ ]]; then
                unknown=$((unknown + 1))
                continue
            fi
            case "$platform:$user:$((10#$uid))" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            # 하한 미만(시스템) 계정의 홈 누락은 위반으로 확정하지 않고 확인 대상으로 둔다.
            if (( 10#$uid != 0 && 10#$uid < uid_min )); then
                if [[ "$home" == /* && -d "$home" ]]; then checked=$((checked + 1)); else unknown=$((unknown + 1)); fi
                continue
            fi
            prior=$missing
            if [[ "$home" != /* ]]; then
                missing=$((missing + 1))
            elif [[ -d "$home" ]]; then
                checked=$((checked + 1))
            elif [[ -e "$home" ]]; then
                missing=$((missing + 1))
            elif probe=$(command_exec CDPATH= LC_ALL=C builtin cd -P -- "$home" 2>&1); then
                checked=$((checked + 1))
            else
                case "$probe" in
                    *": No such file or directory"|*": Not a directory") missing=$((missing + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            fi
            if (( missing > prior )); then
                ciip_display_name name "$user"
                ciip_display_name path "$home"
                details+=$'\n'"- 유효한 홈 없음: $name (${path:-경로 미지정})"
            fi
        done < <(ciip_account_list passwd "$passwd_file" homes)
    else
        unknown=$((unknown + 1))
    fi

    printf -v command_result -- '- 로그인 계정 홈 존재: %s건\n- 유효한 디렉터리 없음: %s건\n- 확인 불가: %s건' "$checked" "$missing" "$unknown"
    [[ -r "$passwd_file" ]] || command_result+=$'\n'"- $passwd_file: 읽기 불가"
    command_result+="$details"
    if (( missing > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="유효한 홈 디렉터리가 없는 로컬 로그인 계정이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="대상 로컬 로그인 계정의 홈 디렉터리가 모두 존재합니다."
    fi
}



ITEM_ID="U-32"
ITEM_NAME="홈 디렉토리로 지정한 디렉토리의 존재 관리"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="/home 디렉토리 이외의 사용자의 홈 디렉토리 존재 여부를 점검하여 비인가자가 시스템 명령어의 무단 사용을 방지하기 위함"
GUIDELINE_THREAT="/etc/passwd 파일에 설정된 홈 디렉토리가 존재하지 않는 경우, 해당 계정으로 로그인 시 홈 디렉토리가 루트 디렉토리(/)로 할당되어 접근이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="홈 디렉토리가 존재하지 않는 계정이 발견되지 않는 경우"
GUIDELINE_CRITERIA_BAD="홈 디렉토리가 존재하지 않는 계정이 발견된 경우"
GUIDELINE_REMEDIATION="홈 디렉토리가 존재하지 않는 계정에 홈 디렉토리 설정 또는 계정 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed=""
    audit_unix_home_existence /etc/passwd 1000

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
