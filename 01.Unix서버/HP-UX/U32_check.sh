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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

# 판정을 확정하지 못한 홈의 계정, 경로와 이유를 남긴다. 호출부의 unknown과 pending을 바꾼다.
record_home_review() {
    local name path
    ciip_display_name name "$1"
    ciip_display_name path "$2"
    unknown=$((unknown + 1))
    pending+=$'\n'"- 추가 확인: $name (${path:-경로 미지정}), $3"
}

audit_unix_home_existence() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell probe checked=0 missing=0 unknown=0
    local details="" pending="" reason state name path system uid_value
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정의 홈 디렉터리를 모두 확인할 수 없습니다."
    command_none "$passwd_file 읽기 불가로 홈 경로 확인 불가"
    if [[ -r "$passwd_file" ]]; then
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^-?[0-9]{1,10}$ ]]; then
                record_home_review "$user" "$home" "UID ${uid:-없음} 형식 확인 불가"
                continue
            fi
            unix_uid_number uid_value "$uid"
            case "$platform:$user:$uid_value" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            state=missing
            reason="홈 디렉터리 없음"
            if [[ "$home" != /* ]]; then
                reason="홈 경로가 절대 경로가 아님"
            elif [[ -d "$home" ]]; then
                state=exists
            elif [[ -e "$home" ]]; then
                reason="홈 경로가 디렉터리가 아님"
            elif probe=$(command_exec CDPATH= LC_ALL=C builtin cd -P -- "$home" 2>&1); then
                state=exists
            else
                case "$probe" in
                    *": No such file or directory"|*": Not a directory") ;;
                    *) state=unknown; reason="홈 디렉터리 존재 여부 확인 불가" ;;
                esac
            fi
            # 하한 미만(시스템) 계정의 홈 누락은 위반으로 확정하지 않고 확인 대상으로 둔다.
            system=false
            if (( (uid_value != 0 && uid_value < uid_min) || uid_value >= 4294967294 )); then
                system=true
            fi
            if [[ "$state" == exists ]]; then
                checked=$((checked + 1))
            elif [[ "$state" == unknown || "$system" == true ]]; then
                [[ "$system" == false ]] || reason="시스템 계정(UID $uid): $reason"
                record_home_review "$user" "$home" "$reason"
            else
                missing=$((missing + 1))
                ciip_display_name name "$user"
                ciip_display_name path "$home"
                details+=$'\n'"- 유효한 홈 없음: $name (${path:-경로 미지정})"
            fi
        done < <(ciip_account_list passwd "$passwd_file" homes)
    else
        unknown=$((unknown + 1))
    fi

    printf -v command_result -- '- 로그인 계정 홈 존재: %s건\n- 유효한 디렉터리 없음: %s건\n- 추가 확인 필요: %s건' "$checked" "$missing" "$unknown"
    [[ -r "$passwd_file" ]] || command_result+=$'\n'"- $passwd_file: 읽기 불가"
    command_result+="$details$pending"
    if (( missing > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="유효한 홈 디렉터리가 없는 로컬 로그인 계정이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="대상 로컬 로그인 계정의 홈 디렉터리가 모두 존재합니다."
    elif [[ -n "$pending" ]]; then
        inspection_summary="홈 디렉터리가 없는 시스템 계정이나 홈을 확인하지 못한 계정이 있습니다. 표시된 계정을 확인하세요."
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
    audit_unix_home_existence /etc/passwd 100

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
