#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-31
# @Category    : Unix Server
# @Platform    : HP-UX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

# 판정을 확정하지 못한 홈의 계정, 경로와 이유를 남긴다. 호출부의 unknown과 pending을 바꾼다.
record_home_review() {
    local name path
    ciip_display_name name "$1"
    ciip_display_name path "$2"
    unknown=$((unknown + 1))
    pending+=$'\n'"- 추가 확인: $name (${path:-경로 미지정}), $3"
}

audit_unix_home_permissions() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell listing permissions owner checked=0 violations=0 unknown=0
    local details="" pending="" group_list="" group_only=0 reason name path prior prior_unknown uid_value owner_value
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="누락된 홈 또는 확장 ACL의 실제 접근 권한을 확인해야 합니다."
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
            if [[ "$home" != /* || ! -d "$home" ]]; then
                record_home_review "$user" "$home" "홈 디렉터리가 없거나 접근할 수 없음"
                continue
            fi
            if ! listing=$(command_exec LC_ALL=C ls -ldnL "$home" 2>/dev/null); then
                record_home_review "$user" "$home" "소유자·권한 조회 실패"
                continue
            fi
            read -r permissions _ owner _ <<< "$listing"
            if [[ ! "$permissions" =~ ^d[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][+@.]?$ ||
                  ! "$owner" =~ ^-?[0-9]{1,10}$ ]]; then
                record_home_review "$user" "$home" "소유자·권한 해석 불가"
                continue
            fi
            unix_uid_number owner_value "$owner"
            checked=$((checked + 1))
            prior=$violations
            prior_unknown=$unknown
            reason=""
            if (( owner_value != uid_value )); then reason+=", 소유자 불일치"; fi
            if [[ "${permissions:5:1}" == w ]]; then reason+=", 그룹 쓰기 허용"; fi
            if [[ "${permissions:8:1}" == w ]]; then reason+=", 기타 사용자 쓰기 허용"; fi
            if [[ "$permissions" == *+ ]]; then reason+=", 확장 ACL 있음"; fi
            reason="기대 UID $uid, 소유자 UID $owner, 권한 $permissions (${reason#, })"
            # 하한 미만(시스템) 계정은 기타 쓰기만 위반으로 확정하고 소유자 불일치 등은 확인 대상으로 둔다.
            # HP-UX의 nobody(-2)처럼 예약된 UID도 시스템 계정이다.
            if (( (uid_value != 0 && uid_value < uid_min) || uid_value >= 4294967294 )); then
                if [[ "${permissions:8:1}" == w && "${permissions:9:1}" != [tT] ]]; then
                    violations=$((violations + 1))
                elif (( owner_value == 0 )) && [[ "$home" =~ ^/(etc|bin|sbin|usr|usr/bin|usr/sbin|var|var/adm)?$ &&
                        "${permissions:8:1}" != w && "$permissions" != *+ ]]; then
                    :  # root 소유 시스템 디렉터리를 홈으로 쓰는 시스템 계정(기타 쓰기 없음)
                elif (( owner_value != uid_value )) || [[ "${permissions:8:1}" == w || "$permissions" == *+ ]]; then
                    record_home_review "$user" "$home" "$reason"
                fi
            elif (( owner_value != uid_value )) || [[ "${permissions:8:1}" == w ]]; then
                violations=$((violations + 1))
            elif [[ "$permissions" == *+ ]]; then
                record_home_review "$user" "$home" "$reason"
            fi
            if (( violations > prior )); then
                ciip_display_name name "$user"
                ciip_display_name path "$home"
                details+=$'\n'"- 기준 미충족: $name ($path), 기대 UID $uid, 소유자 UID $owner, 권한 $permissions"
            elif (( unknown == prior_unknown )) && [[ "${permissions:5:1}" == w ]]; then
                # 가이드 조치(chmod o-w)는 기타 사용자 쓰기만 없애므로 그룹 쓰기는 참고로 표시한다.
                group_only=$((group_only + 1))
                ciip_display_name name "$user"
                ciip_display_name path "$home"
                group_list+=$'\n'"- 그룹 쓰기 허용: $name ($path), 권한 $permissions"
            fi
        done < <(ciip_account_list passwd "$passwd_file" homes)
    else
        unknown=$((unknown + 1))
    fi

    printf -v command_result -- '- 확인한 로그인 계정 홈: %s건\n- 기준 미충족: %s건\n- 추가 확인 필요: %s건\n- 그룹 쓰기 허용(판정 제외): %s건' "$checked" "$violations" "$unknown" "$group_only"
    [[ -r "$passwd_file" ]] || command_result+=$'\n'"- $passwd_file: 읽기 불가"
    command_result+="$details$pending$group_list"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="해당 계정 소유가 아니거나 기타 사용자 쓰기가 허용된 홈 디렉터리가 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 로컬 로그인 계정 홈의 소유권과 쓰기 권한이 기준을 충족합니다."
    fi
}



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


    local status inspection_summary command_result command_executed=""
    audit_unix_home_permissions /etc/passwd 100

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
