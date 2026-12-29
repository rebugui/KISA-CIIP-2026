#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-15
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : 파일 및 디렉터리 소유자 설정
# @Description : 소유자가 존재하지 않는 파일 및 디렉터리 확인 (고아 파일 탐지)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_orphan_ownership() {
    local exec_end="$1" count=""
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 파일 시스템 검색이 완료되지 않았습니다."
    command_result="- 소유자 미등록: 확인 불가 (검색 또는 집계 실패)"
    local total scan_complete=true

    # 경로에 줄바꿈이 있어도 한 줄로 표시한다.
    # A failed per-entry -exec predicate must not lose a match found by -nouser/-nogroup.
    if [[ ! -x /usr/bin/printf || ! -x /bin/sh ]] || ! count="$(command_exec find / "$@" -prune -o \
        \( -nouser \( -exec "$BASH" -c "$(declare -f ciip_display_name)"'
                for entry do
                    printf "orphan\n"
                    ciip_display_name display "$entry"
                    if metadata=$(LC_ALL=C ls -ldn "$entry") &&
                       read -r mode links uid rest <<< "$metadata" && [[ "$uid" =~ ^[0-9]+$ ]]; then
                        printf -- "- 소유자 미등록: %s, 소유자 UID %s, 권한 %s\n" "$display" "$uid" "$mode"
                    else
                        printf -- "- 소유자 미등록: %s, 소유자·권한 조회 불가\n" "$display"
                    fi
                done
            ' ciip-orphan {} "$exec_end" \
             -o -exec /bin/sh -c 'printf "orphan\n"' \; \) \
           -o \( -type f -o -type d \) -nogroup \( -exec /usr/bin/printf 'group%.0s\n' {} "$exec_end" \
             -o -exec /bin/sh -c 'printf "group\n"' \; \) \) 2>/dev/null |
        awk '/^- / { print; next } /^orphan$/ { count++ } /^group$/ { group++ } END { print count+0, group+0 }')"; then
        scan_complete=false
    fi
    local details=""
    if [[ "$count" == *$'\n'* ]]; then
        details=$'\n'"${count%$'\n'*}"
        count="${count##*$'\n'}"
    fi
    if [[ "$count" =~ ^[[:space:]]*([0-9]+)[[:space:]]+([0-9]+)[[:space:]]*$ ]]; then
        total="${BASH_REMATCH[1]}"
        local group_only="${BASH_REMATCH[2]}"
        command_result="- 소유자 미등록: ${total}건"
        command_result+=$'\n'"- 그룹만 미등록(판정 제외): ${group_only}건"
        if [[ "$scan_complete" == true ]]; then
            command_result+=$'\n- 검색 상태: 완료'
        else
            command_result+=$'\n- 검색 상태: 미완료'
        fi
        command_result+="$details"
        if (( 10#$total > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="검색 범위에서 소유자가 없는 파일이나 디렉터리를 발견했습니다."
        elif [[ "$scan_complete" == true ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="검색한 로컬 파일 시스템에서 소유자가 없는 파일 또는 디렉터리를 발견하지 못했습니다."
        fi
    fi
}



ITEM_ID="U-15"
ITEM_NAME="파일 및 디렉터리 소유자 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="소유자가 존재하지 않는 파일 및 디렉터리를 제거 또는 관리하여 임의의 사용자가 해당 파일을 열람, 수정하는 행위를 사전에 차단하기 위함"
GUIDELINE_THREAT="소유자가 존재하지 않는 파일의 UID와 동일한 값으로 특정 계정의 UID를 변경하면 해당 파일의 소유자가 되어 모든 작업이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="소유자가 존재하지 않는 파일 및 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="소유자가 존재하지 않는 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="소유자가 존재하지 않는 파일 및 디렉터리 제거 또는 소유자 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================


diagnose() {
    local status inspection_summary command_result
    # 네트워크 마운트 지점은 내려가지 않는다(NFS 외 유형 포함).
    local prune=('(' -fstype nfs) mount_path mount_type search=true
    if unix_read_mounts AIX && (( ${#UNIX_NETWORK_MOUNTS[@]} )); then
        # find 가 -path 를 지원하지 않으면 전체 검색이 실패하므로 먼저 확인한다.
        if command_exec find /dev/null -path /dev/null -prune >/dev/null 2>&1; then
            for mount_path in "${UNIX_NETWORK_MOUNTS[@]}"; do
                prune+=(-o -path "$mount_path")
            done
        else
            for mount_type in "${UNIX_NETWORK_TYPES[@]}"; do
                [[ "$mount_type" == nfs ]] || search=false
            done
        fi
    fi
    prune+=(')')
    if [[ "$search" == true ]]; then
        audit_unix_orphan_ownership ';' "${prune[@]}"
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="NFS 외 네트워크 마운트를 검색에서 제외할 수 없어 검색하지 않았습니다."
        command_result="- 검색 상태: 미실행"
    fi
    unix_network_mount_gate AIX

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

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
