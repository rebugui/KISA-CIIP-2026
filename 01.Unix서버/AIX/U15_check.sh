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
    command_executed="find / $* -prune -o ( -nouser; ( -type f -o -type d ) -nogroup 은 참고 )"
    command_result="소유자 미등록 항목 수를 확인할 수 없습니다."
    local total scan_complete=true

    # Count records without exposing paths or treating newlines in a name as separators.
    # A failed per-entry -exec predicate must not lose a match found by -nouser/-nogroup.
    if [[ ! -x /usr/bin/printf || ! -x /bin/sh ]] || ! count="$(command_ran "find / $* -prune -o (-nouser -o -nogroup) 전체 검색"; find / "$@" -prune -o \
        \( -nouser \( -exec /usr/bin/printf 'orphan%.0s\n' {} "$exec_end" \
             -o -exec /bin/sh -c 'printf "orphan\n"' \; \) \
           -o \( -type f -o -type d \) -nogroup \( -exec /usr/bin/printf 'group%.0s\n' {} "$exec_end" \
             -o -exec /bin/sh -c 'printf "group\n"' \; \) \) 2>/dev/null |
        awk '/^orphan$/ { count++ } /^group$/ { group++ } END { print count+0, group+0 }')"; then
        scan_complete=false
    fi
    if [[ "$count" =~ ^[[:space:]]*([0-9]+)[[:space:]]+([0-9]+)[[:space:]]*$ ]]; then
        total="${BASH_REMATCH[1]}"
        local group_only="${BASH_REMATCH[2]}"
        command_result="소유자 미등록 ${total}건, 참고(판정 제외): 그룹만 미등록 ${group_only}건 / 검색 완료 ${scan_complete}"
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
    local status inspection_summary command_result command_executed
    # 네트워크 마운트 지점은 내려가지 않는다(NFS 외 유형 포함).
    local prune=('(' -fstype nfs) mount_path mount_type search=true
    if unix_read_mounts AIX && (( ${#UNIX_NETWORK_MOUNTS[@]} )); then
        # find 가 -path 를 지원하지 않으면 전체 검색이 실패하므로 먼저 확인한다.
        if find /dev/null -path /dev/null -prune >/dev/null 2>&1; then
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
        command_executed="mount"
        command_result="검색 미실행"
    fi
    unix_network_mount_gate AIX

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

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
