#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-25
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : world writable 파일 점검
# @Description : 전체 쓰기 권한 파일 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_world_writable() {
    local exec_end="$1" counts complete=true
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="지정한 범위의 전체 사용자 쓰기 가능 항목을 모두 확인할 수 없습니다."
    command_result="- 전체 사용자 쓰기 권한: 확인 불가 (검색 또는 집계 실패)"

    [[ -x "$BASH" ]] || return 0
    # A failed per-entry -exec predicate needs its own evidence marker.
    counts="$(command_exec find / "$@" -prune -o -perm -0002 \( -type f -o -type d \) \
        \( -exec "$BASH" -c "$(declare -f ciip_display_name)"'
            detail() {
                local display mode links uid rest metadata
                ciip_display_name display "$entry"
                if metadata=$(LC_ALL=C ls -ldn "$entry") &&
                   read -r mode links uid rest <<< "$metadata" && [[ "$uid" =~ ^[0-9]+$ ]]; then
                    printf -- "- %s: %s, 소유자 UID %s, 권한 %s\n" "$1" "$display" "$uid" "$mode"
                else
                    printf -- "- %s: %s, 소유자·권한 조회 불가\n" "$1" "$display"
                fi
            }
            for entry do
                if [[ -L "$entry" ]]; then
                    printf "unknown\n"
                elif [[ -f "$entry" ]]; then
                    printf "file\n"
                    detail "일반 파일"
                elif [[ -d "$entry" ]]; then
                    if [[ -k "$entry" ]]; then
                        printf "sticky\n"
                        detail "sticky 디렉터리 (참고)"
                    else
                        printf "directory\n"
                        detail "디렉터리 (참고)"
                    fi
                else
                    printf "unknown\n"
                fi
            done
        ' ciip-writable {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^- / { print; next }
            /^file$/ { files++ }
            /^directory$/ { directories++ }
            /^sticky$/ { sticky++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d", files, directories, sticky, unknown }
        ')" || complete=false
    local details=""
    if [[ "$counts" == *$'\n'* ]]; then
        details=$'\n'"${counts%$'\n'*}"
        counts=${counts##*$'\n'}
    fi
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local files="${BASH_REMATCH[1]}" directories="${BASH_REMATCH[2]}"
        local sticky="${BASH_REMATCH[3]}" unknown="${BASH_REMATCH[4]}"
        local scan="완료"
        [[ "$complete" == true ]] || scan="미완료 (발견한 항목만 집계)"
        printf -v command_result -- '- 전체 사용자 쓰기 가능 파일: %s개\n- 쓰기 가능 디렉터리 (sticky 제외): %s개\n- sticky 디렉터리: %s개\n- 확인 필요: %s개\n- 검색 상태: %s' "$files" "$directories" "$sticky" "$unknown" "$scan"
        command_result+="$details"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            if (( files == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="검색 범위에서 전체 사용자 쓰기 가능 일반 파일 및 sticky 비트 없는 쓰기 가능 디렉터리가 없습니다."
                if (( directories > 0 )); then
                    inspection_summary="전체 사용자 쓰기 가능 일반 파일이 없습니다. 디렉터리는 참고 항목입니다."
                fi
            else
                inspection_summary="전체 사용자 쓰기가 허용된 파일과 디렉터리의 설정 사유를 승인 내역과 대조하세요."
            fi
        fi
    fi
}



ITEM_ID="U-25"
ITEM_NAME="world writable 파일 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="worldwritable 파일을 이용한 시스템 접근 및 악의적인 코드 실행을 방지하기 위함"
GUIDELINE_THREAT="시스템 파일과 같은 중요 파일에 world writable이 적용될 경우, 일반 사용자 및 비인가자가 해당 파일을 임의로 수정, 제거할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="worldwritable 파일이 존재하지 않거나, 존재 시 설정 이유를 인지하고 있는 경우"
GUIDELINE_CRITERIA_BAD="worldwritable 파일이 존재하나 설정 이유를 인지하지 못하고 있는 경우"
GUIDELINE_REMEDIATION="worldwritable 파일 존재 여부를 확인하고 불필요한 경우 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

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
        audit_unix_world_writable ';' "${prune[@]}"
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
