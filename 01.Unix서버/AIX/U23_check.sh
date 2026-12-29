#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-23
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : SUID, SGID, Sticky bit 설정 파일 점검
# @Description : 불필요한 SUID/SGID 파일 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_special_permissions() {
    local exec_end="$1" counts complete=true
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 일반 파일의 특수 권한을 모두 확인할 수 없습니다."
    command_result="- 특수 권한: 확인 불가 (로컬 파일 검색 또는 집계 실패)"

    [[ -x "$BASH" ]] || return 0
    # A failed per-entry -exec predicate needs its own evidence marker.
    counts="$(command_exec find / "$@" -prune -o -type f \
        \( -perm -4000 -o -perm -2000 -o -perm -1000 \) \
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
                if [[ -L "$entry" || ! -f "$entry" ]] ||
                    [[ ! -u "$entry" && ! -g "$entry" && ! -k "$entry" ]]; then
                    printf "unknown\n"
                    continue
                fi
                kinds=""
                if [[ -u "$entry" ]]; then printf "suid\n"; kinds="SUID"; fi
                if [[ -g "$entry" ]]; then printf "sgid\n"; kinds="${kinds:+$kinds }SGID"; fi
                if [[ -k "$entry" ]]; then printf "sticky\n"; kinds="${kinds:+$kinds }sticky"; fi
                detail "$kinds"
            done
        ' ciip-special {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^- / { print; next }
            /^suid$/ { suid++ }
            /^sgid$/ { sgid++ }
            /^sticky$/ { sticky++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d", suid, sgid, sticky, unknown }
        ')" || complete=false
    local details=""
    if [[ "$counts" == *$'\n'* ]]; then
        details=$'\n'"${counts%$'\n'*}"
        counts=${counts##*$'\n'}
    fi
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local suid="${BASH_REMATCH[1]}" sgid="${BASH_REMATCH[2]}"
        local sticky="${BASH_REMATCH[3]}" unknown="${BASH_REMATCH[4]}"
        local scan="완료"
        [[ "$complete" == true ]] || scan="미완료 (발견한 항목만 집계)"
        printf -v command_result -- '- 일반 파일 SUID: %s건\n- SGID: %s건\n- sticky: %s건\n- 확인 필요: %s건\n- 검색 상태: %s' "$suid" "$sgid" "$sticky" "$unknown" "$scan"
        command_result+="$details"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            if (( suid + sgid + sticky == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="검색 범위의 일반 파일에 특수 권한 비트가 없습니다."
            else
                inspection_summary="특수 권한 비트가 설정된 파일의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
            fi
        fi
    fi
}



ITEM_ID="U-23"
ITEM_NAME="SUID, SGID, Sticky bit 설정 파일 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="불필요한 SUID, SGID, Stickybit 설정 제거로 악의적인 사용자의 권한 상승을 방지하기 위함"
GUIDELINE_THREAT="SUID, SGID, Sticky bit 설정이 적절하지 않을 경우, SUID, SGID, Sticky bit가 설정된 파일로 특정 명령어를 실행하여 root 권한 획득이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 실행 파일의 권한에 SUID와 SGID에 대한 설정이 부여되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="주요 실행 파일의 권한에 SUID와 SGID에 대한 설정이 부여된 경우"
GUIDELINE_REMEDIATION="불필요한 SUID,SGID 권한 또는 해당 파일 제거하도록 설정 애플리케이션에서 생성한 파일이나 사용자가 임의로 생성한 파일 등 의심스럽거나 특이한 파일에 SUID 권한이 부여된 경우 제거하도록 설정"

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
        audit_unix_special_permissions ';' "${prune[@]}"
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
