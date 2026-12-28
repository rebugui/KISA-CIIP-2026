#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-26
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : /dev에 존재하지 않는 device 파일 점검
# @Description : device 파일 무결성 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-26"
ITEM_NAME="/dev에 존재하지 않는 device 파일 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="허용한 호스트만 서비스를 사용하게하여 서비스 취약점을 이용한 외부자 공격을 방지하기 위함"
GUIDELINE_THREAT="공격자는 rootkit 설정 파일들을 서버 관리자가 쉽게 발견하지 못하도록 /dev 디렉터리에 device 파일인 것처럼 위장하는 수법을 사용하는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/dev 디렉터리에 대한 파일 점검 후 존재하지 않는 device 파일을 제거한 경우"
GUIDELINE_CRITERIA_BAD="/dev 디렉터리에 대한 파일 미점검 또는 존재하지 않는 device 파일을 방치한 경우"
GUIDELINE_REMEDIATION="major, minor number를 가지지 않는 device 파일 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/dev 파일 시스템을 모두 확인할 수 없습니다."
    local command_result="" counts complete=true
    local command_executed="find /dev -xdev로 장치 노드, 일반 파일, 일반 파일 링크 및 끊어진 링크 집계"

    # /dev 아래의 별도 로컬 마운트(shm·pts·mqueue 제외)도 검색한다.
    local dev_roots=(/dev) target source filesystem path
    while read -r target source filesystem; do
        case "$filesystem" in devpts|mqueue|proc|sysfs|autofs|nfs|nfs[234]|cifs|smbfs|smb3|ncpfs|afs|glusterfs|ceph|lustre|gpfs|9p|davfs|beegfs|virtiofs|vboxsf|fuse|fuse.*) continue ;; esac
        printf -v path '%b' "$target"
        case "$path" in /dev/shm|/dev/shm/*) continue ;; /dev/*) dev_roots+=("$path") ;; esac
    done < <(command_ran "findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE"; findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)

    if [[ -d /dev ]]; then
        counts="$(command_ran "find ${dev_roots[*]} -xdev ( -path /dev/mqueue -o -path /dev/shm ) -prune -o ( -type l -xtype f -o -type b -o -type c -o -type f -o -xtype l )"; find "${dev_roots[@]}" -xdev \( -path /dev/mqueue -o -path /dev/shm \) -prune -o \
            \( -type l -xtype f \) -printf 'filelink\n' -o \
            \( -type b -o -type c -o -type f -o -xtype l \) -printf '%y\n' </dev/null 2>/dev/null |
            awk '
                /^[bc]$/ { devices++; next }
                /^f$/ { files++; next }
                /^filelink$/ { filelinks++; next }
                /^l$/ { broken++; next }
                { invalid++ }
                END { printf "%d:%d:%d:%d:%d", devices, files, filelinks, broken, invalid }
            ')" || complete=false
        if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            local devices="${BASH_REMATCH[1]}" files="${BASH_REMATCH[2]}"
            local filelinks="${BASH_REMATCH[3]}" broken="${BASH_REMATCH[4]}" invalid="${BASH_REMATCH[5]}"
            command_result="/dev 장치 노드 ${devices}개, 일반 파일 ${files}개, 일반 파일 링크 ${filelinks}개, 끊어졌거나 순환하는 링크 ${broken}개, 검색 완료 ${complete}"
            if [[ "$complete" == true ]] && (( invalid == 0 )); then
                if (( devices > 0 && files == 0 && filelinks == 0 && broken == 0 )); then
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="/dev 파일 시스템에서 일반 파일, 일반 파일 링크 또는 끊어진 링크를 발견하지 못했습니다."
                elif (( files > 0 || filelinks > 0 || broken > 0 )); then
                    inspection_summary="/dev의 일반 파일, 일반 파일 링크 및 끊어진 링크를 장치 설정과 운영 승인 내역에 대조하세요."
                fi
            fi
        fi
    fi

    # 네트워크 마운트가 있거나 목록을 읽지 못하면 양호로 보지 않는다.
    local mount_list="" network_paths="" mount_note=""
    if ! mount_list="$(command_ran "findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE"; findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" || [[ -z "$mount_list" ]]; then
        mount_note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    else
        network_paths="$(awk '$NF ~ /^(nfs[234]?|cifs|smbfs|smb3|ncpfs|afs|glusterfs|fuse\.glusterfs|ceph|fuse\.ceph|fuse\.sshfs|lustre|gpfs|9p|davfs|fuse\.davfs|fuse\.s3fs|beegfs)$/ { printf "%s ", $1 }' <<< "$mount_list")"
        # 로컬·가상으로 알려진 것 외의 FUSE, 가상머신 공유 폴더도 검색하지 않은 원격 경로로 본다.
        network_paths+="$(awk '$NF == "virtiofs" || $NF == "vboxsf" || ($NF ~ /^fuse(\.|$)/ && $NF !~ /^fuse\.(lxcfs|gvfsd-fuse|portal|glusterfs|ceph|sshfs|davfs|s3fs)$/ && ($(NF-1) !~ /^\/dev\// || $(NF-1) == "/dev/fuse")) { printf "%s ", $1 }' <<< "$mount_list")"
        [[ -z "$network_paths" ]] || mount_note="네트워크 마운트는 검색하지 않았습니다: ${network_paths% }"
    fi
    if [[ -n "$mount_note" ]]; then
        command_result+=$'\n'"$mount_note"
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="$mount_note"
        fi
    fi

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
