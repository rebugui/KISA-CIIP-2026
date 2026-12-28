#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-23
# @Category    : Unix Server
# @Platform    : RedHat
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
linux_local_mount_paths() {
    local target source filesystem path
    while read -r target source filesystem; do
        case "$filesystem" in
            ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|nilfs2|overlay|tmpfs) ;;
            *)
                [[ "$source" == /dev/* && "$source" != /dev/fuse ]] || continue
                ;;
        esac
        # findmnt raw output hex-escapes spaces, backslashes and control characters.
        printf -v path '%b' "$target"
        case "$path" in
            /|/proc|/proc/*|/sys|/sys/*|/dev) continue ;;
            /*) printf '%s\0' "$path" ;;
        esac
    done
}

collect_linux_local_scan_roots() {
    local inventory path device root_device complete=true
    roots=(/)
    if inventory="$(command_ran "findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE"; findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" &&
       [[ -n "$inventory" ]] && root_device="$(command_ran "stat -Lc %d /"; stat -Lc '%d' / 2>/dev/null)"; then
        while IFS= read -r -d '' path; do
            if ! device="$(command_ran "stat -Lc %d $path"; stat -Lc '%d' -- "$path" 2>/dev/null)"; then
                complete=false
            elif [[ "$device" != "$root_device" ]]; then
                roots+=("$path")
            fi
        done < <(linux_local_mount_paths <<< "$inventory")
    else
        complete=false
    fi

    [[ "$complete" == true ]]
}

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="지정한 범위의 특수 권한 비트를 모두 확인할 수 없습니다."
    local command_result="" counts root complete=true
    local command_executed="find -xdev -type f로 SUID, SGID, sticky 비트 집계"

    local -a roots=()
    if (( $# == 0 )); then
        collect_linux_local_scan_roots || complete=false
    fi
    for root in "$@"; do
        if [[ "$root" == /* && -d "$root" && ! -L "${root%/}" ]]; then
            roots+=("$root")
        else
            complete=false
        fi
    done
    if (( ${#roots[@]} )); then
        counts="$(command_ran "find -H ${roots[*]} -xdev -type f -perm /7000 -printf %m"; find -H "${roots[@]}" -xdev -type f -perm /7000 -printf '%m\n' 2>/dev/null |
        awk '
            /^[0-7][0-7][0-7][0-7]$/ {
                special=substr($0,1,1)
                if (special ~ /[4567]/) suid++
                if (special ~ /[2367]/) sgid++
                if (special ~ /[1357]/) sticky++
                next
            }
            { invalid++ }
            END { printf "%d:%d:%d:%d", suid, sgid, sticky, invalid }
        ')" || complete=false
    else
        counts=""
    fi
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local suid="${BASH_REMATCH[1]}" sgid="${BASH_REMATCH[2]}"
        local sticky="${BASH_REMATCH[3]}" invalid="${BASH_REMATCH[4]}"
        command_result="검색 경로 ${#roots[@]}개, 일반 파일 SUID ${suid}건, SGID ${sgid}건, sticky ${sticky}건, 검색 완료 ${complete}"
        if [[ "$complete" == true ]] && (( invalid == 0 )); then
            if (( suid + sgid + sticky == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="검색 범위의 일반 파일에 특수 권한 비트가 없습니다."
            else
                inspection_summary="특수 권한 비트가 설정된 파일의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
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
    diagnose "$@"

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
