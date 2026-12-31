#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-25
# @Category    : Unix Server
# @Platform    : RedHat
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
    if inventory="$(command_exec findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" &&
       [[ -n "$inventory" ]] && root_device="$(command_exec stat -Lc '%d' / 2>/dev/null)"; then
        while IFS= read -r -d '' path; do
            if ! device="$(command_exec stat -Lc '%d' -- "$path" 2>/dev/null)"; then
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

audit_linux_world_writable() {
    local root device complete=true record path display entry finished
    local file_list="" dir_list="" sticky_list="" dev kind mode
    local files=0 directories=0 sticky=0
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="지정한 범위의 전체 사용자 쓰기 가능 항목을 모두 확인할 수 없습니다."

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

    reference_scan_roots=(${roots[@]+"${roots[@]}"})
    for root in ${roots[@]+"${roots[@]}"}; do
        if ! device="$(command_exec stat -Lc '%d' -- "$root" 2>/dev/null)"; then
            complete=false
            continue
        fi
        finished=false
        while IFS= read -r -d '' record; do
            if [[ -z "$record" ]]; then finished=true; break; fi
            IFS= read -r -d '' path || break
            IFS=: read -r dev kind mode <<< "$record"
            [[ "$dev" == "$device" ]] || continue
            reference_paths+=("$path")
            ciip_display_name display "$path"
            entry=$'\n'"  - $display ($mode)"
            if [[ "$kind" == f ]]; then
                files=$((files+1)); file_list+="$entry"
            elif [[ "$mode" =~ ^[1357][0-7]{3}$ ]]; then
                sticky=$((sticky+1)); sticky_list+="$entry"
            else
                directories=$((directories+1)); dir_list+="$entry"
            fi
        done < <(command_exec find -H "$root" -xdev -perm -0002 \( -type f -o -type d \) \
            -printf '%D:%y:%m\0%p\0' 2>/dev/null && printf '\0')
        [[ "$finished" == true ]] || complete=false
    done
    command_result="- 검색 경로: ${#roots[@]}개"$'\n'"- 전체 사용자 쓰기 가능 파일: ${files}개$file_list"
    command_result+=$'\n'"- 전체 사용자 쓰기 가능 디렉터리(sticky 제외): ${directories}개$dir_list"
    command_result+=$'\n'"- 전체 사용자 쓰기 가능 sticky 디렉터리: ${sticky}개$sticky_list"
    if [[ "$complete" == true ]]; then
        command_result+=$'\n- 검색: 완료'
    else
        command_result+=$'\n- 검색: 미완료 (확인된 항목만 집계)'
    fi
    if [[ "$complete" == true ]]; then
        # U-25의 판정 대상은 일반 파일이다. 디렉터리는 참고로만 표시한다.
        if (( files == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            if (( directories )); then
                inspection_summary="검색 범위에서 전체 사용자 쓰기 가능 일반 파일이 없습니다. 디렉터리 목록은 참고용입니다."
            else
                inspection_summary="검색 범위에서 전체 사용자 쓰기 가능 파일 및 sticky 비트 없는 쓰기 가능 디렉터리가 없습니다."
            fi
        else
            inspection_summary="전체 사용자 쓰기가 허용된 일반 파일의 설정 사유를 승인 내역과 대조하세요."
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
    local -a reference_paths=()
    local -a reference_scan_roots=()
    local status inspection_summary command_result
    audit_linux_world_writable "$@"
    if (( $# )); then
        local display
        ciip_display_name display "$*"
        command_result+=$'\n'"- 확인 범위: 인자로 지정한 경로 $display"
    fi

    if (( $# > 0 )) && [[ "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        local scope
        ciip_display_name scope "$*"
        inspection_summary="인자로 지정한 경로만 검색했습니다($scope). 나머지 파일시스템을 확인하세요."
    fi

    # 네트워크 마운트가 있거나 목록을 읽지 못하면 양호로 보지 않는다.
    local mount_list="" network_paths="" mount_note=""
    if ! mount_list="$(command_exec findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" || [[ -z "$mount_list" ]]; then
        mount_note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    else
        network_paths="$(awk '$NF ~ /^(nfs[234]?|cifs|smbfs|smb3|ncpfs|afs|glusterfs|fuse\.glusterfs|ceph|fuse\.ceph|fuse\.sshfs|lustre|gpfs|9p|davfs|fuse\.davfs|fuse\.s3fs|beegfs)$/ { printf "%s ", $1 }' <<< "$mount_list")"
        # 로컬·가상으로 알려진 것 외의 FUSE, 가상머신 공유 폴더도 검색하지 않은 원격 경로로 본다.
        network_paths+="$(awk '$NF == "virtiofs" || $NF == "vboxsf" || ($NF ~ /^fuse(\.|$)/ && $NF !~ /^fuse\.(lxcfs|gvfsd-fuse|portal|glusterfs|ceph|sshfs|davfs|s3fs)$/ && ($(NF-1) !~ /^\/dev\// || $(NF-1) == "/dev/fuse")) { printf "%s ", $1 }' <<< "$mount_list")"
        [[ -z "$network_paths" ]] || mount_note="네트워크 마운트는 검색하지 않았습니다: ${network_paths% }"
    fi
    if [[ -n "$mount_note" ]]; then
        command_result+=$'\n'"- 확인 범위: $mount_note"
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
    diagnose "$@"

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
