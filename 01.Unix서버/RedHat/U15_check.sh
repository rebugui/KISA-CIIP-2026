#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-15
# @Category    : UNIX > 2. 파일 및 디렉토리 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 파일 및 디렉터리 소유자 설정
# @Description : 소유자가 존재하지 않는 파일 및 디렉터리 존재 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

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

audit_linux_orphan_ownership() {
    local path device row name display mode complete details="" total=0 group_only=0 errors=0
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="파일 시스템 검색이 완료되지 않았습니다."

    collect_linux_local_scan_roots || errors=$((errors + 1))

    for path in ${roots[@]+"${roots[@]}"}; do
        if ! device="$(command_exec stat -Lc '%d' -- "$path" 2>/dev/null)"; then
            errors=$((errors + 1))
            continue
        fi
        # find evaluates mountpoint entries even when -xdev prevents descent.
        complete=false
        while IFS= read -r -d '' row; do
            if [[ "$row" == done ]]; then complete=true; continue; fi
            # 판단기준은 소유자만 다루므로 그룹만 없는 항목은 개수만 알린다.
            if [[ "$row" == group:* ]]; then
                [[ "${row#group:}" != "$device" ]] || group_only=$((group_only + 1))
                continue
            fi
            # 파일 이름이 로캘에 맞지 않을 수 있으므로 앞의 숫자 부분만 정규식으로 확인한다.
            name="${row#*:*:*:}"
            [[ "${row%"$name"}" =~ ^([0-9]+):([0-9]+):([0-7]{1,4}):$ ]] || { errors=$((errors + 1)); continue; }
            [[ "${BASH_REMATCH[1]}" == "$device" ]] || continue
            total=$((total + 1))
            printf -v mode '%04o' "$((8#${BASH_REMATCH[3]}))"
            ciip_display_name display "$name"
            details+=$'\n'"  - $display ($mode, UID ${BASH_REMATCH[2]}, 계정 없음)"
        done < <(command_exec find "$path" -xdev \( -nouser -printf '%D:%U:%m:%p\0' -o -nogroup -printf 'group:%D\0' \) 2>/dev/null && printf 'done\0')
        [[ "$complete" == true ]] || errors=$((errors + 1))
    done
    command_result="- 검색 시작 경로: ${#roots[@]}개"$'\n'"- 검색 오류: ${errors}건"
    command_result+=$'\n'"- 검색에서 발견한 소유자 없는 항목: ${total}건"
    if (( errors )); then
        command_result+=" (오류가 발생한 범위는 확인 불가)"
    fi
    command_result+="$details"$'\n'"- 그룹만 없는 항목(판정 제외): ${group_only}건"
    if (( total > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="검색 범위에서 소유자가 없는 파일 시스템 항목이 발견됐습니다."
    elif (( errors == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="검색한 파일 시스템에서 소유자가 없는 항목을 발견하지 못했습니다."
    fi
}


ITEM_ID="U-15"
ITEM_NAME="파일 및 디렉터리 소유자 설정"
SEVERITY="(상)"

# 가이드라인 정보
GUIDELINE_PURPOSE="소유자가 존재하지 않는 파일 및 디렉터리를 제거 또는 관리하여 임의의 사용자가 해당 파일을 열람, 수정하는 행위를 사전에 차단하기 위함"
GUIDELINE_THREAT="소유자가 존재하지 않는 파일의 UID와 동일한 값으로 특정 계정의 UID를 변경하면 해당 파일의 소유자가 되어 모든 작업이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="소유자가 존재하지 않는 파일 및 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="소유자가 존재하지 않는 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="소유자가 존재하지 않는 파일 및 디렉터리 제거 또는 소유자 변경 설정"

diagnose() {
    local status inspection_summary command_result
    audit_linux_orphan_ownership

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
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check observed '탐색할 수 없는 마운트 및 하위 디렉터리에서도 소유자·그룹 없는 항목을 검색하세요.' \
            /proc/self/mountinfo /
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
