#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-26
# @Category    : Unix Server
# @Platform    : RedHat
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
    local -a reference_paths=()
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/dev 파일 시스템을 모두 확인할 수 없습니다."
    local command_result="- /dev 장치 집계: 확인 불가 (디렉터리 없음 또는 집계 실패)" complete=false

    # /dev 아래의 별도 로컬 마운트(shm·pts·mqueue 제외)도 검색한다.
    local dev_roots=(/dev) target source filesystem path display
    local mount_list="" network_paths="" mount_note="" remote_root=false separate_dev=false
    if ! mount_list="$(command_exec findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" || [[ -z "$mount_list" ]]; then
        mount_note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    fi
    while read -r target source filesystem; do
        case "$target" in
            /dev/shm|/dev/shm/*|/dev/mqueue|/dev/mqueue/*) continue ;;
            /dev) separate_dev=true ;;
            /|/dev/*) ;;
            *) continue ;;
        esac
        case "$filesystem" in
            devpts|mqueue|proc|sysfs|autofs|fuse.lxcfs|fuse.gvfsd-fuse|fuse.portal) continue ;;
            nfs|nfs[234]|cifs|smbfs|smb3|ncpfs|afs|glusterfs|ceph|lustre|gpfs|9p|davfs|beegfs|virtiofs|vboxsf|fuse|fuse.*)
                if [[ "$target" == / ]]; then remote_root=true; else network_paths+="$target "; fi
                continue ;;
        esac
        printf -v path '%b' "$target"
        [[ "$path" != /dev/* ]] || dev_roots+=("$path")
    done <<< "$mount_list"
    if [[ "$remote_root" == true && "$separate_dev" == false ]]; then network_paths+="/ "; fi
    if [[ -z "$mount_note" && -n "$network_paths" ]]; then
        mount_note="네트워크 마운트는 검색하지 않았습니다: ${network_paths% }"
    fi

    if [[ -d /dev ]]; then
        local devices=0 files=0 filelinks=0 broken=0 invalid=0 kind
        local regular_list="" link_list="" broken_list=""
        while IFS= read -r -d '' kind; do
            case "$kind" in
                '') complete=true; break ;;
                b|c) devices=$((devices+1)); continue ;;
            esac
            IFS= read -r -d '' path || break
            if [[ "$kind" == f ]]; then reference_paths+=("$path"); fi
            # find의 -xtype은 버전에 따라 순환 링크에서 오류를 내므로 링크 대상은 셸에서 확인한다.
            # /dev/stderr처럼 점검 과정의 출력을 가리키는 링크가 섞이지 않게 입출력을 비우고 확인한다.
            if [[ "$kind" == l ]] && { [[ -e "$path" ]]; } </dev/null >/dev/null 2>&1; then
                { [[ -f "$path" ]]; } </dev/null >/dev/null 2>&1 || continue
                kind=filelink
            fi
            ciip_display_name display "$path"
            case "$kind" in
                f) files=$((files+1)); regular_list+=$'\n'"  - $display" ;;
                filelink) filelinks=$((filelinks+1)); link_list+=$'\n'"  - $display" ;;
                l) broken=$((broken+1)); broken_list+=$'\n'"  - $display" ;;
                *) invalid=$((invalid+1)) ;;
            esac
        done < <(command_exec find "${dev_roots[@]}" -xdev \( -path /dev/mqueue -o -path /dev/shm \) -prune -o \
            \( -type b -o -type c \) -printf '%y\0' -o \
            \( -type f -o -type l \) -printf '%y\0%p\0' </dev/null 2>/dev/null && printf '\0')
        command_result="- /dev 장치 노드: ${devices}개"$'\n'"- 일반 파일: ${files}개$regular_list"
        command_result+=$'\n'"- 일반 파일 링크(판정 제외): ${filelinks}개$link_list"
        command_result+=$'\n'"- 끊어졌거나 순환하는 링크(판정 제외): ${broken}개$broken_list"
        command_result+=$'\n'"- 형식 오류: ${invalid}건"
        if [[ "$complete" == true ]]; then
            command_result+=$'\n- 검색: 완료'
        else
            command_result+=$'\n- 검색: 미완료 (확인된 항목만 집계)'
        fi
        if [[ "$complete" == true ]] && (( invalid == 0 )); then
            # 가이드 점검 명령(find /dev -type f)대로 일반 파일만 판정하고 링크는 참고로 표시한다.
            if (( devices > 0 && files == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="/dev 파일 시스템에서 일반 파일을 발견하지 못했습니다."
            elif (( files > 0 )); then
                inspection_summary="/dev의 일반 파일을 장치 설정과 운영 승인 내역에 대조하세요."
            fi
        fi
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
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
