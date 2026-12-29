#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-17
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : 시스템 시작 스크립트 권한 설정
# @Description : /etc/init.d/* 권한 755 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

linux_startup_link_parent_metadata() {
    local link target resolved path parent
    local -A directories=([/]=1)
    for link in "$@"; do
        if ! IFS= read -r -d '' target < <(readlink -z -- "$link") ||
           ! IFS= read -r -d '' resolved < <(realpath -ez -- "$link"); then
            printf 'unresolved-link-parent\n'
            continue
        fi
        [[ "$target" == /* ]] || target="${link%/*}/$target"
        # Inspect both the written route and the resolved route without opening the unit.
        for path in "$target" "$resolved"; do
            parent="${path%/*}"
            while [[ -n "$parent" && ! "${directories[$parent]+present}" ]]; do
                directories["$parent"]=1
                parent="${parent%/*}"
            done
        done
    done
    LC_ALL=C stat -Lc '%u:%a:%F:%t:%T:linked-parent' -- "${!directories[@]}" ||
        printf 'unresolved-link-parent\n'
}

audit_linux_startup_permissions() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="시작 파일을 모두 조회할 수 없습니다."
    command_result="- 시작 파일: 확인 불가 (시작 디렉터리가 없거나 검색 실패)"
    local counts path scan_ok=true library="${BASH_SOURCE[0]}"
    command_none "SysV 및 systemd 시작 디렉터리를 찾을 수 없음"
    local paths=()
    for path in /etc/init.d /etc/rc.d /etc/rc[0-6S].d \
        /etc/systemd/system /etc/systemd/system.control /etc/systemd/system.attached \
        /run/systemd/system /run/systemd/system.control /run/systemd/system.attached /run/systemd/transient \
        /run/systemd/generator.early /run/systemd/generator /run/systemd/generator.late \
        /usr/local/lib/systemd/system /usr/lib/systemd/system; do
        [[ -d "$path" ]] && paths+=("$path")
    done

    if [[ -d /lib/systemd/system && ! /lib/systemd/system -ef /usr/lib/systemd/system ]]; then
        paths+=(/lib/systemd/system)
    fi

    if (( ${#paths[@]} )); then
        counts="$(command_exec find -H "${paths[@]}" \( -type l -xtype d -printf 'unscanned-directory\n' \) -o \
            \( \( -type f -o -type l -o -type d \) \
            -exec env LC_ALL=C stat -Lc '%u:%a:%F:%t:%T' -- {} + \
            \( ! -type l -o ! -xtype f -o -exec "$BASH" -c \
                'source "$1"; shift; linux_startup_link_parent_metadata "$@"' bash "$library" {} + \) \) 2>/dev/null |
            awk -F: '
                NF == 5 && $3 == "character special file" && $4 == "1" && $5 == "3" { next }
                NF == 6 && ($6 != "linked-parent" || $3 != "directory") { invalid++; next }
                (NF != 5 && NF != 6) || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-7]+$/ ||
                    $3 !~ /^(directory|regular( empty)? file)$/ { invalid++; next }
                {
                    # 판단기준 대상은 시작 스크립트 파일이다.
                    if ($3 == "directory") { directories++; next }
                    checked++
                    if ($1 != 0) violations++
                    else if ($6 == "linked-parent" && $2 ~ /^[1357][0-7][0-7][2367]$/) parent_review++
                    else if ($2 ~ /[2367]$/) violations++
                    else if ($2 ~ /[2367][0-7]$/) group_writable++
                }
                END { printf "%d:%d:%d:%d:%d:%d", checked, violations, invalid, group_writable, directories, parent_review }
            ')" || scan_ok=false
        if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            local checked="${BASH_REMATCH[1]}" violations="${BASH_REMATCH[2]}" invalid="${BASH_REMATCH[3]}"
            local group_writable="${BASH_REMATCH[4]}" directories="${BASH_REMATCH[5]}" parent_review="${BASH_REMATCH[6]}"
            command_result="- 시작 파일·링크 대상: ${checked}건"$'\n'"- 디렉터리: ${directories}건"
            command_result+=$'\n'"- 기준 미충족: ${violations}건"$'\n'"- 형식 오류: ${invalid}건"
            command_result+=$'\n'"- 그룹 쓰기: ${group_writable}건"$'\n'"- 링크 상위 sticky 경로 검토: ${parent_review}건"
            if [[ "$scan_ok" == true ]]; then
                command_result+=$'\n- 검색: 완료'
            else
                command_result+=$'\n- 검색: 일부 실패'
            fi
            if (( violations > 0 )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="root 소유가 아니거나 기타 사용자 쓰기가 허용된 시작 파일이 있습니다."
            elif [[ "$scan_ok" == true ]] && (( checked > 0 && invalid == 0 && group_writable == 0 && parent_review == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="확인한 SysV 및 systemd 시작 파일의 소유자와 그룹 및 기타 사용자 쓰기 권한이 기준을 충족합니다."
            elif (( group_writable > 0 )); then
                inspection_summary="쓰기 권한을 가진 그룹의 구성원과 관리 권한을 확인하세요."
            elif (( parent_review > 0 )); then
                inspection_summary="sticky 비트가 있는 링크 상위 경로에서 파일을 바꿀 수 있는 계정을 확인하세요."
            fi
        fi
    fi
}



ITEM_ID="U-17"
ITEM_NAME="시스템 시작 스크립트 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="시스템 시작 스크립트 파일을 관리자만 제어할 수 있게하여 비인가자들의 임의적인 파일 변조를 방지하기 위함"
GUIDELINE_THREAT="시스템 시작 스크립트 파일의 소유권 및 권한 설정이 미흡할 경우, 비인가자가 스크립트의 내용 변경 등을 통해 시스템 침입 등 악용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="시스템 시작 스크립트 파일의 소유자가 root이고, 일반 사용자의 쓰기 권한이 제거된 경우"
GUIDELINE_CRITERIA_BAD="시스템 시작 스크립트 파일의 소유자가 root가 아니거나, 일반 사용자의 쓰기 권한이 부여된 경우"
GUIDELINE_REMEDIATION="시스템 시작 스크립트 파일 소유자 및 권한 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result
    audit_linux_startup_permissions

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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
