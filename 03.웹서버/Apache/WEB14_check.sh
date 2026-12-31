#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-14
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 웹 서비스 경로 내 파일의 접근 통제
# @Description : 웹 서비스 주요 설정 파일과 디렉터리의 접근 권한 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1
source "$SCRIPT_DIR/lib/account_sources.sh" || exit 1

ITEM_ID="WEB-14"
ITEM_NAME="웹 서비스 경로 내 파일의 접근 통제"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 서비스 경로의 파일들에 관리자를 제외한 일반 사용자의 파일 접근 권한을 제거함으로써 인가되지 않은 사용자가 허용되지 않는 파일에 접근하는 것을 차단하기 위함"
GUIDELINE_THREAT="웹 서비스 경로 파일에 비인가자가 접근 가능한 경우, 해당 파일의 수정 및 삭제로 인해 웹 서비스 운영 장애 및 계정 비밀번호 정보 등의 중요한 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여된 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리에 불필요한 접근 권한 제거 설정"

# Judge the original of a link that the check found. The link and the directories
# above it can only add a manual review. Sets web_paths to the paths to inspect.
collect_config_path() {
    local path="$1"
    web_paths=("$path")
    [[ -L "${path%/}" ]] || return 0
    if ! ciip_web_link_origin "${path%/}" "$approved_uid"; then return 0; fi
    if [[ -d "$web_link_original" ]]; then web_paths=("${web_link_original%/}/")
    else web_paths=("$web_link_original" "${web_link_original%/*}/"); fi
    [[ $'\n'"$details"$'\n' != *$'\n'"- ${path%/}: 링크, 원본 "* ]] || return 0
    details+=$'\n'"- ${path%/}: 링크, 원본 $web_link_original"
    if [[ -n "$web_link_unsafe" && "$web_link_unsafe" != "$web_link_original" &&
          "$web_link_unsafe" != "${web_link_original%/*}" ]]; then
        details+=$'\n'"- $web_link_unsafe: 링크 경로의 소유자·쓰기 권한 확인 필요"
        unresolved=$((unresolved+1))
    fi
}

diagnose_web_config_permissions() {
    local approved_uid="$1" approved_gid="$2"
    shift 2
    local path state mode uid gid listing permissions ls_flags="-ld" mask supplied=$# seen=$'\n' index=0
    local checked=0 exposed=0 unresolved=0 details="" result summary evidence folders
    local -a originals=()
    if [[ "$(command_exec uname -s)" == Darwin ]]; then ls_flags="-lde"; fi

    # The files Apache reads and their directories follow the supplied paths.
    apache_collect files
    if (( ! ap_complete )) && { (( ! supplied )) || apache_config_unknown; }; then unresolved=$((unresolved+1)); fi
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        originals+=("$path")
        collect_config_path "$path"; set -- "$@" "${web_paths[@]}"
        collect_config_path "${path%/*}/"; set -- "$@" "${web_paths[@]}"
    done <<< "$(apache_paths config)"

    for path in "$@"; do
        index=$((index+1))
        [[ "$seen" != *$'\n'"$path"$'\n'* ]] || continue
        seen+="$path"$'\n'
        if [[ "$path" != /* || -L "${path%/}" || ( ! -f "$path" && ! -d "$path" ) ]] ||
            ! state="$(apache_path_state "$path")" ||
            ! gid="$(command_value stat -c '%g' "$path" 2>/dev/null || command_value stat -f '%g' "$path" 2>/dev/null)" ||
            [[ ! "$gid" =~ ^[0-9]+$ ]]; then
            unresolved=$((unresolved+1))
            if [[ -L "${path%/}" ]]; then details+=$'\n'"- $path: 링크이므로 원본 확인 필요"
            else details+=$'\n'"- $path: 소유자·권한 확인 불가"; fi
            continue
        fi
        read -r uid mode <<< "$state"
        checked=$((checked+1))
        details+=$'\n'"- $path: 소유자 UID $uid, 그룹 GID $gid, 권한 $mode"
        # A directory found automatically is VULNERABLE only when others can write to it.
        mask=0007
        if (( index > supplied )) && [[ -d "$path" ]]; then mask=0002; fi
        if (( (8#$mode & mask) != 0 )); then
            exposed=$((exposed+1))
            details+=" (기타 사용자 권한 있음)"
        elif ! listing="$(command_value LC_ALL=C ls "$ls_flags" "$path" 2>/dev/null)"; then
            unresolved=$((unresolved+1))
        else
            read -r permissions _ <<< "$listing"
            if [[ ! "$approved_uid" =~ ^[0-9]+$ || "$uid" != "$approved_uid" ||
                  "$permissions" == *+ || "$listing" == *$'\n'* ]] ||
                (( (8#$mode & 07027) != 0 )) ||
                { (( (8#$mode & 0070) != 0 )) &&
                  [[ ! "$approved_gid" =~ ^[0-9]+$ || "$gid" != "$approved_gid" ]]; }; then
                unresolved=$((unresolved+1))
            fi
        fi
    done

    if (( supplied )); then
        folders="$(ciip_web_open_folders "$supplied" "$@")"
        if [[ -n "$folders" ]]; then
            unresolved=$((unresolved + 1))
            details+=$'\n'"$folders"
        fi
    fi

    # The links themselves have parents too, not only their originals.
    ciip_web_above "$supplied" "$@" ${originals[@]+"${originals[@]}"}
    unresolved=$((unresolved + web_above_review))
    details+="$web_above_notes"

    evidence="$ap_details$details
- 점검 경로: ${checked}개
- 기타 사용자 권한 부여: ${exposed}개${web_above_count}
- 추가 확인: ${unresolved}건"
    result=MANUAL
    if (( exposed )); then
        result=VULNERABLE
        summary="Apache 설정 파일 또는 디렉터리에 기타 사용자 권한이 부여되어 있습니다."
    elif (( web_above_open )); then
        result=VULNERABLE
        summary="설정 폴더의 상위 폴더에 기타 사용자 쓰기 권한이 있어 다른 계정이 설정 폴더를 바꿀 수 있습니다. 표시된 폴더의 쓰기 권한을 제거하세요."
    elif (( checked && ! unresolved )); then
        result=GOOD
        summary="확인한 모든 설정 경로의 접근 권한이 승인된 소유자와 그룹으로 제한됩니다."
    elif (( ! checked )); then
        summary="Apache 설정 경로를 자동 수집하지 못했습니다. 실제 운영에 적용된 설정 파일과 디렉터리의 권한을 확인하세요."
    else
        summary="표시된 경로의 소유 계정, 그룹 권한 또는 확장 ACL을 확인하세요. 승인된 계정은 CIIP_APACHE_SERVICE_UID와 CIIP_APACHE_SERVICE_GID에 지정하세요."
    fi
    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_permissions Apache "$@"
    fi
    apache_save
}

diagnose_web_config_permissions "${CIIP_APACHE_SERVICE_UID:-}" "${CIIP_APACHE_SERVICE_GID:-}" "$@"
