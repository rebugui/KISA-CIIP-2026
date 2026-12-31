#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-14
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 웹 서비스 경로 내 파일의 접근 통제
# @Description : 웹 서비스 주요 설정 파일과 디렉터리의 접근 권한 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start

source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

# Judge the original of a link that the check found. The link and the directories
# above it can only add a manual review. Sets web_paths to the paths to inspect.
collect_config_path() {
    local path="$1" folder
    web_paths=("$path")
    [[ -L "${path%/}" ]] || return 0
    if ! ciip_web_link_origin "${path%/}" "$approved_uid" nginx_root_group; then return 0; fi
    web_paths=("$web_link_original")
    if [[ ! -d "$web_link_original" ]]; then
        folder="${web_link_original%/*}"
        web_paths+=("${folder:-/}")
    fi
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
    local path metadata mode uid gid listing permissions ls_flags="-ld"
    local checked=0 exposed=0 unresolved=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실제 운영에 적용된 보호 대상 설정 파일과 디렉터리를 지정하세요."
    if [[ "$(command_exec uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi

    local -a originals=()
    local seen="" details="" dir mask folders supplied=$# explicit=$#
    if ! nginx_collect config_files; then
        if (( ! explicit )) || nginx_config_unknown; then
            unresolved=1
        else
            ng_details="- nginx: 명령 없음"$'\n- 실행 중인 마스터: 없음 (지정 경로만 점검)'
        fi
        if [[ -z "$ng_records" && -n "$ng_main" && -f "$ng_main" ]]; then ng_records=$ng_main; fi
    fi
    while IFS= read -r path; do
        [[ "$path" == /* ]] || continue
        originals+=("$path")
        collect_config_path "$path"; set -- "$@" "${web_paths[@]}"
        if [[ -d "$path" ]]; then continue; fi
        dir=${path%/*}
        collect_config_path "${dir:-/}"; set -- "$@" "${web_paths[@]}"
    done <<< "$ng_records"
    for path in "$@"; do
        mask=0007
        if (( explicit )); then explicit=$((explicit-1))
        elif [[ -d "$path" ]]; then mask=0002; fi
        [[ "$seen" != *$'\n'"$path"$'\n'* ]] || continue
        seen+=$'\n'"$path"$'\n'
        if [[ "$path" != /* || -L "${path%/}" || ( ! -f "$path" && ! -d "$path" ) ]] ||
            ! metadata="$(command_value stat -c '%a %u %g' "$path" 2>/dev/null ||
                          command_value stat -f '%OLp %u %g' "$path" 2>/dev/null)"; then
            details+=$'\n'"- $path: 소유자·권한 확인 불가"
            unresolved=$((unresolved + 1))
            continue
        fi
        read -r mode uid gid <<< "$metadata"
        if [[ ! "$mode" =~ ^[0-7]{1,4}$ || ! "$uid" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ ]]; then
            details+=$'\n'"- $path: 소유자·권한 확인 불가"
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        details+=$'\n'"- $path: UID $uid, GID $gid, 권한 $mode"
        if (( (8#$mode & mask) != 0 )); then
            exposed=$((exposed + 1))
        elif (( mask==0002 && (8#$mode & 0005) )); then
            unresolved=$((unresolved+1))
        elif ! listing="$(command_value LC_ALL=C ls "$ls_flags" "$path" 2>/dev/null)"; then
            unresolved=$((unresolved + 1))
        else
            read -r permissions _ <<< "$listing"
            if [[ ! "$approved_uid" =~ ^[0-9]+$ || "$uid" != "$approved_uid" ||
                  "$permissions" == *+ || "$listing" == *$'\n'* ]] ||
                (( (8#$mode & 07020) != 0 )) ||
                { (( (8#$mode & 0070) != 0 )) &&
                  [[ ! "$approved_gid" =~ ^[0-9]+$ || "$gid" != "$approved_gid" ]]; }; then
                unresolved=$((unresolved + 1))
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

    evidence="$ng_details$details"
    if (( $# )); then evidence+="
- 점검 경로: ${checked}개
- 기타 사용자 권한 부여: ${exposed}개${web_above_count}
- 추가 확인: ${unresolved}건"; fi
    if (( ! $# )); then evidence+=$'\n- 점검 대상: 설정 경로 확인 불가'; fi
    if (( exposed )); then
        result="VULNERABLE"
        status="취약"
        summary="보호 대상 설정 파일 또는 디렉터리에 기타 사용자 권한이 부여되어 있습니다."
    elif (( web_above_open )); then
        result="VULNERABLE"
        status="취약"
        summary="설정 폴더의 상위 폴더에 기타 사용자 쓰기 권한이 있어 다른 계정이 설정 폴더를 바꿀 수 있습니다. 표시된 폴더의 쓰기 권한을 제거하세요."
    elif (( checked && ! unresolved )); then
        result="GOOD"
        status="양호"
        summary="지정한 보호 경로의 접근 권한이 승인된 소유자와 그룹으로 제한됩니다."
    elif (( $# )); then
        summary="설정 경로, 소유 계정, 그룹 쓰기 권한 또는 확장 ACL을 확인하세요."
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_permissions Nginx "$@"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-14"
ITEM_NAME="웹 서비스 경로 내 파일의 접근 통제"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 서비스 경로의 파일들에 관리자를 제외한 일반 사용자의 파일 접근 권한을 제거함으로써 인가되지 않은 사용자가 허용되지 않는 파일에 접근하는 것을 차단하기 위함"
GUIDELINE_THREAT="웹 서비스 경로 파일에 비인가자가 접근 가능한 경우, 해당 파일의 수정 및 삭제로 인해 웹 서비스 운영 장애 및 계정 비밀번호 정보 등의 중요한 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여된 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리에 불필요한 접근 권한 제거 설정"

diagnose_web_config_permissions "${CIIP_NGINX_SERVICE_UID:-}" "${CIIP_NGINX_SERVICE_GID:-}" "$@"
