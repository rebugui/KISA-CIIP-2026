#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-26
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 로그디렉터리및파일권한설정
# @Description : 로그 디렉터리 및 파일에 대한 적절한 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1

read_web_log_mode() {
    local mode
    if ! mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_web_log_owner() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null
}

web_log_owner_is_approved() {
    local owner
    owner="$(read_web_log_owner "$1")" &&
        [[ "$owner" =~ ^[0-9]+$ && ( "$owner" == 0 || "$owner" == "$EUID" || "$owner" == "$approved_uid" ) ]]
}

web_log_path_needs_acl_review() {
    local listing permissions
    listing="$(LC_ALL=C ls "$ls_flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

inspect_web_log_ancestors() {
    local child="$1" parent mode
    while [[ "$child" != / ]]; do
        parent="${child%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_web_log_mode "$parent")"; then
            incomplete=1
        elif (( (8#$mode & 01003) == 0003 )); then
            parent_unsafe=$((parent_unsafe + 1))
        elif ! web_log_owner_is_approved "$parent" || web_log_path_needs_acl_review "$parent" || {
            (( (8#$mode & 0022) != 0 )) &&
            { (( (8#$mode & 01000) == 0 )) || ! web_log_owner_is_approved "$child"; }
        }; then
            incomplete=1
        fi
        child="$parent"
    done
}

diagnose_web_log_permissions() {
    local variable="$1" pid_file="$2" directory entry mode disallowed scan_status=1
    local directory_mask=07027 file_mask=07137
    local requirement="디렉터리 750 또는 파일 640의 허용 권한"
    local ls_flags="-ld" requested initial_files scanned=0
    local owner_variable="${variable%_DIR}_UID"
    local approved_uid="${!owner_variable:-}"
    local files=0 directories=0 unsafe=0 parent_unsafe=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="${variable}에 실행 중인 서비스가 사용하는 로그 디렉터리의 절대 경로를 지정하세요."
    if [[ "$(uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi
    if [[ -n "$pid_file" ]]; then
        directory_mask=0007
        file_mask=0007
        requirement="기타 사용자 접근 제한"
    fi

    shift 2
    if (( $# == 0 )); then
        set -- "${!variable:-}"
    fi
    for directory in "$@"; do
        requested="${directory%/}"
        if [[ "$directory" != /* || -L "$requested" ]] ||
            ! directory="$(cd -- "$directory" 2>/dev/null && pwd -P)" ||
            [[ "$directory" == / ]]; then
            incomplete=1
            continue
        fi
        scanned=$((scanned + 1))
        initial_files=$files
        scan_status=1
        if [[ "$requested" != "$directory" ]]; then incomplete=1; fi
        inspect_web_log_ancestors "$directory"
        while IFS= read -r -d '' entry; do
            if [[ -z "$entry" ]]; then
                IFS= read -r -d '' scan_status || scan_status=1
                break
            fi
            if [[ -n "$pid_file" && "$entry" == "$directory/$pid_file" ]]; then
                continue
            fi
            if [[ -L "$entry" ]]; then
                incomplete=1
                continue
            elif [[ -d "$entry" ]]; then
                directories=$((directories + 1))
                disallowed="$directory_mask"
            elif [[ -f "$entry" ]]; then
                files=$((files + 1))
                disallowed="$file_mask"
            else
                incomplete=1
                continue
            fi
            if ! mode="$(read_web_log_mode "$entry")"; then
                incomplete=1
            elif (( (8#$mode & disallowed) != 0 )); then
                unsafe=$((unsafe + 1))
            elif ! web_log_owner_is_approved "$entry" || web_log_path_needs_acl_review "$entry"; then
                incomplete=1
            fi
        done < <(find "$directory" -print0 2>/dev/null && printf '\0%s\0' 0 || printf '\0%s\0' "$?")
        if [[ "$scan_status" != 0 ]] || (( initial_files == files )); then
            incomplete=1
        fi
    done

    if (( scanned )); then
        evidence="디렉터리 ${directories}개, 파일 ${files}개, 권고 권한 초과 ${unsafe}개, 기타 사용자 변경 가능 상위 경로 ${parent_unsafe}개"
        if [[ -n "$pid_file" ]] && (( ! files )); then
            summary="지정한 경로에 검사할 파일 로그가 없습니다. 표준 출력이나 외부 수집기를 사용한다면 저장소 접근 권한을 확인하세요."
        elif (( parent_unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="로그 디렉터리의 상위 경로에서 기타 사용자가 하위 경로 항목을 변경할 수 있습니다."
        elif (( unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="지정한 로그 범위에 ${requirement} 기준을 초과한 항목이 있습니다."
        elif (( incomplete )); then
            summary="지정한 모든 경로의 파일 로그, 소유자, 확장 ACL, 링크 또는 조회 실패를 확인하세요. 승인된 서비스 소유자는 ${owner_variable}에 지정하세요."
        else
            result="GOOD"
            status="양호"
            summary="지정한 로그 범위의 디렉터리 및 파일 소유자와 권한을 확인했습니다."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "find and stat (configured log directories)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


ITEM_ID="WEB-26"
ITEM_NAME="로그디렉터리및파일권한설정"
SEVERITY="중"

GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"


diagnose_web_log_permissions CIIP_APACHE_LOG_DIR httpd.pid "$@"
