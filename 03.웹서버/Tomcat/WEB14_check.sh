#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-14
# @Category    : Web Server
# @Platform    : Tomcat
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

source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1

diagnose_web_config_permissions() {
    local approved_uid="$1" approved_gid="$2"
    shift 2
    local path metadata mode uid gid listing permissions ls_flags="-ld"
    local checked=0 exposed=0 unresolved=0 notes=""
    local auto=0 mask folders supplied=$#
    tc_details=""
    if (( $# == 0 )); then
        auto=1
        tc_select_base
        if [[ -n "$tc_base" ]]; then
            local conf=$tc_base/conf
            set -- "$conf" "$conf/server.xml" "$conf/web.xml" "$conf/context.xml" "$conf/tomcat-users.xml"
            for path in "$conf"/*.xml "$conf"/.*.xml "$conf"/.xml; do
                case "${path##*/}" in server.xml|web.xml|context.xml|tomcat-users.xml) continue ;; esac
                [[ -e "$path" || -L "$path" ]] || continue
                set -- "$@" "$path"
            done
            for path in "$conf"/*.properties "$conf"/*.policy "$conf"/*/ "$conf"/*/*/ "$conf"/*/*/*.xml "$conf"/*/*/*.xml.default; do
                [[ -e "$path" || -L "$path" ]] || continue
                set -- "$@" "${path%/}"
            done
        fi
    fi
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실제 운영에 적용된 보호 대상 설정 파일과 디렉터리를 지정하세요."
    if [[ "$(command_exec uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi

    for path in "$@"; do
        if [[ "$path" != /* || -L "${path%/}" || ( ! -f "$path" && ! -d "$path" ) ]] ||
            ! metadata="$(command_value stat -c '%a %u %g' "$path" 2>/dev/null ||
                          command_value stat -f '%OLp %u %g' "$path" 2>/dev/null)"; then
            unresolved=$((unresolved + 1))
            tc_note "$path 권한: 확인 불가"
            continue
        fi
        read -r mode uid gid <<< "$metadata"
        if [[ ! "$mode" =~ ^[0-7]{1,4}$ || ! "$uid" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ ]]; then
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        tc_note "$path 권한 $mode, UID $uid, GID $gid"
        if listing="$(command_value LC_ALL=C ls -ld "$path" 2>/dev/null)"; then notes+=$'\n'"- 참고 $listing"
        else notes+=$'\n'"- 참고 $path 소유자 이름: 확인 불가"; fi
        mask=0007
        if (( auto )) && [[ -d "$path" ]]; then mask=0002; fi
        if (( (8#$mode & mask) != 0 )); then
            exposed=$((exposed + 1))
        elif (( (8#$mode & 0007) != 0 )) || [[ -d "$path" && ( ! -x "$path" || ! -r "$path" ) ]]; then
            unresolved=$((unresolved + 1))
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
            tc_note "${folders#- }"
        fi
    fi
    ciip_web_above "$supplied" "$@"
    unresolved=$((unresolved + web_above_review))
    if [[ -n "$web_above_notes" ]]; then tc_note "${web_above_notes#$'\n- '}"; fi
    if (( $# && ! exposed )) && web_main_config_missing "$@"; then unresolved=$((unresolved + 1)); fi

    evidence="- 점검 경로: ${checked}개
- 기타 사용자 권한 부여: ${exposed}개${web_above_count}
- 추가 확인: ${unresolved}개"
    if (( ! checked )); then evidence="- 설정 경로 및 권한: 확인 불가"; fi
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

    if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
    evidence+="$notes"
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

diagnose_web_config_permissions "${CIIP_TOMCAT_SERVICE_UID:-}" "${CIIP_TOMCAT_SERVICE_GID:-}" "$@"
