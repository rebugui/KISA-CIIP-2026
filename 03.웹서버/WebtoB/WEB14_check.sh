#!/bin/bash
# @Last Updated: 2026-12-30
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-14 | 웹 서비스 경로 내 파일의 접근 통제
# http.m 등 실제 보호 대상의 절대 경로를 인수로 전달합니다.
# CIIP_WEBTOB_SERVICE_UID에 승인된 전용 서비스 계정의 숫자 UID를 지정합니다.
# CIIP_WEBTOB_SERVICE_GID에는 승인된 전용 그룹의 숫자 GID를 지정합니다.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

# Inspect explicitly selected protected paths without reading their contents.

source "$SCRIPT_DIR/lib/webtob.sh" || exit 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1

diagnose_web_config_permissions() {
    local approved_uid="$1" approved_gid="$2"
    shift 2
    local path metadata mode uid gid listing permissions reasons ls_flags="-ld"
    local checked=0 exposed=0 unresolved=0 details="" shown mask folders supplied=$#
    if (( auto )); then supplied=0; fi
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실제 운영에 적용된 보호 대상 설정 파일과 디렉터리를 지정하세요."
    if [[ "$(command_exec uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi

    for path in "$@"; do
        ciip_display_name shown "$path"
        if [[ "$path" != /* || -L "${path%/}" || ( ! -f "$path" && ! -d "$path" ) ]] ||
            ! metadata="$(command_value stat -c '%a %u %g' "$path" 2>/dev/null ||
                          command_value stat -f '%OLp %u %g' "$path" 2>/dev/null)"; then
            details+=$'\n'"- 경로 또는 권한 조회 불가: $shown"
            unresolved=$((unresolved + 1))
            continue
        fi
        read -r mode uid gid <<< "$metadata"
        if [[ ! "$mode" =~ ^[0-7]{1,4}$ || ! "$uid" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ ]]; then
            details+=$'\n'"- 권한 조회 형식 확인 불가: $shown"
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        details+=$'\n'"- $shown (권한 $mode, UID $uid, GID $gid)"
        # A directory found automatically is VULNERABLE only when others can write to it.
        mask=0007
        if (( auto )) && [[ -d "$path" ]]; then mask=0002; fi
        if (( (8#$mode & mask) != 0 )); then
            exposed=$((exposed + 1))
        elif (( (8#$mode & 0007) != 0 )); then
            details+=" (기타 사용자 접근 권한 확인 필요)"
            unresolved=$((unresolved + 1))
        elif ! listing="$(command_value LC_ALL=C ls "$ls_flags" "$path" 2>/dev/null)"; then
            details+=" (목록 조회 실패)"
            unresolved=$((unresolved + 1))
        else
            read -r permissions _ <<< "$listing"
            reasons=""
            if [[ ! "$approved_uid" =~ ^[0-9]+$ ]]; then reasons+=" 승인 UID 미지정 또는 형식 오류."
            elif [[ "$uid" != "$approved_uid" ]]; then reasons+=" 소유 UID와 승인 UID 불일치."; fi
            if [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]; then reasons+=" ACL 확인 필요."; fi
            if (( (8#$mode & 07000) != 0 )); then reasons+=" 특수 권한 확인 필요."; fi
            if (( (8#$mode & 0020) != 0 )); then reasons+=" 그룹 쓰기 권한 확인 필요."; fi
            if (( (8#$mode & 0070) != 0 )); then
                if [[ ! "$approved_gid" =~ ^[0-9]+$ ]]; then reasons+=" 승인 GID 미지정 또는 형식 오류."
                elif [[ "$gid" != "$approved_gid" ]]; then reasons+=" 소유 GID와 승인 GID 불일치."; fi
            fi
            if [[ -n "$reasons" ]]; then
                details+="$reasons"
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
    ciip_web_above "$supplied" "$@"
    unresolved=$((unresolved + web_above_review))
    details+="$web_above_notes"
    if (( $# && ! exposed )) && web_main_config_missing "$@"; then
        details+=$'\n- 점검 대상에 주 설정 파일(http.m)을 포함하세요.'
        unresolved=$((unresolved + 1))
    fi

    printf -v evidence -- '- 점검 경로: %s개\n- 기타 사용자 권한 부여: %s개%s\n- 추가 확인: %s개' "$checked" "$exposed" "$web_above_count" "$unresolved"
    evidence+="$details"
    if (( ! $# )); then evidence+=$'\n- 확인 범위: 보호 대상 경로 미지정'; fi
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
        web_notes wn_wtb_config "$@"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-14"
ITEM_NAME="웹 서비스 경로 내 파일의 접근 통제"
GUIDELINE_PURPOSE="웹 서비스 경로의 파일들에 관리자를 제외한 일반 사용자의 파일 접근 권한을 제거함으로써 인가되지 않은 사용자가 허용되지 않는 파일에 접근하는 것을 차단하기 위함"
GUIDELINE_THREAT="웹 서비스 경로 파일에 비인가자가 접근 가능한 경우, 해당 파일의 수정 및 삭제로 인해 웹 서비스 운영 장애 및 계정 비밀번호 정보 등의 중요한 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여된 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리에 불필요한 접근 권한 제거 설정"

# A copy given for review does not carry the permissions of the installed file.
# Others who can write to its folder can replace the file.
auto=0
if [[ $# == 0 ]] && webtob_installed_config; then
    auto=1
    set -- "${WEBTOBDIR%/}/config/http.m" "${WEBTOBDIR%/}/config"
fi
diagnose_web_config_permissions "${CIIP_WEBTOB_SERVICE_UID:-}" "${CIIP_WEBTOB_SERVICE_GID:-}" "$@"
