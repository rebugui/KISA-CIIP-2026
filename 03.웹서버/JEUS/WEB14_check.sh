#!/bin/bash
# @Last Updated: 2026-12-30
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-14 | 웹 서비스 경로 내 파일의 접근 통제
# accounts.xml 등 실제 보호 대상의 절대 경로를 인수로 전달합니다.
# CIIP_JEUS_SERVICE_UID에 승인된 전용 서비스 계정의 숫자 UID를 지정합니다.
# CIIP_JEUS_SERVICE_GID에는 승인된 전용 그룹의 숫자 GID를 지정합니다.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1
# Inspect explicitly selected protected paths without reading their contents.

source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1

# 판정에는 NUL로 구분한 이름을 전달하고, 원본 출력에는 한 경로를 한 행으로 적는다.
record_deployed_paths() {
    local path shown
    find -H "$1" \( -type l -o \( -type d -o -type f \) -perm -0002 \) \
        -exec printf '%s\000' '{}' + |
        while IFS= read -r -d '' path; do
            printf '%s\000' "$path" >&3 || return 1
            ciip_display_name shown "$path"
            printf '%s\n' "$shown" || return 1
        done
}

# 배포한 앱의 폴더는 읽기 권한이 필요하므로 기타 사용자의 쓰기 권한만 판정한다.
# deploy_open, deploy_unknown, deploy_notes에 결과를 남긴다.
inspect_deployed_apps() {
    local servers="$1/servers" server deployed shown list line total links paths label long=-ld
    # -b가 없는 ls에서는 이름을 그대로 적는다.
    if ls -ldb / >/dev/null 2>&1; then long=-ldb; fi
    deploy_open=0 deploy_unknown=0 deploy_notes=""
    if ciip_web_absent "$servers"; then deploy_notes=$'\n- 배포 폴더: 서버 폴더 없음'; return 0; fi
    if [[ ! -d "$servers" || ! -r "$servers" || ! -x "$servers" ]]; then
        deploy_unknown=1 deploy_notes=$'\n- 배포 폴더: 서버 폴더 확인 불가'
        return 0
    fi
    for server in "$servers"/*/; do
        server=${server%/}
        [[ -d "$server" ]] || continue
        deployed="$server/.workspace/deployed" list=""
        ciip_display_name shown "$deployed"
        if [[ ! -x "$server" || ( -d "$server/.workspace" && ! -x "$server/.workspace" ) ]]; then
            deploy_unknown=$((deploy_unknown + 1)) deploy_notes+=$'\n'"- 배포 폴더 확인 불가: $shown"
            continue
        elif ciip_web_absent "$deployed"; then
            deploy_notes+=$'\n'"- 배포 폴더 없음: $shown"
            continue
        elif [[ ! -d "$deployed" ]] || ! ciip_web_temp paths; then
            deploy_unknown=$((deploy_unknown + 1))
            deploy_notes+=$'\n'"- 배포 폴더 확인 불가: $shown"
            continue
        fi
        if ! command_pipeline "find -H $(command_quote "$deployed") \\( -type l -o \\( -type d -o -type f \\) -perm -0002 \\) -exec printf '%s\\000' '{}' +" \
                record_deployed_paths "$deployed" 3>"$paths" >/dev/null 2>/dev/null; then
            deploy_unknown=$((deploy_unknown + 1))
            deploy_notes+=$'\n'"- 배포 폴더 일부 확인 불가: $shown"
        fi
        total=0 links=0
        while IFS= read -r -d '' line; do
            if [[ -L "$line" && "$line" != "$deployed" ]]; then
                links=$((links+1))
                ciip_display_name label "$line"
                if ciip_web_absent "$line"; then
                    (( links > 20 )) || deploy_notes+=$'\n'"- 대상 없는 링크: $label"
                else
                    deploy_unknown=$((deploy_unknown+1))
                    (( links > 20 )) || deploy_notes+=$'\n'"- 배포 링크 대상 확인 필요: $label"
                fi
                continue
            fi
            total=$((total + 1))
            (( total <= 20 )) || continue
            ciip_display_name line "$line"
            deploy_notes+=$'\n'"- 기타 사용자 쓰기 가능: $line"
        done < "$paths"
        rm -f -- "$paths"
        if (( links > 20 )); then deploy_notes+=$'\n'"- 배포 폴더 $shown: 링크 ${links}개 (앞 20개만 표시, 전체는 원본 출력)"; fi
        deploy_open=$((deploy_open + total))
        deploy_notes+=$'\n'"- 배포 폴더 $shown: 기타 사용자가 고칠 수 있는 폴더·파일 ${total}개"
        if (( total > 20 )); then deploy_notes+=" (앞 20개만 표시, 전체는 원본 출력)"; fi
        if ! list="$(command_exec find -H "$deployed" \( -type d -o -type f \) -exec ls "$long" {} + 2>/dev/null)"; then
            deploy_unknown=$((deploy_unknown+1))
            deploy_notes+=$'\n'"- 배포 폴더 권한 일부 확인 불가: $shown"
        fi
        if [[ -n "$list" ]]; then
            total=0
            while IFS= read -r line; do
                total=$((total + 1))
                if (( total <= 20 )); then deploy_notes+=$'\n'"- 참고 $line"; fi
            done <<< "$list"
            if (( total > 20 )); then deploy_notes+=$'\n'"- 참고 배포 폴더 목록: ${total}개 중 앞 20개만 표시, 전체는 원본 출력"; fi
        fi
    done
}

diagnose_web_config_permissions() {
    local approved_uid="$1" approved_gid="$2"
    shift 2
    local path metadata mode uid gid listing permissions ls_flags="-ld"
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
            unresolved=$((unresolved + 1))
        elif ! listing="$(command_value LC_ALL=C ls "$ls_flags" "$path" 2>/dev/null)"; then
            details+=" (목록 조회 실패)"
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
    ciip_web_above "$supplied" "$@"
    unresolved=$((unresolved + web_above_review))
    details+="$web_above_notes"
    if (( $# && ! exposed )) && web_main_config_missing "$@"; then unresolved=$((unresolved + 1)); fi

    local deploy_open=0 deploy_unknown=0 deploy_notes=""
    if (( auto )); then
        inspect_deployed_apps "$jeus_domain_dir"
        unresolved=$((unresolved + deploy_unknown))
        details+="$deploy_notes"
        path="${CIIP_JEUS_SECURITY_DIR%/}/policies.xml"
        if ciip_web_absent "$path"; then
            ciip_display_name shown "$path"
            details+=$'\n'"- 참고 $shown: 파일 없음"
        fi
        for path in "$jeus_domain_dir/config/nodes.xml" \
            "$jeus_domain_dir/config/servlet/web.xml" "$jeus_domain_dir/config/servlet/webcommon.xml"; do
            ciip_display_name shown "$path"
            if [[ ! -e "$path" && ! -L "$path" ]]; then details+=$'\n'"- 참고 $shown: 파일 없음"
            elif listing="$(command_value LC_ALL=C ls -ld "$path" 2>/dev/null)"; then details+=$'\n'"- 참고 $listing"
            else details+=$'\n'"- 참고 $shown: 확인 불가"; fi
        done
    fi
    for path in "$@"; do
        if listing="$(command_value LC_ALL=C ls -ld "$path" 2>/dev/null)"; then details+=$'\n'"- 참고 $listing"; fi
    done

    printf -v evidence -- '- 점검 경로: %s개\n- 기타 사용자 권한 부여: %s개%s\n- 추가 확인: %s개' "$checked" "$exposed" "$web_above_count" "$unresolved"
    evidence+="$details${web_missing_config:-}"
    if (( ! $# )); then evidence+=$'\n- 확인 범위: 보호 대상 경로 미지정'"$jeus_hidden_note"; fi
    if (( exposed )); then
        result="VULNERABLE"
        status="취약"
        summary="보호 대상 설정 파일 또는 디렉터리에 기타 사용자 권한이 부여되어 있습니다."
    elif (( deploy_open )); then
        result="VULNERABLE"
        status="취약"
        summary="기타 사용자가 JEUS에 배포된 앱의 폴더나 파일을 고칠 수 있습니다. 표시된 경로의 쓰기 권한을 제거하세요."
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

# Pass both files even when one is absent, so a missing file stays a manual review.
# Others who can write to their folders can replace the files.
auto=0
if [[ $# == 0 ]] && jeus_find_domain; then
    auto=1
    set -- "${CIIP_JEUS_SECURITY_DIR%/}/accounts.xml" "$jeus_domain_dir/config/domain.xml" \
        "${CIIP_JEUS_SECURITY_DIR%/}" "$jeus_domain_dir/config/security" "$jeus_domain_dir/config"
    # 권한 정책 파일은 있을 때만 판정한다.
    if ! ciip_web_absent "${CIIP_JEUS_SECURITY_DIR%/}/policies.xml"; then
        set -- "$@" "${CIIP_JEUS_SECURITY_DIR%/}/policies.xml"
    fi
fi
web_missing_config=""
diagnose_web_config_permissions "${CIIP_JEUS_SERVICE_UID:-}" "${CIIP_JEUS_SERVICE_GID:-}" "$@"
