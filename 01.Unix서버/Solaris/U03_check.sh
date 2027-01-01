#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 계정 잠금 임계값 설정
# @Description : Solaris 로그인 실패 후 계정 잠금과 임계값 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-03"
ITEM_NAME="계정 잠금 임계값 설정"

# 가이드라인 정보
GUIDELINE_PURPOSE="계정 탈취 목적의 무차별 대입 공격 시 해당 계정을 잠금으로써 인증 요청에 응답하는 리소스 낭비를 차단하고 대입 공격으로 인한 비밀번호 노출 공격을 무력화하기 위함"
GUIDELINE_THREAT="계정 잠금 임계값이 설정되어 있지 않을 경우, 비밀번호 탈취 공격(무차별 대입 공격, 사전 대입 공격, 추측 공격 등)의 인증 요청에 대해 설정된 비밀번호가 일치할 때까지 지속적으로 응답하여 해당 계정의 비밀번호가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 잠금 임계값이 10회 이하의 값으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="계정 잠금 임계값을 10회 이하로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
read_login_setting() {
    command_exec LC_ALL=C awk -v setting="$2" '
        /^[[:blank:]]*#/ { next }
        index($0, "=") {
            key=$0
            sub(/=.*/, "", key)
            gsub(/[[:blank:]]/, "", key)
            if (toupper(key) != setting) next
            if (seen++) exit 1
            sub(/^[^=]*=[[:blank:]]*/, "")
            sub(/[[:blank:]]*#.*/, "")
            sub(/[[:blank:]]*$/, "")
            if ($0 == "") exit 1
            value=$0
        }
        END { if (seen == 1 && value != "") print value }
    ' "$1"
}

diagnose() {
    local login="${CIIP_SOLARIS_LOGIN_DEFAULTS_FILE:-/etc/default/login}"
    local policy="${CIIP_SOLARIS_SECURITY_POLICY_FILE:-/etc/security/policy.conf}"
    local user_attr="${CIIP_SOLARIS_USER_ATTR_FILE:-/etc/user_attr}"
    local service="svc:/system/account-policy:default"
    local state="" stencil="" locking="" retries="" overrides="" version=""
    local result="MANUAL" status="수동진단" evidence=""
    local summary="계정 잠금 여부와 로그인 실패 임계값의 유효 설정을 확인하세요."
    local source="$policy, $login, $user_attr"
    local usable=true legacy=false attr_file attr_readable=true
    local attr_files=("$user_attr")

    if ! version=$(command_exec uname -r 2>/dev/null) || [[ ! "$version" =~ [^[:space:]] ]]; then
        usable=false
        summary="Solaris 릴리스를 확인할 수 없어 계정 잠금 정책의 적용 기준을 결정하지 못했습니다."
        evidence="- Solaris 릴리스 (uname -r): 확인 불가 (조회 실패 또는 빈 응답)"
    fi
    case "$version" in
        5.[0-8]) legacy=true ;;
    esac
    if [[ "$usable" == true && "$legacy" == false && -z "${CIIP_SOLARIS_LOGIN_DEFAULTS_FILE:-}${CIIP_SOLARIS_SECURITY_POLICY_FILE:-}" ]] &&
        command -v svcs >/dev/null 2>&1; then
        state=$(command_exec svcs -H -o state "$service" 2>/dev/null || true)
        if [[ "$state" == online ]]; then
            stencil=$(command_exec svcprop -p config/etc_default_login/disabled "$service" 2>/dev/null || true)
            case "$stencil" in
                true|false) ;;
                *) usable=false ;;
            esac
        elif [[ -n "$state" && "$state" != disabled ]]; then
            usable=false
        fi
    fi

    if [[ "$usable" == true && "$stencil" == false ]]; then
        source="SMF account-policy: login_policy/lock_after_retries, login_policy/retries"
        if ! locking=$(command_exec svcprop -p login_policy/lock_after_retries "$service" 2>/dev/null) ||
            ! retries=$(command_exec svcprop -p login_policy/retries "$service" 2>/dev/null); then
            usable=false
        fi
    elif [[ "$usable" == true ]]; then
        if [[ ! -f "$login" || ! -r "$login" ]] || ! retries=$(read_login_setting "$login" RETRIES); then
            usable=false
        else
            # 5.8 이하는 미설정을 제품 기본값으로 인정하지 않는다(가이드: 미설정은 취약).
            if [[ "$legacy" == true && -z "$retries" ]]; then retries=0; fi
            retries=${retries:-5}
        fi
        if [[ "$legacy" == true ]]; then
            locking=YES
        elif [[ ! -f "$policy" || ! -r "$policy" ]] || ! locking=$(read_login_setting "$policy" LOCK_AFTER_RETRIES); then
            usable=false
        else
            locking=${locking:-NO}
        fi
    fi

    # Solaris 11은 /etc/user_attr.d의 파일도 함께 쓴다.
    if [[ -e "$user_attr.d" || -L "$user_attr.d" ]]; then
        source+=", $user_attr.d"
        [[ -d "$user_attr.d" && -r "$user_attr.d" && -x "$user_attr.d" ]] || attr_readable=false
        for attr_file in "$user_attr.d"/*; do
            [[ -e "$attr_file" || -L "$attr_file" ]] || continue
            [[ -f "$attr_file" && -r "$attr_file" ]] || attr_readable=false
            attr_files+=("$attr_file")
        done
    fi

    if [[ "$usable" == true && "$locking" =~ ^([Yy][Ee][Ss]|[Nn][Oo])$ && "$retries" =~ ^[0-9]+$ ]]; then
        evidence="- 계정 잠금: ${locking}"$'\n'"- 로그인 실패 임계값: ${retries}회"
        if [[ "$locking" =~ ^[Nn][Oo]$ || ! "$retries" =~ ^0*([1-9]|10)$ ]]; then
            result="VULNERABLE"
            status="취약"
            summary="계정 잠금이 해제되어 있거나 실패 임계값이 1~10회 범위를 벗어납니다."
        elif [[ "$legacy" == true ]]; then
            result="GOOD"
            status="양호"
            summary="로그인 실패 임계값이 10회 이하로 설정돼 있습니다."
        elif [[ "$attr_readable" == false ]]; then
            evidence+=$'\n'"- 로컬 계정별 예외 설정: 확인 불가 ($user_attr.d 읽기 실패)"
        elif [[ -f "$user_attr" && -r "$user_attr" ]] &&
            overrides=$(command_exec LC_ALL=C awk -F: '
                /^[[:blank:]]*#/ { next }
                # 속성 값에는 audit_flags=lo\:no처럼 콜론이 들어갈 수 있다.
                { attributes=$5; for (i=6; i<=NF; i++) attributes=attributes ":" $i }
                attributes ~ /(^|;)[[:blank:]]*(lock_after_retries|pam_policy)=/ {
                    line=""
                    n=split(attributes, attribute, ";")
                    for (i=1; i<=n; i++) {
                        sub(/^[[:blank:]]+/, "", attribute[i])
                        if (attribute[i] ~ /^(lock_after_retries|pam_policy)=/) line=line (line == "" ? "" : ", ") attribute[i]
                    }
                    list[++count]=$1 ": " line
                }
                END { print count+0; for (i=1; i<=count; i++) print list[i] }
            ' "${attr_files[@]}"); then
            local override shown
            evidence+=$'\n'"- 로컬 계정별 예외 설정: ${overrides%%$'\n'*}건"
            if [[ "$overrides" == *$'\n'* ]]; then
                while IFS= read -r override; do
                    ciip_display_name shown "$override"
                    evidence+=$'\n'"  - $shown"
                done <<< "${overrides#*$'\n'}"
            fi
            if [[ "$overrides" == 0 ]]; then
                result="GOOD"
                status="양호"
                summary="로컬 기본 계정 잠금이 활성화돼 있고 실패 임계값이 10회 이하입니다."
            else
                summary="로컬 기본 정책은 기준을 충족합니다. 계정별 잠금 및 PAM 예외의 적용 범위를 확인하세요."
            fi
        fi
    fi

    if [[ "$result" == GOOD && -n "${CIIP_SOLARIS_LOGIN_DEFAULTS_FILE:-}${CIIP_SOLARIS_SECURITY_POLICY_FILE:-}${CIIP_SOLARIS_USER_ATTR_FILE:-}" ]]; then
        result="MANUAL"
        status="수동진단"
        summary="환경변수로 지정한 대체 파일을 읽었습니다($login, $policy). 실제 시스템 설정을 확인하세요."
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        evidence="- 계정 잠금 여부·실패 횟수: 유효값 확인 불가"
    fi
    evidence+=$'\n'"- 확인 범위: $source"
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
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
