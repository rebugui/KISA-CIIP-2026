#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    local policy="${CIIP_SOLARIS_PASSWORD_DEFAULTS_FILE:-/etc/default/passwd}"
    local service="svc:/system/account-policy:default"
    local state="" stencil="" settings="" source="/etc/default/passwd"
    local property key value parsed conflict="" evidence="" usable=true
    local result="MANUAL" status="수동진단"
    local summary="비밀번호 정책의 값과 현재 적용되는 설정을 확인하세요."

    if [[ -z "${CIIP_SOLARIS_PASSWORD_DEFAULTS_FILE:-}" ]] && command -v svcs >/dev/null 2>&1; then
        state=$(command_exec svcs -H -o state "$service" 2>/dev/null || true)
        if [[ "$state" == online ]]; then
            stencil=$(command_exec svcprop -p config/etc_default_passwd/disabled "$service" 2>/dev/null || true)
            case "$stencil" in
                true|false) ;;
                *) usable=false ;;
            esac
        elif [[ -n "$state" && "$state" != disabled ]]; then
            usable=false
        fi
    fi

    if [[ "$usable" == true && "$stencil" == false ]]; then
        source="SMF account-policy: password/complexity, password/aging_defaults, password/history"
        for property in PASSLENGTH:complexity/passlength MINUPPER:complexity/min_upper \
            MINLOWER:complexity/min_lower MINDIGIT:complexity/min_digit MINSPECIAL:complexity/min_special \
            MINNONALPHA:complexity/min_nonalpha \
            WHITESPACE:complexity/whitespace HISTORY:history MINDAYS:aging_defaults/min_days MAXDAYS:aging_defaults/max_days; do
            key="${property%%:*}"
            if ! value=$(command_exec svcprop -p "password/${property#*:}" "$service" 2>/dev/null) || [[ "$value" == *$'\n'* ]]; then
                usable=false
                break
            fi
            settings+="$key=$value"$'\n'
        done
    elif [[ "$usable" == true ]]; then
        command_none "읽을 수 있는 비밀번호 정책 파일 없음 ($policy)"
        source="$policy"
        if [[ ! -f "$policy" || ! -r "$policy" ]] || ! settings=$(command_exec cat "$policy"); then
            usable=false
        fi
    fi

    if [[ "$usable" == true ]] && parsed=$(LC_ALL=C awk -v smf="$stencil" '
        BEGIN { keys="PASSLENGTH MINUPPER MINLOWER MINDIGIT MINSPECIAL MINNONALPHA HISTORY WHITESPACE MINDAYS MAXDAYS MINWEEKS MAXWEEKS" }
        /^[[:blank:]]*#/ { next }
        index($0, "=") {
            key=$0
            sub(/=.*/, "", key)
            gsub(/[[:blank:]]/, "", key)
            key=toupper(key)
            if (index(" " keys " ", " " key " ") == 0 || key == "") next
            if (seen[key]++) invalid=1
            sub(/^[^=]*=[[:blank:]]*/, "")
            sub(/[[:blank:]]*#.*/, "")
            sub(/[[:blank:]]*$/, "")
            if ($0 == "") next
            if (key == "WHITESPACE") {
                value=toupper($0)
                if (value == "FALSE") value="NO"
                if (value == "TRUE") value="YES"
                if (value !~ /^(YES|NO)$/) invalid=1
            } else {
                value=$0
                if (value !~ /^(-1|[0-9]+)$/ || length(value)>9) invalid=1
            }
            values[key]=value
        }
        END {
            days=("MINDAYS" in values || "MAXDAYS" in values)
            weeks=("MINWEEKS" in values || "MAXWEEKS" in values)
            if (invalid) exit 1
            if (days && weeks) conflict="MINDAYS·MAXDAYS와 MINWEEKS·MAXWEEKS"
            if (("MINNONALPHA" in values) && ("MINDIGIT" in values || "MINSPECIAL" in values) &&
                (smf != "false" || (values["MINNONALPHA"]+0>0 &&
                    (values["MINDIGIT"]+0>0 || values["MINSPECIAL"]+0>0))))
                conflict=conflict (conflict == "" ? "" : ", ") "MINNONALPHA와 MINDIGIT·MINSPECIAL"
            min_age=days ? values["MINDAYS"]+0 : 7*values["MINWEEKS"]
            max_age=days ? values["MAXDAYS"]+0 : 7*values["MAXWEEKS"]
            good=(values["PASSLENGTH"]+0>=8 && values["MINUPPER"]+0>=1 && values["MINLOWER"]+0>=1 &&
                  values["MINDIGIT"]+0>=1 && values["MINSPECIAL"]+0>=1 && values["HISTORY"]+0>=4 &&
                  (!("WHITESPACE" in values) || values["WHITESPACE"]=="NO") && min_age>=1 && max_age>=min_age && max_age<=90)
            printf "%s", (conflict != "" ? "MANUAL" : (good ? "GOOD" : "VULNERABLE"))
            count=split(keys, order, " ")
            for (i=1; i<=count; i++) {
                key=order[i]
                if (key in values) printf " %s=%s", key, values[key]
            }
            print ""
            if (conflict != "") print conflict
        }
    ' <<< "$settings"); then
        if [[ "$parsed" == *$'\n'* ]]; then
            conflict="${parsed#*$'\n'}"
            parsed="${parsed%%$'\n'*}"
        fi
        result="${parsed%% *}"
        if [[ "$parsed" == *" "* ]]; then evidence="${parsed#* }"; fi
        if [[ "$result" == GOOD ]]; then
            status="양호"
            summary="기본 비밀번호의 복잡성, 사용 기간과 재사용 제한이 기준을 충족합니다."
        elif [[ "$result" == MANUAL ]]; then
            summary="함께 쓸 수 없는 비밀번호 설정이 있어 실제 적용값을 확인해야 합니다: $conflict"
        else
            status="취약"
            summary="기본 비밀번호의 복잡성, 사용 기간 또는 재사용 제한이 기준을 충족하지 않습니다."
        fi
    fi

    if [[ "$result" == GOOD && -n "${CIIP_SOLARIS_PASSWORD_DEFAULTS_FILE:-}" ]]; then
        result="MANUAL"
        status="수동진단"
        summary="환경변수로 지정한 대체 파일을 읽었습니다($policy). 실제 시스템 설정을 확인하세요."
    fi
    if [[ -n "$evidence" ]]; then
        local entry
        local -a entries
        read -r -a entries <<< "$evidence"
        evidence=""
        for entry in "${entries[@]}"; do
            value="${entry#*=}"
            evidence+="${evidence:+$'\n'}- ${entry%%=*}: ${value:-미설정}"
        done
    else
        evidence="- 비밀번호 정책: 유효값 확인 불가"
    fi
    [[ -z "$conflict" ]] || evidence+=$'\n'"- 함께 쓸 수 없는 설정: $conflict"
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
