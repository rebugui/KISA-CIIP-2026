#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 계정 잠금 임계값 설정
# @Description : 계정 접속 시도 실패 시 계정 잠금 임계값 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-03"
ITEM_NAME="계정 잠금 임계값 설정"
SEVERITY="(상)"

# 가이드라인 정보
GUIDELINE_PURPOSE="계정 탈취 목적의 무차별 대입 공격 시 해당 계정을 잠금으로써 인증 요청에 응답하는 리소스 낭비를 차단하고 대입 공격으로 인한 비밀번호 노출 공격을 무력화하기 위함"
GUIDELINE_THREAT="계정 잠금 임계값이 설정되어 있지 않을 경우, 비밀번호 탈취 공격(무차별 대입 공격, 사전 대입 공격, 추측 공격 등)의 인증 요청에 대해 설정된 비밀번호가 일치할 때까지 지속적으로 응답하여 해당 계정의 비밀번호가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 잠금 임계값이 10회 이하의 값으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="계정 잠금 임계값을 10회 이하로 설정"

# PAM 파일에서 주석을 지우고 줄 끝의 \로 이어진 행을 한 행으로 합친다.
pam_rows() {
    command_exec sed -e ':a' -e 's/#.*//' -e '/\\[[:space:]]*$/{' -e '$!{' -e 'N' -e 's/\\[[:space:]]*\n/ /' -e 'ba' -e '}' -e '}' -- "$1" 2>/dev/null
}

# auth의 pam_faillock 행마다 적용되는 deny를 비교한다. 잠금은 preauth(없으면 authsucc)가 하고 authfail은 자기 deny까지만 센다.
# 인자는 faillock.conf의 deny이며 없으면 모듈 기본값 3을 쓴다. 출력: 상태(ok·missing·order·differ·unknown)와 행별 값.
# 앞의 pam_unix 성공이나 pam_deny 거부로 인증이 끝나 실행되지 않는 행은 세지 않는다(order).
faillock_rows() {
    awk -v conf="${1:-3}" '
        { sub(/#.*/, "") }
        $1 !~ /^-?auth$/ { next }
        /pam_unix[.]so/ && ($2 == "sufficient" || /success=done/) { passed = 1 }
        /pam_deny[.]so/ && $2 == "requisite" { denied = 1 }
        {
            for (i=2; i<=NF && $i !~ /(^|\/)pam_faillock[.]so$/; i++) ;
            kind = deny = other = ""
            for (i++; i<=NF; i++) {
                if ($i ~ /^(preauth|authfail|authsucc)$/) kind = $i
                else if ($i ~ /^deny=/) deny = substr($i, 6)
                else if ($i ~ /^conf=/) other = 1
                else if ($i ~ /^\[(deny|conf)=/) deny = "확인 불가(" $i ")"
            }
            if (kind == "") next
            if (kind == "authfail" ? denied : passed) { late[kind] = 1; next }
            if (deny == "") deny = other ? "확인 불가(conf= 파일)" : conf
            list = list (list == "" ? "" : ", ") kind " " deny
            seen[kind] = 1
            if (deny !~ /^[0-9]+$/) { unknown[kind] = 1; next }
            deny += 0
            if (deny == 0) zero[kind] = 1
            if (deny > top[kind]) top[kind] = deny
            if (kind == "authfail" && deny && (!limit || deny < limit)) limit = deny
        }
        END {
            guard = ("preauth" in seen) ? "preauth" : "authsucc"
            if (!(guard in seen)) print (("preauth" in late) || ("authsucc" in late)) ? "order" : "missing"
            else if (!("authfail" in seen) && ("authfail" in late)) print "order"
            else if ((guard in unknown) || ("authfail" in unknown)) print "unknown"
            else print (((guard in zero) || (limit && top[guard] > limit)) ? "differ" : "ok")
            print list
        }'
}

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="계정 잠금 임계값 설정이 적절히 적용되어 있습니다."
    local command_result=""
    command_none "잠금 정책 파일과 인증 설정 파일이 없거나 읽을 수 없음"

    # 1. 실제 데이터 추출 (RedHat 기준)
    local pam_file="/etc/pam.d/system-auth"
    # deny 설정값 추출 (첫 번째 매칭되는 숫자만 추출)
    local module_lines="" deny_val="" conf=/etc/security/faillock.conf conf_deny="" conf_bad=false
    local target name value evidence="" weak=false unsure=false no_authfail="" lock_state lock_rows lock_note="" default_deny=false
    if [[ -e "$conf" || -L "$conf" ]]; then
        if [[ -f "$conf" && -r "$conf" ]]; then
            conf_deny=$(command_exec awk '{ sub(/#.*/, ""); gsub(/[[:space:]]+/, " "); sub(/=/, " ") } $1 == "deny" { v = (NF == 2 && $2 ~ /^[0-9]+$/ ? $2 : "해석 불가") } END { print v }' "$conf" 2>/dev/null) || conf_bad=true
        else
            conf_bad=true
        fi
    fi
    if [[ "$conf_bad" == true ]]; then
        evidence="- faillock.conf deny: 확인 불가 (조회 실패)"
    elif [[ -f "$conf" ]]; then
        evidence="- faillock.conf deny: ${conf_deny:-설정 없음}"
    else
        evidence="- faillock.conf: 파일 없음"
    fi
    # password-auth(원격 인증)에도 같은 잠금이 적용돼야 한다.
    for target in "$pam_file" /etc/pam.d/password-auth; do
        name="${target##*/}"
        [[ "$target" == "$pam_file" || -e "$target" || -L "$target" ]] || continue
        if [[ ! -r "$target" ]]; then
            unsure=true
            evidence+=$'\n'"- $name: 확인 불가 (파일 없음 또는 읽기 권한 없음)"
            continue
        fi
        local pam_content module_absent=false value_note=""
        if pam_content=$(pam_rows "$target"); then
            if module_lines=$(grep -E "pam_(faillock|tally2|tally)[.]so" <<< "$pam_content"); then
                :
            elif [[ $? == 1 ]]; then
                module_absent=true
            else
                module_lines=""
            fi
        else
            module_lines=""
        fi
        value=$(printf '%s\n' "$module_lines" | grep -E "(^|[[:space:]])deny=" | sed 's/.*deny=\([^[:space:]]*\).*/\1/' | head -n 1) || value=""
        # PAM 인자가 없는 pam_faillock은 faillock.conf 값을 쓴다. 행에 conf=가 있으면 그 값이 아니다.
        [[ "$conf_bad" == false ]] || conf_deny="확인 불가"
        lock_rows=$(faillock_rows "$conf_deny" <<< "$pam_content")
        lock_state="${lock_rows%%$'\n'*}" lock_rows="${lock_rows#*$'\n'}"
        if [[ -z "$value" && "$module_lines" == *pam_faillock.so* ]]; then
            [[ "$conf_bad" == false ]] || unsure=true
            [[ "$lock_state" == unknown ]] || value="$conf_deny"
            # PAM 행과 faillock.conf에 deny가 모두 없으면 모듈 기본값 3으로 잠근다.
            if [[ -z "$conf_deny" && "$lock_state" != unknown && ( "$lock_rows" == *authfail* || "$lock_state" == order ) ]]; then
                value=3 value_note=" (설정 없음, 모듈 기본값)" default_deny=true
            fi
        fi
        if [[ "$module_absent" == true ]]; then
            evidence+=$'\n'"- $name: 잠금 모듈 없음"
        else
            evidence+=$'\n'"- $name deny: ${value:-확인 불가 (설정 미식별 또는 조회 실패)}${value_note}"
        fi
        local setting
        while IFS= read -r setting; do
            [[ -z "$setting" ]] || evidence+=$'\n'"- $name 잠금 설정: $setting"
        done <<< "$module_lines"
        # 실패를 세고 잠그는 것은 auth 행이다(pam_faillock은 authfail이 기록).
        if ! grep -Eq '^[[:space:]]*-?auth[[:space:]].*(pam_faillock[.]so.*[[:space:]]authfail([[:space:]]|$)|pam_tally2?[.]so)' <<< "$module_lines"; then
            if [[ "$module_lines" == *pam_faillock.so* ]]; then
                no_authfail+="${no_authfail:+·}$name"
                evidence+=$'\n'"- $name pam_faillock authfail 행: 없음"
            else
                weak=true
            fi
        elif [[ ! "$value" =~ ^[0-9]+$ ]]; then
            unsure=true
        elif (( 10#$value == 0 || 10#$value > 10 )); then
            weak=true
        elif [[ "$module_lines" == *pam_faillock.so* && "$lock_state" != ok ]]; then
            # authfail은 실패를 기록할 뿐이며 차단은 preauth·authsucc가 한다.
            unsure=true
            if [[ "$lock_state" == missing ]]; then
                evidence+=$'\n'"- $name pam_faillock preauth·authsucc 행: 없음"
                lock_note="pam_faillock authfail 행은 있으나 계정을 잠그는 preauth·authsucc 행이 없습니다. 실제 잠금 적용을 확인하세요."
            elif [[ "$lock_state" == order ]]; then
                evidence+=$'\n'"- $name pam_faillock 행 순서: 앞의 pam_unix·pam_deny에서 인증이 끝나 실행되지 않는 행이 있을 수 있음"
                lock_note="pam_faillock 행이 pam_unix·pam_deny 뒤에 있어 실행되지 않을 수 있습니다. 실제 잠금 적용을 확인하세요."
            else
                evidence+=$'\n'"- $name pam_faillock 행별 deny: $lock_rows"
                [[ "$lock_state" != differ ]] || lock_note="pam_faillock 행마다 적용되는 deny가 달라 계정이 잠기지 않을 수 있습니다. 행별 값을 확인하세요."
            fi
        fi
    done
    if [[ "$weak" == true ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="계정 잠금 임계값이 설정되지 않았거나 기준(10회)을 초과한 인증 설정이 있습니다."
        [[ -z "$no_authfail" ]] || inspection_summary+=" $no_authfail에는 pam_faillock authfail 행도 없습니다."
    elif [[ -n "$no_authfail" ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="$no_authfail에 pam_faillock authfail 행이 없어 로그인 실패가 기록되지 않고 계정이 잠기지 않습니다."
    elif [[ "$unsure" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="system-auth·password-auth 또는 faillock.conf의 적용 임계값을 확인할 수 없습니다."
        [[ -z "$lock_note" ]] || inspection_summary="$lock_note"
    elif [[ "$default_deny" == true ]]; then
        inspection_summary="deny를 적지 않은 pam_faillock 설정에는 모듈 기본값 3회가 적용됩니다."
    fi
    command_result="$evidence"

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check files '인증에 적용되는 PAM 스택과 faillock 임계값·재설정 정책을 확인하세요.' \
            /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/security/faillock.conf
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
