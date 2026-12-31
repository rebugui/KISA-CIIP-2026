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
source "$SCRIPT_DIR/lib/linux_pam_policy.sh"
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

# 이음(\) 바로 뒤의 주석·빈 줄은 libpam 버전에 따라 건너뛰거나 행을 끝내고, NUL 문자는 그 행의 나머지를 버린다.
# 그런 파일은 적용되는 인자를 정할 수 없으므로 0을 돌려준다.
pam_rows_unclear() {
    IFS= read -r -d '' _ 2>/dev/null <"$1" && return 0
    command_exec awk '
        held && /^[[:space:]]*(#|$)/ { bad=1; exit }
        { sub(/#.*/, ""); held=/\\[[:space:]]*$/ }
        END { exit !bad }
    ' "$1" 2>/dev/null
}

# auth의 pam_faillock 행마다 적용되는 deny를 비교한다. 잠금은 preauth(없으면 authsucc)가 하고 authfail은 자기 deny까지만 센다.
# 인자는 faillock.conf의 deny이며 없으면 모듈 기본값 3을 쓴다. 출력: 상태(ok·missing·order·differ·unknown·effect)와 행별 값.
# 앞의 pam_unix 성공이나 pam_deny 거부로 인증이 끝나 실행되지 않는 행은 세지 않는다(order).
# 임계값은 맞지만 다른 설정 때문에 잠기지 않을 수 있으면 effect와 이유를 출력한다. 규칙은 실제 pam_faillock으로 확인했다.
faillock_rows() {
    local rows dir file setting=/etc/security/faillock.conf interval=900 base=""
    if [[ -f "$setting" && -r "$setting" ]]; then
        { IFS= read -r interval; IFS= read -r base; } < <(command_exec awk '
            { sub(/#.*/, ""); sub(/=/, " ") }
            $1 == "fail_interval" { interval=$2 }
            $1 == "dir" { dir=$2 }
            BEGIN { interval=900 }
            END { print interval; print dir }' "$setting" 2>/dev/null)
    fi
    rows=$(awk -v conf="${1:-3}" -v interval="$interval" -v base="$base" '
        # 잠긴 계정(auth_err)의 로그인을 거부하는 제어값인지 본다.
        function blocks(c) {
            if (c !~ /^\[/) return c ~ /^(required|requisite)$/
            if (match(c, /auth_err=[a-z0-9]+/) || match(c, /default=[a-z0-9]+/)) c = substr(c, RSTART, RLENGTH)
            return c ~ /=(die|bad)$/
        }
        { sub(/#.*/, "") }
        $1 == "@include" { print "file " $2; next }
        $1 !~ /^-?auth$/ { next }
        {
            row++
            control = tolower($2)
            for (i=3; control ~ /^\[/ && control !~ /\]$/ && i<=NF; i++) control = control " " tolower($i)
        }
        control ~ /^(include|substack)$/ { print "file " $3; next }
        !/pam_faillock[.]so/ && match(control, /=[0-9]+/) {
            jump = row + substr(control, RSTART+1, RLENGTH-1)
            if (jump > skip) skip = jump
            # 계정 조건으로 건너뛰는 pam_deny는 나머지 계정을 거부할 뿐이다.
            if (/pam_succeed_if[.]so/ && control ~ /success=[0-9]/) exempt = jump
        }
        /pam_unix[.]so/ && ($2 == "sufficient" || /success=done/) { passed = 1 }
        /pam_unix[.]so/ && (control == "requisite" || control ~ /(default|auth_err)=die/) { denied = 1 }
        /pam_deny[.]so/ && $2 == "requisite" && row > exempt { denied = 1 }
        # sufficient인 authsucc는 뒤에서 다른 행이 허용하지 않아야 로그인을 막는다.
        wait && !/pam_faillock[.]so/ { open = 1 }
        /pam_deny[.]so/ { wait = open = 0 }
        {
            for (i=2; i<=NF && $i !~ /(^|\/)pam_faillock[.]so$/; i++) ;
            kind = deny = other = ""; every = interval; dir = base
            for (i++; i<=NF; i++) {
                if ($i ~ /^(preauth|authfail|authsucc)$/) kind = $i
                else if ($i ~ /^deny=/) deny = substr($i, 6)
                else if ($i ~ /^conf=/) other = 1
                else if ($i ~ /^\[?fail_interval=/) { every = $i; gsub(/^[^=]*=|\]$/, "", every) }
                else if ($i ~ /^\[?dir=/) { dir = $i; gsub(/^[^=]*=|\]$/, "", dir) }
                else if ($i ~ /^\[(deny|conf)=/) deny = "확인 불가(" $i ")"
            }
            if (kind == "") next
            if (kind == "authfail" ? denied : (passed || row <= skip)) { late[kind] = 1; next }
            if (kind == "preauth" && !blocks(control)) { loose = 1; next }
            if (kind == "authsucc" && !blocks(control)) { if (control == "sufficient") wait = 1; else { loose = 1; next } }
            if (every ~ /^0*$/) why = "fail_interval이 0"
            if (used && dir != first) why = "행마다 다른 dir"
            if (!used++) first = dir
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
            if (!(guard in seen) && loose) why = "잠긴 계정을 거부하지 않는 제어값"
            else if (guard == "authsucc" && open) why = "authsucc가 막아도 뒤의 행이 허용할 수 있음"
            if (!(guard in seen)) print loose ? "effect" : (("preauth" in late) || ("authsucc" in late)) ? "order" : "missing"
            else if (!("authfail" in seen) && ("authfail" in late)) print "order"
            else if ((guard in unknown) || ("authfail" in unknown)) print "unknown"
            else print (((guard in zero) || (limit && top[guard] > limit)) ? "differ" : (why != "" ? "effect" : "ok"))
            print (why != "" ? why (list == "" ? "" : " / ") : "") list
            if (first != "") print "dir " first
        }')
    # 기록 폴더를 쓸 수 없거나 포함한 파일이 인증을 끝낼 수 있으면 이 파일의 값만으로 정하지 않는다.
    while IFS= read -r file; do
        case "$file" in
            "file "*)
                rows="${rows#*$'\n'}" file="${file#file }"
                [[ "$file" == /* ]] || file="/etc/pam.d/$file"
                [[ -r "$file" ]] && ! command_exec grep -Eq '^[[:space:]]*(-?auth[[:space:]].*(pam_(unix|sss|deny)[.]so|authfail|authsucc|sufficient|=done|include|substack)|@include)' "$file" 2>/dev/null ||
                    dir="포함한 파일($file)의 인증 규칙"
                ;;
            "dir "*)
                rows="${rows%$'\n'dir *}" file="${file#dir }"
                [[ -d "$file" && -w "$file" ]] || [[ ! -e "$file" && ! -L "$file" && -d "${file%/*}" && -w "${file%/*}" ]] ||
                    dir="실패 기록 폴더($file)에 쓸 수 없음"
                ;;
        esac
    done <<< "$rows"
    [[ -z "${dir:-}" || "$rows" != ok$'\n'* ]] || rows="effect"$'\n'"$dir / ${rows#*$'\n'}"
    printf '%s\n' "$rows"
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
        # 잠그는 것은 preauth이므로 authfail의 deny만 크거나 0이면 preauth 값으로 잠긴다(실제 pam_faillock으로 확인).
        if [[ "$value" =~ ^[0-9]+$ && "$lock_state" == ok && "$lock_rows" =~ ^preauth\ ([0-9]+), ]] &&
           (( (10#$value == 0 || 10#$value > 10) && BASH_REMATCH[1] >= 1 && BASH_REMATCH[1] <= 10 )); then
            value=${BASH_REMATCH[1]} value_note=" (preauth 행. 행별 deny: $lock_rows)"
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
        elif pam_rows_unclear "$target"; then
            unsure=true
            evidence+=$'\n'"- $name: 이어진 행 사이의 주석·빈 줄 또는 NUL 문자 때문에 적용 값을 정할 수 없음"
            lock_note="PAM 설정에서 이어진 행 사이에 주석이나 빈 줄이 있거나 NUL 문자가 있어 적용되는 deny 값을 확인할 수 없습니다."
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
            elif [[ "$lock_state" == effect ]]; then
                evidence+=$'\n'"- $name pam_faillock 잠금 적용: 확인 필요 ($lock_rows)"
                lock_note="pam_faillock 임계값은 기준에 맞지만 다른 설정 때문에 계정이 잠기지 않을 수 있습니다. 실제 잠금 적용을 확인하세요."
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
    review_pam_policy auth "$pam_file"
    if [[ -e /etc/pam.d/password-auth || -L /etc/pam.d/password-auth ]]; then
        review_pam_policy auth /etc/pam.d/password-auth
    fi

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
