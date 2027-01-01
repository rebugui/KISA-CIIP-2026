#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호의 복잡성 설정(길이, 숫자, 대소문자, 특수문자 등) 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "$SCRIPT_DIR/lib/linux_pam_policy.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="(상)"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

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

# PAM 비밀번호 스택의 이전 비밀번호 기억 설정: ok(4회 이상), low(4회 미만), unknown(미설정·확인 불가).
password_remember_state() {
    local file="$1" lines line value state=unknown conf=/etc/security/pwhistory.conf by_default
    local re='^[[:space:]]*password[[:space:]]+(required|requisite|sufficient|\[[^]]*\])[[:space:]]+[^[:space:]]*pam_(pwhistory|unix)[.]so'
    local arg='[[:space:]]remember=([0-9]+)[[:space:]]'
    [[ -f "$file" && -r "$file" ]] && lines="$(pam_rows "$file")" || { echo unknown; return 0; }
    if [[ "$lines" != *pwhistory* && "$lines" != *remember* && "$lines" != *conf=* &&
          "$lines" != *include* && "$lines" != *substack* ]]; then
        echo absent
        return 0
    fi
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        value="" by_default=""
        if [[ "$line " =~ $arg ]]; then
            value="${BASH_REMATCH[1]}"
        elif [[ "$line" == *pam_pwhistory.so* && "$line " != *[[:space:]]conf=* && "$line " != *[[:space:]]remember=* ]]; then
            # 인자와 설정 파일에 remember가 없으면 모듈 기본값 10이 적용된다.
            if [[ -f "$conf" && -r "$conf" ]]; then
                value="$(command_exec awk '{ sub(/#.*/, ""); gsub(/[[:space:]]/, "") } /^remember/ { seen=1; v="" } /^remember=[0-9]+$/ { sub(/^remember=/, ""); v=$0 } END { print seen ? v : "default" }' "$conf" 2>/dev/null)" || value=""
            elif [[ ! -e "$conf" && ! -L "$conf" ]] && [[ ! -d "${conf%/*}" || -x "${conf%/*}" ]]; then
                value=default
            fi
            [[ "$value" != default ]] || { value=10; by_default="(pam_pwhistory 기본값 10)"; }
        fi
        [[ -n "$value" ]] || continue
        if (( 10#$value >= 4 )); then
            echo "ok${by_default}"
            return 0
        fi
        state=low
    done <<< "$lines"
    echo "$state"
}

# 복잡성·사용 기간이 양호여도 비밀번호 기억 4회 이상이 확인되어야 양호이다.
apply_password_remember() {
    local file result low=0 unknown=0
    for file in "$@"; do
        result="$(password_remember_state "$file")"
        command_result+=$'\n'"- ${file##*/} 비밀번호 기억: "
        case "$result" in
            low) command_result+="4회 미만" ;;
            absent) command_result+="설정 없음"; result=unknown ;;
            unknown) command_result+="확인 불가 (설정 미식별 또는 조회 실패)" ;;
            ok*) command_result+="4회 이상${result#ok}" ;;
        esac
        [[ "$result" != low ]] || low=1
        [[ "$result" != unknown ]] || unknown=1
    done
    if (( low )) && [[ "$diagnosis_result" == VULNERABLE ]]; then
        inspection_summary+=" 이전 비밀번호 기억 횟수도 4회 미만입니다."
    elif (( low )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="이전 비밀번호 기억 횟수가 4회 미만입니다."
    elif [[ "$diagnosis_result" == GOOD ]]; then
        if (( unknown )); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="복잡성·사용 기간은 기준을 충족하나 이전 비밀번호 기억(remember 4회 이상) 설정을 확인할 수 없습니다."
        else
            inspection_summary+=" 이전 비밀번호 기억 4회 이상도 확인했습니다."
        fi
    fi
}

# 실제 적용 순서로 읽을 파일을 정한다: pwquality.conf.d/*.conf를 이름순으로 읽고 본 파일을 마지막에 읽으므로
# 같은 값은 뒤에 읽은 파일이 이긴다. 하위 파일을 모두 읽지 못하면 본 파일만 쓰고 dropin_unknown을 true로 둔다.
pwquality_file_list() {
    local dir="$1.d" file
    pwquality_files=() dropin_unknown=false
    if [[ -e "$dir" || -L "$dir" ]]; then
        [[ -d "$dir" && -r "$dir" && -x "$dir" ]] || dropin_unknown=true
        while IFS= read -r -d '' file; do
            [[ -f "$file" && -r "$file" ]] || dropin_unknown=true
            pwquality_files+=("$file")
        done < <(LC_ALL=C; shopt -s nullglob dotglob; for file in "$dir"/*.conf; do printf '%s\0' "$file"; done)
        [[ "$dropin_unknown" == false ]] || pwquality_files=()
    fi
    [[ ! -f "$1" || ! -r "$1" ]] || pwquality_files+=("$1")
}

# 마지막에 적용되는 값을 구한다. 이름은 대소문자를 구분하지 않고 =는 생략할 수 있으며, $2(PAM 행)의 인자가 파일보다 우선한다.
pwquality_value() {
    command_exec awk -v key="$1" '
        { sub(/#.*/, ""); gsub(/[[:space:]]+/, " "); sub(/=/, " ") }
        tolower($1) == key { v = (NF == 2 ? $2 : "해석 불가") }
        END { print v }
    ' ${pwquality_files[@]+"${pwquality_files[@]}"} - 2>/dev/null <<< "${2//[[:space:]]/$'\n'}"
}

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="비밀번호 복잡성 설정이 적절히 적용되어 있습니다."
    local command_result=""

    # 1. 실제 데이터 추출 (RedHat 기준)
    local pw_file="/etc/security/pwquality.conf" dropin_unknown=false file display
    local -a pwquality_files=()
    pwquality_file_list "$pw_file"
    [[ -f "$pw_file" && -r "$pw_file" ]] || pwquality_files=("$pw_file")
    local minlen=$(pwquality_value minlen "" || echo "미설정")
    local lcredit=$(pwquality_value lcredit "" || echo "미설정")

    # 2. 판정 로직 (예시: 최소 8자 미달 시 취약)
    local credit_count=0 credit
    for credit in dcredit ucredit lcredit ocredit; do
        [[ ! "$(pwquality_value "$credit" "")" =~ ^-[1-9][0-9]*$ ]] || credit_count=$((credit_count + 1))
    done

    if [ ! -r "$pw_file" ] || { [ -n "$minlen" ] && [ "$minlen" != "미설정" ] && [[ ! "$minlen" =~ ^[0-9]+$ ]]; }; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="pwquality.conf를 읽거나 minlen 값을 해석할 수 없습니다. 적용 중인 비밀번호 정책을 확인하세요."
    elif [[ -z "$minlen" && "$dropin_unknown" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="pwquality.conf에 최소 길이가 없고 pwquality.conf.d를 모두 읽을 수 없습니다. 적용 중인 비밀번호 정책을 확인하세요."
    elif [ -z "$minlen" ] || [ "$minlen" = "미설정" ] || [ "$((10#$minlen))" -lt 8 ]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="비밀번호 최소 길이 또는 복잡성 설정이 미흡합니다."
    else
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="최소 길이는 8자 이상입니다(문자 종류 음수 credit ${credit_count}개). 문자 종류 요구와 PAM 인자, 비밀번호 최소·최대 사용 기간은 확인하지 않았으므로 직접 확인하세요."
    fi

    # 3. command_result에 실제 설정값 기록
    local length_note="${minlen:-설정 없음}" credit_note="${lcredit:-설정 없음}"
    [[ "$minlen" != 미설정 ]] || length_note="확인 불가 (조회 실패)"
    [[ "$lcredit" != 미설정 ]] || credit_note="확인 불가 (조회 실패)"
    if [[ "$minlen" =~ ^[0-9]+$ ]]; then length_note+=" (기준: 8자 이상)"; fi
    command_result="- pwquality 설정 minlen: $length_note"$'\n'"- pwquality 설정 lcredit: $credit_note"
    if [[ "$dropin_unknown" == true ]]; then
        command_result+=$'\n'"- $pw_file.d: 확인 불가 (조회 실패)"
    else
        for file in ${pwquality_files[@]+"${pwquality_files[@]}"}; do
            [[ "$file" != "$pw_file" ]] || continue
            ciip_display_name display "$file"
            command_result+=$'\n'"- 함께 읽은 설정: $display (pwquality.conf에 없는 값만 적용)"
        done
    fi

    # PAM 모듈 인자는 pwquality.conf보다 우선한다. 판단 요소가 모두 확인될 때만 판정을 바꾼다.
    local pam_line="" pam_target=/etc/pam.d/system-auth
    pam_line=$(pam_rows "$pam_target" | grep -E '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]].*pam_pwquality[.]so' | head -n 1) || pam_line=""
    command_result+=$'\n'"- system-auth pam_pwquality: ${pam_line:-확인 불가 (적용 행 미식별 또는 조회 실패)}"
    if [[ -n "$pam_line" && -r "$pw_file" ]]; then
        local key value bad=0 missing="" bad_keys=""
        for key in minlen dcredit ucredit lcredit ocredit; do
            value=$(pwquality_value "$key" "$pam_line") || value=""
            if [[ ! "$value" =~ ^-?[0-9]+$ ]]; then
                missing+="${missing:+, }$key"
            elif [[ "$key" == minlen ]]; then
                [ "$value" -ge 8 ] || { bad=$((bad + 1)); bad_keys+="${bad_keys:+, }$key=$value"; }
            else
                [ "$value" -le -1 ] || { bad=$((bad + 1)); bad_keys+="${bad_keys:+, }$key=$value"; }
            fi
        done
        local age_state="unknown" age_values="" account_bad="" account_list="" name min max age_bad=false
        if [[ -r /etc/login.defs ]]; then
            age_state=$(command_exec awk '$1 == "PASS_MAX_DAYS" { max=$2 } $1 == "PASS_MIN_DAYS" { min=$2 }
                END { print (max ~ /^[0-9]+$/ && max >= 1 && max <= 90 && min ~ /^[0-9]+$/ && min >= 1) ? "ok" : "bad"; print (max == "" ? "설정 없음" : max) ":" (min == "" ? "설정 없음" : min) }' /etc/login.defs 2>/dev/null) || age_state="unknown"
            age_values="${age_state#*$'\n'}" age_state="${age_state%%$'\n'*}"
        fi
        if [[ -r /etc/passwd && -r /etc/shadow ]]; then
            account_bad=$(command_exec awk -F: '
                FNR == NR { shell[$1] = $7; next }
                ($1 in shell) && shell[$1] !~ /(^|\/)(false|nologin)$/ && $2 != "" && $2 !~ /^[!*]/ {
                    if ($4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ || $4 < 1 || $5 > 90 || $5 < $4) row[++n] = $1 ":" $4 ":" $5
                }
                END { print n+0; for (i=1; i<=n; i++) print row[i] }
            ' /etc/passwd /etc/shadow 2>/dev/null) || account_bad=""
            while IFS=: read -r name min max; do
                [[ -n "$name" ]] || continue
                ciip_display_name name "$name"
                account_list+=$'\n'"  - $name (최소 ${min:-설정 없음}${min:+일}, 최대 ${max:-설정 없음}${max:+일})"
            done < <(tail -n +2 <<< "$account_bad")
            account_bad="${account_bad%%$'\n'*}"
        fi
        [[ "$age_state" != bad && ( -z "$account_bad" || "$account_bad" == 0 ) ]] || age_bad=true
        command_result+=$'\n- login.defs 사용 기간: '
        case "$age_state" in
            ok) command_result+="기준 충족" ;;
            bad) command_result+="기준 미충족 (PASS_MAX_DAYS ${age_values%%:*}, PASS_MIN_DAYS ${age_values#*:})" ;;
            *) command_result+="확인 불가 (조회 실패)" ;;
        esac
        command_result+=$'\n'"- 사용 기간 기준 미충족 계정: ${account_bad:-확인 불가}${account_bad:+개}$account_list"
        # password-auth가 있으면 같은 PAM 인자 기준을 적용한다.
        local auth_line="" auth_file=/etc/pam.d/password-auth auth_ok=true
        if [[ -e "$auth_file" || -L "$auth_file" ]]; then
            auth_line=$(pam_rows "$auth_file" | grep -E '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]].*pam_pwquality[.]so' | head -n 1) || auth_line=""
            [[ -r "$auth_file" && -n "$auth_line" ]] || auth_ok=false
            for key in minlen dcredit ucredit lcredit ocredit; do
                value=$(pwquality_value "$key" "$auth_line") || value=""
                if [[ ! "$value" =~ ^-?[0-9]+$ ]]; then
                    auth_ok=false
                elif [[ "$key" == minlen ]]; then
                    [ "$value" -ge 8 ] || auth_ok=false
                else
                    [ "$value" -le -1 ] || auth_ok=false
                fi
            done
            command_result+=$'\n'"- password-auth pam_pwquality: ${auth_line:-확인 불가 (적용 행 미식별 또는 조회 실패)}"
        fi
        # minclass로 문자 종류를 요구할 수 있으면 credit 값만으로 취약으로 보지 않는다.
        if (( bad > 0 )) && [[ "$diagnosis_result" == MANUAL ]] &&
           [[ "$bad_keys" == minlen=* || "$(pwquality_value minclass "$pam_line")" =~ ^0*$ ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="비밀번호 복잡성 값이 기준에 맞지 않습니다: $bad_keys."
        fi
        if (( bad == 0 )) && [[ -z "$missing" && "$auth_ok" == true && "$age_state" == ok && "$account_bad" == 0 ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="PAM·pwquality.conf의 복잡성 값과 비밀번호 사용 기간이 기준을 충족합니다."
            # enforcing이 0이면 경고만 하고 기준에 맞지 않는 비밀번호로도 바꿔 준다.
            local line source
            for line in "$pam_line" ${auth_line:+"$auth_line"}; do
                value=$(pwquality_value enforcing "$line") || value="조회 실패"
                [[ -n "$value" && ! "$value" =~ ^-?[0-9]*[1-9][0-9]*$ ]] || continue
                source="PAM 인자"
                if [[ -z "$(pwquality_files=(); pwquality_value enforcing "$line")" ]]; then
                    for file in ${pwquality_files[@]+"${pwquality_files[@]}"}; do
                        [[ -z "$(pwquality_files=("$file"); pwquality_value enforcing "")" ]] || ciip_display_name source "$file"
                    done
                fi
                source=$'\n'"- enforcing: $value ($source)"
                [[ "$command_result" == *"$source"* ]] || command_result+="$source"
                diagnosis_result="MANUAL"
                status="수동진단"
                inspection_summary="복잡성 값과 사용 기간은 기준을 충족하지만 enforcing 설정 때문에 기준에 맞지 않는 비밀번호가 거부되지 않을 수 있습니다. enforcing 값을 확인하세요."
            done
        elif [[ "$age_bad" == true ]]; then
            if [[ "$diagnosis_result" == VULNERABLE ]] && ! { (( bad == 0 )) && [[ "$pam_line" == *minlen=* ]]; }; then
                inspection_summary+=" 비밀번호 사용 기간도 기준(최소 1일 이상, 최대 90일 이하)을 충족하지 않습니다."
            else
                inspection_summary="비밀번호 사용 기간이 기준(최소 1일 이상, 최대 90일 이하)을 충족하지 않습니다."
            fi
            diagnosis_result="VULNERABLE"
            status="취약"
        elif [[ "$auth_ok" == false ]] && (( bad == 0 )) && [[ -z "$missing" && "$age_state" == ok && "$account_bad" == 0 ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="password-auth의 복잡성 설정이 system-auth와 다르거나 확인되지 않습니다."
        elif (( bad == 0 )) && [[ "$diagnosis_result" == VULNERABLE && "$pam_line" =~ minlen=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 8 ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="PAM 행의 최소 길이는 기준 이상입니다. 나머지 복잡성 값과 사용 기간을 확인하세요."
        elif [[ "$diagnosis_result" == MANUAL && "$minlen" =~ ^[0-9]+$ ]]; then
            inspection_summary="비밀번호 정책을 추가로 확인해야 합니다."
            [[ -z "$missing" ]] || inspection_summary+=" 설정되지 않은 값: $missing."
            [[ -z "$bad_keys" ]] || inspection_summary+=" 기준에 맞지 않는 값: $bad_keys."
            [[ -z "$missing$bad_keys" ]] || inspection_summary+=" 문자 종류를 요구하는 다른 설정(minclass 등)을 확인하세요."
            [[ "$auth_ok" == true || -n "$missing$bad_keys" ]] || inspection_summary+=" password-auth의 복잡성 설정도 확인하세요."
            [[ "$age_state" == ok && -n "$account_bad" ]] || inspection_summary+=" 비밀번호 사용 기간은 조회하지 못했으므로 직접 확인하세요."
        fi
    fi

    local stacks=(/etc/pam.d/system-auth)
    [[ ! -e /etc/pam.d/password-auth && ! -L /etc/pam.d/password-auth ]] || stacks+=(/etc/pam.d/password-auth)
    for file in "${stacks[@]}"; do
        [[ -f "$file" ]] && pam_rows_unclear "$file" || continue
        command_result+=$'\n'"- ${file##*/}: 이어진 행 사이의 주석·빈 줄 또는 NUL 문자 때문에 적용 값을 정할 수 없음"
        # PAM 행에 숨은 값이 있을 수 있으므로 값이 없다는 이유만으로 취약으로 정하지 않는다.
        if [[ "$diagnosis_result" == GOOD ]] ||
           [[ "$diagnosis_result" == VULNERABLE && -n "$pam_line" && "${bad:-0}" == 0 && "${age_bad:-false}" == false ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="PAM 설정에서 이어진 행 사이에 주석이나 빈 줄이 있거나 NUL 문자가 있어 적용되는 비밀번호 정책을 확인할 수 없습니다."
        fi
    done
    apply_password_remember "${stacks[@]}"
    apply_root_password_policy /etc/security/pwquality.conf /etc/security/pwhistory.conf "${stacks[@]}"
    review_pam_policy password "${stacks[@]}"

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
        redhat_limited_check files '적용 PAM 스택의 pwquality 및 비밀번호 변경 주기·이력 설정을 확인하세요.' \
            /etc/security/pwquality.conf /etc/security/pwquality.conf.d /etc/pam.d/system-auth /etc/login.defs
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
