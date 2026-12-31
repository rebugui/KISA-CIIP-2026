#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "$SCRIPT_DIR/lib/linux_pam_policy.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="상"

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
    local file result states="" low=0 unknown=0
    for file in "$@"; do
        result="$(password_remember_state "$file")"
        case "$result" in
            ok*) states+=$'\n'"- 비밀번호 기억($file): 4회 이상${result#ok}" ;;
            low) states+=$'\n'"- 비밀번호 기억($file): 4회 미만" ;;
            absent) states+=$'\n'"- 비밀번호 기억($file): 설정 없음"; result=unknown ;;
            *) states+=$'\n'"- 비밀번호 기억($file): 확인 불가" ;;
        esac
        [[ "$result" != low ]] || low=1
        [[ "$result" != unknown ]] || unknown=1
    done
    command_result+="$states"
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

diagnose() {

    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""

    # 진단 로직 구현
    # 1) PAM 복잡성 설정 확인 (pam_pwquality.so 또는 pam_cracklib.so)
    # 2) /etc/login.defs의 PASS_MAX_DAYS, PASS_MIN_DAYS 확인

    local config_details=""
    local found_pam_module=false
    local complexity_ok=false
    local complexity_review=false
    local age_ok=false

    # Raw command outputs
    local pam_output=""
    local login_defs_output=""
    local newline=$'\n'

    # ============================================================================
    # 1) PAM 복잡성 설정 확인
    # ============================================================================
    local pam_files=("/etc/pam.d/common-password" "/etc/pam.d/passwd")
    local active_pam_file=""
    local pam_unknown=false age_unknown=false existing_age_bad=false
    local -a unreadable=()
    local module_pattern='^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_(pwquality|cracklib)\.so([[:space:]]|$)'

    for pam_file in "${pam_files[@]}"; do
        if [[ ! -x /etc || ( ( -e /etc/pam.d || -L /etc/pam.d ) && ! -x /etc/pam.d ) ||
              ( -L "$pam_file" && ! -f "$pam_file" ) || ( -e "$pam_file" && ! -f "$pam_file" ) ]]; then
            pam_unknown=true
            unreadable+=("$pam_file")
            continue
        fi
        [[ -e "$pam_file" ]] || continue
        if ! pam_rows "$pam_file" >/dev/null; then
            pam_unknown=true
            unreadable+=("$pam_file")
        elif pam_output="$(pam_rows "$pam_file" | grep -E "$module_pattern")"; then
            found_pam_module=true
            active_pam_file="$pam_file"
            break
        fi
    done

    if [ "$found_pam_module" = true ]; then
        # 이름은 대소문자를 구분하지 않으며 한 행에서는 마지막 인자가 적용된다.
        local minlen=$(echo "$pam_output" | grep -ioP '.*\sminlen=\K[0-9]+' | head -1)
        local ucredit=$(echo "$pam_output" | grep -ioP '.*\sucredit=\K-?[0-9]+' | head -1)
        local lcredit=$(echo "$pam_output" | grep -ioP '.*\slcredit=\K-?[0-9]+' | head -1)
        local dcredit=$(echo "$pam_output" | grep -ioP '.*\sdcredit=\K-?[0-9]+' | head -1)
        local ocredit=$(echo "$pam_output" | grep -ioP '.*\socredit=\K-?[0-9]+' | head -1)
        local enforcing=$(echo "$pam_output" | grep -ioP '.*\senforcing=\K[^\s#]*' | head -1)

        # PAM 행에 없는 값은 pwquality.conf와 pwquality.conf.d에서 읽는다(PAM 인자 우선, 마지막 선언 적용).
        local pwquality_conf="/etc/security/pwquality.conf" conf_used="" key value source dropin_unknown=false
        local minlen_from="" ucredit_from="" lcredit_from="" dcredit_from="" ocredit_from="" enforcing_from=""
        local -a pwquality_files=()
        if [[ "$pam_output" == *pam_pwquality.so* && "$pam_output" != *[[:space:]]conf=* ]]; then
            pwquality_file_list "$pwquality_conf"
            [[ "$dropin_unknown" == false ]] || unreadable+=("$pwquality_conf.d")
        fi
        if (( ${#pwquality_files[@]} )); then
            for key in minlen ucredit lcredit dcredit ocredit enforcing; do
                [[ -z "${!key}" ]] || continue
                value="$(command_exec awk -v key="$key" '{ sub(/#.*/, ""); sub(/=/, " ") } tolower($1) == key { v = (NF == 2) ? $2 : "invalid"; f = FILENAME } END { print v " " f }' "${pwquality_files[@]}" 2>/dev/null)" || value=""
                source="${value#* }" value="${value%% *}"
                [[ "$value" =~ ^-?[0-9]+$ || ( "$key" == enforcing && -n "$value" ) ]] || continue
                printf -v "$key" '%s' "$value"
                ciip_display_name "${key}_from" "$source"
                conf_used+=" ${key}=${value}"
            done
        fi

        config_details="[PAM 복잡성] ${active_pam_file}: "
        config_details="${config_details}minlen=${minlen:-미설정}, "
        config_details="${config_details}ucredit=${ucredit:-미설정}, "
        config_details="${config_details}lcredit=${lcredit:-미설정}, "
        config_details="${config_details}dcredit=${dcredit:-미설정}, "
        config_details="${config_details}ocredit=${ocredit:-미설정}"
        [[ -z "$conf_used" ]] || config_details+=" (pwquality 설정 파일 값:${conf_used})"

        # 판정: 모든 설정이 적절한지 확인
        # minlen >= 8, ucredit <= -1, lcredit <= -1, dcredit <= -1, ocredit <= -1
        local minlen_ok=false
        local ucredit_ok=false
        local lcredit_ok=false
        local dcredit_ok=false
        local ocredit_ok=false

        if [ -n "$minlen" ] && [ "$minlen" -ge 8 ]; then
            minlen_ok=true
        fi

        if [ -n "$ucredit" ] && [ "$ucredit" -le -1 ]; then
            ucredit_ok=true
        fi

        if [ -n "$lcredit" ] && [ "$lcredit" -le -1 ]; then
            lcredit_ok=true
        fi

        if [ -n "$dcredit" ] && [ "$dcredit" -le -1 ]; then
            dcredit_ok=true
        fi

        if [ -n "$ocredit" ] && [ "$ocredit" -le -1 ]; then
            ocredit_ok=true
        fi

        # 모든 조건 충족 시 양호
        if [ "$minlen_ok" = true ] && [ "$ucredit_ok" = true ] && \
           [ "$lcredit_ok" = true ] && [ "$dcredit_ok" = true ] && \
           [ "$ocredit_ok" = true ]; then
            complexity_ok=true
        elif [[ "$pam_output" == *pam_pwquality.so* ]] &&
             { [[ -z "$minlen" ]] || "$minlen_ok"; } && { [[ -z "$ucredit" ]] || "$ucredit_ok"; } &&
             { [[ -z "$lcredit" ]] || "$lcredit_ok"; } && { [[ -z "$dcredit" ]] || "$dcredit_ok"; } &&
             { [[ -z "$ocredit" ]] || "$ocredit_ok"; }; then
            # PAM 행에 없는 값은 pwquality.conf에 있을 수 있다.
            complexity_review=true
        fi
    else
        config_details="[PAM 복잡성] 모듈 미설치 (pam_pwquality.so 또는 pam_cracklib.so 없음)"
        # 원본 grep 출력 저장 (검사한 모든 파일의 결과)
        local all_pam_checks="" matched
        for check_file in "${pam_files[@]}"; do
            if [ -f "$check_file" ]; then
                local file_output=$(command_exec grep -E "pam_pwquality.so|pam_cracklib.so" "$check_file" 2>/dev/null || echo "")
                if [ -n "$file_output" ]; then
                    while IFS= read -r matched; do
                        all_pam_checks+="${all_pam_checks:+$newline}- PAM 복잡성 모듈 언급(${check_file}): ${matched}"
                    done <<< "$file_output"
                fi
            fi
        done
        if [[ "$pam_unknown" == true ]]; then
            config_details="[PAM 복잡성] 설정 조회 미완료"
            pam_output="- PAM 복잡성 모듈: 확인 불가 (설정 조회 실패)"
        elif [ -z "$all_pam_checks" ]; then
            pam_output="- PAM 복잡성 모듈: 설정 없음 (${pam_files[*]})"
        else
            pam_output="- PAM 복잡성 모듈: 적용된 행 없음${newline}${all_pam_checks}"
        fi
    fi

    # ============================================================================
    # 2) 비밀번호 사용 기간 확인 (/etc/login.defs)
    # ============================================================================
    local login_defs_file="/etc/login.defs"
    local pass_max_days=""
    local pass_min_days=""

    if [[ ! -x "${login_defs_file%/*}" || ( -L "$login_defs_file" && ! -f "$login_defs_file" ) ||
          ( -e "$login_defs_file" && ! -f "$login_defs_file" ) ]]; then
        age_unknown=true
        unreadable+=("$login_defs_file")
    elif [ -f "$login_defs_file" ]; then
        # Raw output 저장
        login_defs_output=$(command_exec grep -E "^[[:space:]]*PASS_(MAX|MIN)_DAYS[[:space:]]" "$login_defs_file" 2>/dev/null) || {
            if (( $? > 1 )); then
                age_unknown=true
                unreadable+=("$login_defs_file")
            fi
        }

        # 같은 정수의 반복만 한 번 읽는다. 다른 값이 섞이면 기존 숫자 검사를 통과하지 못한다.
        pass_max_days=$(awk '$1 == "PASS_MAX_DAYS" && !seen["v" $2]++ {print $2}' <<< "$login_defs_output")
        pass_min_days=$(awk '$1 == "PASS_MIN_DAYS" && !seen["v" $2]++ {print $2}' <<< "$login_defs_output")

        config_details="${config_details} | [사용 기간] PASS_MAX_DAYS=${pass_max_days:-미설정}, PASS_MIN_DAYS=${pass_min_days:-미설정}"

        # 판정: PASS_MAX_DAYS <= 90, PASS_MIN_DAYS >= 1
        local max_days_ok=false
        local min_days_ok=false

        if [[ "$pass_max_days" =~ ^[0-9]+$ ]] && [ "$pass_max_days" -ge 1 ] && [ "$pass_max_days" -le 90 ]; then
            max_days_ok=true
        fi

        if [[ "$pass_min_days" =~ ^[0-9]+$ ]] && [ "$pass_min_days" -ge 1 ]; then
            min_days_ok=true
        fi

        if [ "$max_days_ok" = true ] && [ "$min_days_ok" = true ]; then
            age_ok=true
        fi
    else
        config_details="${config_details} | [사용 기간] /etc/login.defs 파일 없음"
    fi

    if [[ "$age_unknown" == true ]]; then
        login_defs_output="- 비밀번호 사용 기간: 확인 불가 (${login_defs_file} 조회 실패)"
    elif [[ ! -f "$login_defs_file" ]]; then
        login_defs_output="- 비밀번호 사용 기간: 설정 없음 (${login_defs_file} 파일 없음)"
    else
        login_defs_output="- PASS_MAX_DAYS: ${pass_max_days:-설정 없음}${newline}- PASS_MIN_DAYS: ${pass_min_days:-설정 없음}"
    fi

    local account_age_unknown=true account_age_counts="" account_age_list="" account_name account_min account_max
    if [[ -r /etc/passwd && -r /etc/shadow ]] &&
       account_age_counts="$(command_exec awk -F: '
           FNR == NR { shell[$1] = $7; next }
           ($1 in shell) && shell[$1] !~ /(^|\/)(false|nologin)$/ &&
               $2 != "" && $2 !~ /^[!*]/ {
               checked++
               if ($4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ ||
                   $4 < 1 || $5 > 90 || $5 < $4) row[++bad] = $1 ":" $4 ":" $5
           }
           END { printf "%d:%d", checked, bad; for (i=1; i<=bad; i++) printf "\n%s", row[i] }
       ' /etc/passwd /etc/shadow 2>/dev/null)" &&
       [[ "${account_age_counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+)$ ]]; then
        account_age_unknown=false
        while IFS=: read -r account_name account_min account_max; do
            ciip_display_name account_name "$account_name"
            account_age_list+="${newline}  - ${account_name} (최소 ${account_min:-설정 없음}${account_min:+일}, 최대 ${account_max:-설정 없음}${account_max:+일})"
        done < <(tail -n +2 <<< "$account_age_counts")
        login_defs_output+="${newline}- 기존 로컬 계정 사용 기간: 확인 ${BASH_REMATCH[1]}개, 기준 미충족 ${BASH_REMATCH[2]}개${account_age_list}"
        config_details+=" | [기존 로컬 계정] 확인 ${BASH_REMATCH[1]}개, 기간 기준 미충족 ${BASH_REMATCH[2]}개"
        if [[ "${BASH_REMATCH[2]}" != 0 ]]; then
            age_ok=false
            existing_age_bad=true
        fi
    fi

    if [[ "$account_age_unknown" == true ]]; then
        login_defs_output+="${newline}- 기존 로컬 계정 사용 기간: 확인 불가 (/etc/passwd 또는 /etc/shadow 조회 실패)"
    fi

    # ============================================================================
    # 최종 판정
    # ============================================================================
    # 복잡성 설정과 사용 기간 설정 모두 확인되어야 양호
    if [[ "$pam_unknown" == false && "$found_pam_module" == false ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 복잡성 정책 미설정 (PAM 모듈 없음)"
    elif [[ ( "$pam_unknown" == false && "$complexity_ok" == false && "$complexity_review" == false ) ||
            ( "$age_unknown" == false && "$age_ok" == false ) || "$existing_age_bad" == true ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="조회한 비밀번호 관리 정책에서 기준 미충족을 확인했습니다 (${config_details})"
    elif [[ "$pam_unknown" == true || "$age_unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="PAM 및 비밀번호 사용 기간 설정 파일의 조회 권한을 확인하세요."
    elif [[ "$complexity_review" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="PAM 행에 없는 복잡성 값을 pwquality.conf와 pwquality.conf.d 등 실제 적용 설정에서 확인하세요 (${config_details})"
    elif [[ "$account_age_unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기존 로컬 계정의 비밀번호 사용 기간을 조회할 수 없습니다 (${config_details})"
    elif [[ -n "${enforcing:-}" && ! "$enforcing" =~ ^-?[0-9]*[1-9][0-9]*$ ]]; then
        # enforcing이 0이면 경고만 하고 기준에 맞지 않는 비밀번호로도 바꿔 준다.
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="복잡성 값과 사용 기간은 기준을 충족하지만 enforcing 설정 때문에 기준에 맞지 않는 비밀번호가 거부되지 않을 수 있습니다. enforcing 값을 확인하세요 (${config_details})"
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책 적절하게 설정됨 (${config_details})"
    fi

    if [[ "$found_pam_module" == true ]]; then
        pam_output="- PAM 복잡성 설정(${active_pam_file}): ${pam_output//$newline/ / }"
        for key in minlen ucredit lcredit dcredit ocredit ${enforcing:+enforcing}; do
            pam_output+="${newline}- ${key}: ${!key:-설정 없음}"
            source="${key}_from"
            [[ -z "${!source}" ]] || pam_output+=" (${!source})"
        done
    fi
    command_result="${pam_output}${newline}${login_defs_output}"
    if (( ${#unreadable[@]} )); then
        command_result+="${newline}- 조회하지 못한 설정: ${unreadable[*]}"
    fi
    for check_file in "$active_pam_file" /etc/pam.d/common-password; do
        [[ -f "$check_file" ]] && pam_rows_unclear "$check_file" || continue
        command_result+="${newline}- ${check_file}: 이어진 행 사이의 주석·빈 줄 또는 NUL 문자 때문에 적용 값을 정할 수 없음"
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="PAM 설정에서 이어진 행 사이에 주석이나 빈 줄이 있거나 NUL 문자가 있어 적용되는 비밀번호 정책을 확인할 수 없습니다."
        fi
        break
    done
    apply_password_remember /etc/pam.d/common-password
    if [[ -n "$active_pam_file" && "$active_pam_file" != /etc/pam.d/common-password ]]; then
        apply_root_password_policy /etc/security/pwquality.conf /etc/security/pwhistory.conf /etc/pam.d/common-password "$active_pam_file"
    else
        apply_root_password_policy /etc/security/pwquality.conf /etc/security/pwhistory.conf /etc/pam.d/common-password
    fi
    review_pam_policy password /etc/pam.d/common-password
    if [[ -n "$active_pam_file" && "$active_pam_file" != /etc/pam.d/common-password ]]; then
        review_pam_policy password "$active_pam_file"
    fi

    #echo ""
    #echo "진단 결과: ${status}"
    #echo "판정: ${diagnosis_result}"
    #echo "설명: ${inspection_summary}"
    #echo ""

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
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

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
