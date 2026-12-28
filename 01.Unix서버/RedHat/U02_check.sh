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

# PAM 비밀번호 스택의 이전 비밀번호 기억 설정: ok(4회 이상), low(4회 미만), unknown(미설정·확인 불가).
password_remember_state() {
    local file="$1" lines line value state=unknown conf=/etc/security/pwhistory.conf by_default
    local re='^[[:space:]]*password[[:space:]]+(required|requisite|sufficient|\[[^]]*\])[[:space:]]+[^[:space:]]*pam_(pwhistory|unix)[.]so'
    local arg='[[:space:]]remember=([0-9]+)[[:space:]]'
    [[ -f "$file" && -r "$file" ]] && lines="$(command_ran "sed s/#.*// $file"; sed 's/#.*//' "$file" 2>/dev/null)" || { echo unknown; return 0; }
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        value="" by_default=""
        if [[ "$line " =~ $arg ]]; then
            value="${BASH_REMATCH[1]}"
        elif [[ "$line" == *pam_pwhistory.so* && "$line " != *[[:space:]]conf=* && "$line " != *[[:space:]]remember=* ]]; then
            # 인자와 설정 파일에 remember가 없으면 모듈 기본값 10이 적용된다.
            if [[ -f "$conf" && -r "$conf" ]]; then
                value="$(command_ran "awk { sub(/#.*/, \"\"); gsub(/[[:space:]]/, \"\") } /^remember/ { seen=1; v=\"\" } /^remember=[0-9]+\$/ { sub(/^remember=/, \"\"); v=\$0 } END { print seen ? v : \"default\" } $conf"; awk '{ sub(/#.*/, ""); gsub(/[[:space:]]/, "") } /^remember/ { seen=1; v="" } /^remember=[0-9]+$/ { sub(/^remember=/, ""); v=$0 } END { print seen ? v : "default" }' "$conf" 2>/dev/null)" || value=""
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
        states+=" ${file##*/}=${result}"
        [[ "$result" != low ]] || low=1
        [[ "$result" != unknown ]] || unknown=1
    done
    command_result+=" | [비밀번호 기억]${states}"
    command_executed+="; PAM pam_pwhistory·pam_unix remember 및 /etc/security/pwhistory.conf 확인"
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

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="비밀번호 복잡성 설정이 적절히 적용되어 있습니다."
    local command_result=""
    local command_executed="cat /etc/security/pwquality.conf"

    # 1. 실제 데이터 추출 (RedHat 기준)
    local pw_file="/etc/security/pwquality.conf"
    local minlen=$(command_ran "awk -F= { sub(/#.*/, \"\") } \$1 ~ /^[[:space:]]*minlen[[:space:]]*\$/ { gsub(/[[:space:]]/, \"\", \$2); v=\$2 } END { print v } $pw_file"; awk -F= '{ sub(/#.*/, "") } $1 ~ /^[[:space:]]*minlen[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); v=$2 } END { print v }' "$pw_file" 2>/dev/null || echo "미설정")
    local lcredit=$(command_ran "awk -F= { sub(/#.*/, \"\") } \$1 ~ /^[[:space:]]*lcredit[[:space:]]*\$/ { gsub(/[[:space:]]/, \"\", \$2); v=\$2 } END { print v } $pw_file"; awk -F= '{ sub(/#.*/, "") } $1 ~ /^[[:space:]]*lcredit[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); v=$2 } END { print v }' "$pw_file" 2>/dev/null || echo "미설정")

    # 2. 판정 로직 (예시: 최소 8자 미달 시 취약)
    local credit_count
    credit_count=$(command_ran "awk $pw_file"; awk '
        /^[[:space:]]*[dulo]credit[[:space:]]*=/ {
            key = $0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
            value = $0; sub(/^[^=]*=/, "", value); gsub(/[[:space:]]/, "", value)
            set[key] = (value ~ /^-[1-9][0-9]*$/)
        }
        END { for (key in set) n += set[key]; print n+0 }
    ' "$pw_file" 2>/dev/null) || credit_count=0

    if [ ! -r "$pw_file" ] || { [ -n "$minlen" ] && [ "$minlen" != "미설정" ] && [[ ! "$minlen" =~ ^[0-9]+$ ]]; }; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="pwquality.conf를 읽거나 minlen 값을 해석할 수 없습니다. 적용 중인 비밀번호 정책을 확인하세요."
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
    command_result="[pwquality.conf] minlen=${minlen}, lcredit=${lcredit}"

    # PAM 모듈 인자는 pwquality.conf보다 우선한다. 판단 요소가 모두 확인될 때만 판정을 바꾼다.
    local pam_line="" pam_target=/etc/pam.d/system-auth
    pam_line=$(command_ran "sed s/#.*// $pam_target"; sed 's/#.*//' "$pam_target" 2>/dev/null | grep -E '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]].*pam_pwquality[.]so' | head -n 1) || pam_line=""
    if [[ -n "$pam_line" && -r "$pw_file" ]]; then
        local key value bad=0 missing=0
        for key in minlen dcredit ucredit lcredit ocredit; do
            value=""
            if [[ "$pam_line " =~ [[:space:]]$key=(-?[0-9]+)[[:space:]] ]]; then
                value="${BASH_REMATCH[1]}"
            else
                value=$(command_ran "awk -F= -v key=$key { sub(/#.*/, \"\") } { k=\$1; gsub(/[[:space:]]/, \"\", k) } k == key { gsub(/[[:space:]]/, \"\", \$2); v=\$2 } END { print v } $pw_file"; awk -F= -v key="$key" '{ sub(/#.*/, "") } { k=$1; gsub(/[[:space:]]/, "", k) } k == key { gsub(/[[:space:]]/, "", $2); v=$2 } END { print v }' "$pw_file" 2>/dev/null) || value=""
            fi
            if [[ ! "$value" =~ ^-?[0-9]+$ ]]; then
                missing=$((missing + 1))
            elif [[ "$key" == minlen ]]; then
                (( value >= 8 )) || bad=$((bad + 1))
            else
                (( value <= -1 )) || bad=$((bad + 1))
            fi
        done
        local age_state="unknown" account_bad=""
        if [[ -r /etc/login.defs ]]; then
            age_state=$(command_ran "awk /etc/login.defs"; awk '$1 == "PASS_MAX_DAYS" { max=$2 } $1 == "PASS_MIN_DAYS" { min=$2 }
                END { print (max ~ /^[0-9]+$/ && max >= 1 && max <= 90 && min ~ /^[0-9]+$/ && min >= 1) ? "ok" : "bad" }' /etc/login.defs 2>/dev/null) || age_state="unknown"
        fi
        if [[ -r /etc/passwd && -r /etc/shadow ]]; then
            account_bad=$(command_ran "awk /etc/passwd"; awk -F: '
                FNR == NR { shell[$1] = $7; next }
                ($1 in shell) && shell[$1] !~ /(^|\/)(false|nologin)$/ && $2 != "" && $2 !~ /^[!*]/ {
                    if ($4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ || $4 < 1 || $5 > 90 || $5 < $4) n++
                }
                END { print n+0 }
            ' /etc/passwd /etc/shadow 2>/dev/null) || account_bad=""
        fi
        command_result+=" | [system-auth] ${pam_line} | login.defs 사용 기간 ${age_state}, 기준 미충족 계정 ${account_bad:-조회 불가}"
        command_executed+="; grep pam_pwquality $pam_target; /etc/login.defs·/etc/shadow 사용 기간 확인"
        # password-auth가 있으면 같은 PAM 인자 기준을 적용한다.
        local auth_line="" auth_file=/etc/pam.d/password-auth auth_ok=true
        if [[ -e "$auth_file" || -L "$auth_file" ]]; then
            auth_line=$(command_ran "sed s/#.*// $auth_file"; sed 's/#.*//' "$auth_file" 2>/dev/null | grep -E '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]].*pam_pwquality[.]so' | head -n 1) || auth_line=""
            [[ -r "$auth_file" && -n "$auth_line" ]] || auth_ok=false
            for key in minlen dcredit ucredit lcredit ocredit; do
                if [[ "$auth_line " =~ [[:space:]]$key=(-?[0-9]+)[[:space:]] ]]; then
                    value="${BASH_REMATCH[1]}"
                    if [[ "$key" == minlen ]]; then
                        (( value >= 8 )) || auth_ok=false
                    else
                        (( value <= -1 )) || auth_ok=false
                    fi
                else
                    value=$(command_ran "awk -F= -v key=$key { sub(/#.*/, \"\") } { k=\$1; gsub(/[[:space:]]/, \"\", k) } k == key { gsub(/[[:space:]]/, \"\", \$2); v=\$2 } END { print v } $pw_file"; awk -F= -v key="$key" '{ sub(/#.*/, "") } { k=$1; gsub(/[[:space:]]/, "", k) } k == key { gsub(/[[:space:]]/, "", $2); v=$2 } END { print v }' "$pw_file" 2>/dev/null) || value=""
                    if [[ ! "$value" =~ ^-?[0-9]+$ ]]; then
                        auth_ok=false
                    elif [[ "$key" == minlen ]]; then
                        (( value >= 8 )) || auth_ok=false
                    else
                        (( value <= -1 )) || auth_ok=false
                    fi
                fi
            done
            command_result+=" | [password-auth] ${auth_line:-pwquality 행 없음}"
        fi
        if (( bad == 0 && missing == 0 )) && [[ "$auth_ok" == true && "$age_state" == ok && "$account_bad" == 0 ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="PAM·pwquality.conf의 복잡성 값과 비밀번호 사용 기간이 기준을 충족합니다."
        elif [[ "$auth_ok" == false ]] && (( bad == 0 && missing == 0 )) && [[ "$age_state" == ok && "$account_bad" == 0 ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="password-auth의 복잡성 설정이 system-auth와 다르거나 확인되지 않습니다."
        elif (( bad == 0 )) && [[ "$diagnosis_result" == VULNERABLE && "$pam_line" =~ minlen=([0-9]+) ]] && (( BASH_REMATCH[1] >= 8 )); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="PAM 행의 최소 길이는 기준 이상입니다. 나머지 복잡성 값과 사용 기간을 확인하세요."
        fi
    fi

    local stacks=(/etc/pam.d/system-auth)
    [[ ! -e /etc/pam.d/password-auth && ! -L /etc/pam.d/password-auth ]] || stacks+=(/etc/pam.d/password-auth)
    apply_password_remember "${stacks[@]}"

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" \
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
