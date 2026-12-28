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

    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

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
        if pam_output="$(command_ran "grep -E $module_pattern $pam_file"; grep -E "$module_pattern" "$pam_file" 2>/dev/null)"; then
            found_pam_module=true
            active_pam_file="$pam_file"
            break
        elif (( $? > 1 )); then
            pam_unknown=true
            unreadable+=("$pam_file")
        fi
    done

    if [ "$found_pam_module" = true ]; then
        # 각 설정값 추출
        local minlen=$(echo "$pam_output" | grep -oP 'minlen=\K[0-9]+' | head -1)
        local ucredit=$(echo "$pam_output" | grep -oP 'ucredit=\K-?[0-9]+' | head -1)
        local lcredit=$(echo "$pam_output" | grep -oP 'lcredit=\K-?[0-9]+' | head -1)
        local dcredit=$(echo "$pam_output" | grep -oP 'dcredit=\K-?[0-9]+' | head -1)
        local ocredit=$(echo "$pam_output" | grep -oP 'ocredit=\K-?[0-9]+' | head -1)

        # PAM 행에 없는 값은 pwquality.conf에서 읽는다(PAM 인자 우선, 마지막 선언 적용).
        local pwquality_conf="/etc/security/pwquality.conf" conf_used="" key value
        if [[ "$pam_output" == *pam_pwquality.so* && "$pam_output" != *[[:space:]]conf=* &&
              -f "$pwquality_conf" && -r "$pwquality_conf" ]]; then
            for key in minlen ucredit lcredit dcredit ocredit; do
                [[ -z "${!key}" ]] || continue
                value="$(command_ran "awk -v key=$key { sub(/#.*/, \"\"); sub(/=/, \" \") } \$1 == key { v = (NF == 2) ? \$2 : \"invalid\" } END { print v } $pwquality_conf"; awk -v key="$key" '{ sub(/#.*/, ""); sub(/=/, " ") } $1 == key { v = (NF == 2) ? $2 : "invalid" } END { print v }' "$pwquality_conf" 2>/dev/null)" || value=""
                [[ "$value" =~ ^-?[0-9]+$ ]] || continue
                printf -v "$key" '%s' "$value"
                conf_used+=" ${key}=${value}"
            done
        fi

        config_details="[PAM 복잡성] ${active_pam_file}: "
        config_details="${config_details}minlen=${minlen:-미설정}, "
        config_details="${config_details}ucredit=${ucredit:-미설정}, "
        config_details="${config_details}lcredit=${lcredit:-미설정}, "
        config_details="${config_details}dcredit=${dcredit:-미설정}, "
        config_details="${config_details}ocredit=${ocredit:-미설정}"
        [[ -z "$conf_used" ]] || config_details+=" (pwquality.conf 값:${conf_used})"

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
        local all_pam_checks=""
        for check_file in "${pam_files[@]}"; do
            if [ -f "$check_file" ]; then
                local file_output=$(command_ran "grep -E pam_pwquality.so|pam_cracklib.so $check_file"; grep -E "pam_pwquality.so|pam_cracklib.so" "$check_file" 2>/dev/null || echo "")
                if [ -n "$file_output" ]; then
                    all_pam_checks="${all_pam_checks}[${check_file}]${newline}${file_output}${newline}${newline}"
                fi
            fi
        done
        if [[ "$pam_unknown" == true ]]; then
            config_details="[PAM 복잡성] 설정 조회 미완료"
            pam_output="복잡성 모듈 적용 여부 조회 미완료"
        elif [ -z "$all_pam_checks" ]; then
            pam_output="검사한 모든 PAM 파일에서 pam_pwquality.so 또는 pam_cracklib.so 미발견"
        else
            pam_output="${all_pam_checks}"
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
        login_defs_output=$(command_ran "grep -E ^[[:space:]]*PASS_(MAX|MIN)_DAYS[[:space:]] $login_defs_file"; grep -E "^[[:space:]]*PASS_(MAX|MIN)_DAYS[[:space:]]" "$login_defs_file" 2>/dev/null) || {
            if (( $? > 1 )); then
                age_unknown=true
                unreadable+=("$login_defs_file")
            fi
        }

        pass_max_days=$(awk '$1 == "PASS_MAX_DAYS" {print $2}' <<< "$login_defs_output")
        pass_min_days=$(awk '$1 == "PASS_MIN_DAYS" {print $2}' <<< "$login_defs_output")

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
        # 원본 ls -l 출력 저장 (파일 존재 여부 확인)
        login_defs_output=$(command_ran "ls -l $login_defs_file"; ls -l "$login_defs_file" 2>/dev/null || echo "파일 없음: ${login_defs_file}")
    fi

    if [[ "$age_unknown" == true ]]; then
        login_defs_output="비밀번호 사용 기간 설정 조회 미완료"
    fi

    local account_age_unknown=true account_age_counts=""
    if [[ -r /etc/passwd && -r /etc/shadow ]] &&
       account_age_counts="$(command_ran "awk /etc/passwd"; awk -F: '
           FNR == NR { shell[$1] = $7; next }
           ($1 in shell) && shell[$1] !~ /(^|\/)(false|nologin)$/ &&
               $2 != "" && $2 !~ /^[!*]/ {
               checked++
               if ($4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ ||
                   $4 < 1 || $5 > 90 || $5 < $4) bad++
           }
           END { printf "%d:%d", checked, bad }
       ' /etc/passwd /etc/shadow 2>/dev/null)" &&
       [[ "$account_age_counts" =~ ^([0-9]+):([0-9]+)$ ]]; then
        account_age_unknown=false
        config_details+=" | [기존 로컬 계정] 확인 ${BASH_REMATCH[1]}개, 기간 기준 미충족 ${BASH_REMATCH[2]}개"
        if [[ "${BASH_REMATCH[2]}" != 0 ]]; then
            age_ok=false
            existing_age_bad=true
        fi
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
        inspection_summary="PAM 행에 없는 복잡성 값을 pwquality.conf 등 실제 적용 설정에서 확인하세요 (${config_details})"
    elif [[ "$account_age_unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기존 로컬 계정의 비밀번호 사용 기간을 조회할 수 없습니다 (${config_details})"
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책 적절하게 설정됨 (${config_details})"
    fi

    # 명령어 실행 결과 결합 (raw output)
    command_result="[PAM Password File: ${active_pam_file:-[none]}]${newline}${pam_output}${newline}${newline}"
    command_result="${command_result}[/etc/login.defs]${newline}${login_defs_output}"

    if (( ${#unreadable[@]} )); then
        command_result+="${newline}설정 조회 불가: ${unreadable[*]}"
    fi
    command_executed="grep -E 'pam_pwquality.so|pam_cracklib.so' /etc/pam.d/common-password /etc/pam.d/passwd; grep -E '^PASS_(MAX|MIN)_DAYS' /etc/login.defs"
    if [[ -n "${conf_used:-}" ]]; then
        command_result+="${newline}[/etc/security/pwquality.conf]${conf_used}"
    fi
    command_executed+="; /etc/security/pwquality.conf의 minlen·credit 값 확인"
    apply_password_remember /etc/pam.d/common-password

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
        "${command_executed}" \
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
