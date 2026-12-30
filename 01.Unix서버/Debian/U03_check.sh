#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 계정 잠금 임계값 설정
# @Description : pam_faillock.so 또는 faillock 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-03"
ITEM_NAME="계정 잠금 임계값 설정"
SEVERITY="상"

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
# PAM 행마다 임계값이 다르면 숫자를 이어 붙이지 않고 쉼표로 구분한다.
collapse_repeated_deny() {
    awk '{
        gsub(/^[[:space:]]+|[[:space:]]+$/, "")
        if (NR == 1) first=$0
        if ("v" $0 != "v" first) mixed=1
        all=all (NR > 1 ? "," : "") $0
    }
    END { print mixed ? all : first }'
}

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
    echo "===================================================================" >&2
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}" >&2
    echo "심각도: ${SEVERITY}" >&2
    echo "===================================================================" >&2
    echo "" >&2

    diagnosis_result="unknown"
    status="미진단"
    inspection_summary=""
    command_result=""

    # 진단 로직 구현
    # pam_faillock.so 또는 faillock 설정 확인

    local is_secure=false
    local config_details=""

    # 1) /etc/pam.d/common-auth 또는 /etc/pam.d/system-auth 확인
    local pam_auth_files=(
        "/etc/pam.d/common-auth"
        "/etc/pam.d/common-account"
        "/etc/pam.d/system-auth"
        "/etc/pam.d/password-auth"
        "/etc/pam.d/login"
    )

    local -a unreadable=()
    local pam_content
    local matched_pam_file=""
    local pam_module_name=""
    local raw_pam_output=""
    local deny_val=""
    local newline=$'\n'
    local faillock_seen=false auth_row

    for pam_file in "${pam_auth_files[@]}"; do
        if [[ ! -x /etc || ( ( -e /etc/pam.d || -L /etc/pam.d ) && ! -x /etc/pam.d ) ||
              ( -L "$pam_file" && ! -f "$pam_file" ) || ( -e "$pam_file" && ! -f "$pam_file" ) ]]; then
            unreadable+=("$pam_file")
            continue
        fi
        if [ -f "$pam_file" ]; then
            if ! pam_content=$(pam_rows "$pam_file"); then
                unreadable+=("$pam_file")
                continue
            fi
            local auth_pattern='^[[:space:]]*-?auth[[:space:]]'
            local module_pattern='[[:space:]]([^[:space:]]*/)?pam_(faillock|tally2|tally)[.]so([[:space:]]|$)'
            while IFS= read -r auth_row; do
                if [[ "$auth_row" =~ $auth_pattern && "$auth_row" =~ $module_pattern && "$auth_row" == *pam_faillock.so* ]]; then
                    faillock_seen=true
                fi
            done <<< "$pam_content"
            raw_pam_output="$(printf '%s\n' "$pam_content" |
                grep -E "$auth_pattern" | grep -E "$module_pattern" |
                grep -E 'pam_tally2?[.]so([[:space:]]|$)|pam_faillock[.]so[[:space:]].*[[:space:]]authfail([[:space:]]|$)|pam_faillock[.]so[[:space:]]+authfail([[:space:]]|$)' || true)"
            if [[ -n "$raw_pam_output" ]]; then
                matched_pam_file="$pam_file"

                # Determine which module
                if echo "$raw_pam_output" | grep -q "pam_faillock.so"; then
                    pam_module_name="pam_faillock.so"
                elif echo "$raw_pam_output" | grep -q "pam_tally2.so"; then
                    pam_module_name="pam_tally2.so"
                elif echo "$raw_pam_output" | grep -q "pam_tally.so"; then
                    pam_module_name="pam_tally.so"
                fi

                # Extract deny value
                deny_val=$(echo "$raw_pam_output" | grep -oE '(^|[[:space:]])deny=[0-9]+([[:space:]]|$)' | cut -d= -f2 | collapse_repeated_deny || echo "")

                if [ -n "$deny_val" ]; then
                    if [[ "$deny_val" == *,* ]]; then
                        config_details="${pam_module_name} deny=${deny_val} (행마다 값이 다름)"
                    elif [ "$deny_val" -ge 1 ] && [ "$deny_val" -le 10 ]; then
                        is_secure=true
                        config_details="${pam_module_name} deny=${deny_val}"
                    else
                        config_details="${pam_module_name} deny=${deny_val} (허용 범위 1~10회 이탈)"
                    fi
                else
                    config_details="${pam_module_name} deny 설정 없음"
                fi
                break
            fi
        fi
    done || true

    # 2) faillock.conf 확인 (Debian/Ubuntu)
    local conf_output="" conf_deny="" lock_state="" lock_rows="" default_deny=false
    if [[ "$pam_module_name" == pam_faillock.so ]] &&
       { [[ -d /etc/security && ! -x /etc/security ]] ||
         { [[ -L /etc/security/faillock.conf || -e /etc/security/faillock.conf ]] &&
           [[ ! -f /etc/security/faillock.conf || ! -r /etc/security/faillock.conf ]]; }; }; then
        # PAM 행에 deny가 있으면 그 값으로 판정하고, 값이 없는 행만 확인 불가로 둔다.
        conf_deny="확인 불가"
        [[ -n "$deny_val" ]] || unreadable+=("/etc/security/faillock.conf")
    elif [ "$pam_module_name" == "pam_faillock.so" ] && [ -f "/etc/security/faillock.conf" ]; then
        conf_output=$(command_exec grep -E "^[[:space:]]*deny([[:space:]=]|$)" /etc/security/faillock.conf 2>/dev/null) || {
            if (( $? > 1 )); then unreadable+=("/etc/security/faillock.conf"); fi
        }
        # pam_faillock은 마지막 deny 값을 적용하며 =는 생략할 수 있다.
        conf_deny=$(awk '{ sub(/#.*/, ""); gsub(/[[:space:]]+/, " "); sub(/=/, " ") } $1 == "deny" { v = (NF == 2 && $2 ~ /^[0-9]+$/ ? $2 : "해석 불가") } END { print v }' <<< "$conf_output")
        if [ -z "$deny_val" ]; then
            if [[ "$conf_deny" =~ ^[0-9]+$ ]]; then
                if [ "$conf_deny" -ge 1 ] && [ "$conf_deny" -le 10 ]; then
                    is_secure=true
                    config_details="${config_details:-pam_faillock.so} (conf: deny=${conf_deny})"
                else
                    config_details="${config_details:-pam_faillock.so} (conf: deny=${conf_deny}, 허용 범위 1~10회 이탈)"
                fi
            fi
        fi
    fi

    if [[ "$pam_module_name" == pam_faillock.so ]]; then
        lock_rows=$(faillock_rows "$conf_deny" <<< "$pam_content")
        lock_state="${lock_rows%%$newline*}" lock_rows="${lock_rows#*$newline}"
        # PAM 행과 faillock.conf에 deny가 모두 없으면 모듈 기본값 3으로 잠근다.
        if [[ -z "$deny_val$conf_deny$conf_output" && "$lock_state" != unknown ]]; then
            is_secure=true default_deny=true
            config_details="${pam_module_name} deny 설정 없음, 모듈 기본값 3 적용"
            [[ "$pam_content" != *deny=* ]] || config_details="${pam_module_name} 행별 deny: ${lock_rows}"
        fi
    fi

    # --- 현황 ---
    if [ -n "$matched_pam_file" ]; then
        command_result="- 계정 잠금 모듈: ${pam_module_name}${newline}- PAM 설정(${matched_pam_file}): ${raw_pam_output//$newline/ / }${newline}- PAM 인자 deny: ${deny_val:-설정 없음}"
    else
        local temp_output="" matched
        for pam_file in "${pam_auth_files[@]}"; do
            if [ -f "$pam_file" ]; then
                local grep_result=$(command_exec grep -E "pam_faillock.so|pam_tally2?.so" "$pam_file" 2>/dev/null || echo "")
                if [ -n "$grep_result" ]; then
                    while IFS= read -r matched; do
                        temp_output+="${newline}- 잠금 모듈 언급(${pam_file}): ${matched}"
                    done <<< "$grep_result"
                fi
            fi
        done
        command_result="- 계정 잠금 모듈: 적용된 auth 행 없음${temp_output}"
        if [[ "$faillock_seen" == true ]]; then
            config_details="pam_faillock authfail 행 없음"
            command_result="- 계정 잠금 모듈: $config_details$temp_output"
        fi
    fi

    if [ -n "$conf_output" ]; then
        command_result+="${newline}- /etc/security/faillock.conf: ${conf_output//$newline/ / }"
    fi

    if [[ "$default_deny" == true ]] && (( ! ${#unreadable[@]} )); then
        if [[ -f /etc/security/faillock.conf ]]; then
            command_result+="${newline}- /etc/security/faillock.conf deny: 설정 없음"
        else
            command_result+="${newline}- /etc/security/faillock.conf: 파일 없음"
        fi
        command_result+=" (deny가 없는 PAM 행은 모듈 기본값 3 적용)"
    fi

    case "$lock_state" in
        missing) command_result+="${newline}- pam_faillock preauth·authsucc 행: 없음" ;;
        order) command_result+="${newline}- pam_faillock 행 순서: 앞의 pam_unix·pam_deny에서 인증이 끝나 실행되지 않는 행이 있을 수 있음" ;;
        differ|unknown) command_result+="${newline}- pam_faillock 행별 deny: ${lock_rows}" ;;
    esac

    # 최종 판정
    if (( ${#unreadable[@]} )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        [[ -n "$matched_pam_file" ]] || command_result="- 계정 잠금 모듈: 확인 불가"
        command_result+="${newline}- 조회하지 못한 설정: ${unreadable[*]}"
        inspection_summary="계정 잠금 정책이 적용되는 PAM 설정 및 임계값 파일의 조회 권한을 확인하세요."
    elif [ "$is_secure" = true ] && [[ "$matched_pam_file" != */common-auth && -f /etc/pam.d/common-auth ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="잠금 설정이 ${matched_pam_file}에 있고 common-auth에는 없습니다. 다른 로그인 경로의 잠금 적용을 확인하세요."
    elif [[ "$is_secure" == true && "$lock_state" == missing ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="pam_faillock authfail 행은 있으나 계정을 잠그는 preauth·authsucc 행이 없습니다. 실제 잠금 적용을 확인하세요."
    elif [[ "$is_secure" == true && "$lock_state" == order ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="pam_faillock 행이 pam_unix·pam_deny 뒤에 있어 실행되지 않을 수 있습니다. 실제 잠금 적용을 확인하세요."
    elif [[ "$is_secure" == true && "$lock_state" == differ ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="pam_faillock 행마다 적용되는 deny가 달라 계정이 잠기지 않을 수 있습니다. 행별 값을 확인하세요."
    elif [[ "$lock_state" == unknown && ( "$is_secure" == true || -z "$deny_val" ) ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="pam_faillock에 적용되는 deny 값을 해석할 수 없습니다. PAM 행과 설정 파일을 확인하세요."
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="계정 잠금 임계값 적절히 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="계정 잠금 임계값 미설치 또는 부적절 (${config_details:-모듈 설정 없음})"
    fi

    echo "" >&2
  #  echo "진단 결과: ${status}" >&2
  # echo "판정: ${diagnosis_result}" >&2
  # echo "설명: ${inspection_summary}" >&2
    echo "" >&2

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
