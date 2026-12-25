#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-24
# ============================================================================
# [점검 항목 상세]
# @ID          : U-07
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 하
# @Title       : 불필요한 계정 제거
# @Description : 불필요한 기본 계정 및 장기 미사용 계정(90일 이상) 존재 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-07"
ITEM_NAME="불필요한 계정 제거"
SEVERITY="하"

GUIDELINE_PURPOSE="불필요한 계정이 존재하는지 점검하여 관리되지 않은 계정에 의한 침입에 대비하는지 확인하기 위함"
GUIDELINE_THREAT="로그인이 가능하고 현재 사용하지 않는 불필요한 계정은 사용 중인 계정보다 상대적으로 관리가 취약하여 공격자의 목표가 되어 계정이 탈취될 수 있는 위험이 존재함(퇴직, 전직, 휴직 등의 사유 발생 시 즉시 권한을 회수하는 것을 권고 함)"
GUIDELINE_CRITERIA_GOOD="불필요한 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="시스템에 존재하는 계정 확인 후 불필요한 계정 제거하도록 설정"

diagnose() {
    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    local is_vulnerable=false
    local unused_accounts=""
    
    local checkable_accounts=""
    if [ -f /etc/passwd ]; then
        checkable_accounts=$(awk -F: '$3 >= 1000 && $7 !~ /nologin|false/ {print $1}' /etc/passwd 2>/dev/null || echo "")
    fi
    
    local recent_login_accounts=""
    local inactive_threshold_days=90
    
    if command -v last >/dev/null 2>&1; then
        recent_login_accounts=$(last 2>/dev/null | awk -v days="$inactive_threshold_days" '
            NR>1 && $1 !~ /^(reboot|shutdown|wtmp)$/ {
                # HP-UX last format: user tty date time
                print $1
            }
        ' | sort -u || echo "")
    fi
    
    if [ -n "$checkable_accounts" ]; then
        while IFS= read -r account; do
            [ -z "$account" ] && continue
            if [ -z "$recent_login_accounts" ] || ! echo "$recent_login_accounts" | grep -qw "^${account}$"; then
                unused_accounts="${unused_accounts}${account} "
                is_vulnerable=true
            fi
        done <<< "$checkable_accounts"
    fi
    
    local passwd_check_output=""
    local last_check_output=""
    
    passwd_check_output="점검 대상 계정 (UID>=1000, 로그인 가능):"
    if [ -n "$checkable_accounts" ]; then
        passwd_check_output="${passwd_check_output}${newline}$(echo "$checkable_accounts" | tr '\n' ' ')"
    else
        passwd_check_output="${passwd_check_output}${newline}없음"
    fi
    
    if command -v last >/dev/null 2>&1; then
        last_check_output="로그인 이력이 있는 계정 (last):"
        if [ -n "$recent_login_accounts" ]; then
            last_check_output="${last_check_output}${newline}$(echo "$recent_login_accounts" | tr '\n' ' ')"
        else
            last_check_output="${last_check_output}${newline}없음"
        fi
    else
        last_check_output="last 명령어 없음"
    fi
    
    command_result="[Check 1: /etc/passwd 필터링]${newline}${passwd_check_output}${newline}${newline}[Check 2: last (HP-UX)]${newline}${last_check_output}"
    command_executed="awk -F: '\$3 >= 1000 && \$7 !~ /nologin|false/ {print \$1}' /etc/passwd; last"

    # 로그인 기록만으로는 업무상 필요 여부를 확정할 수 없다.
    diagnosis_result="MANUAL"
    status="수동진단"
    if [ ! -r /etc/passwd ]; then
        inspection_summary="/etc/passwd를 읽을 수 없어 계정 목록을 확인하지 못함"
    elif [ "$is_vulnerable" = true ]; then
        unused_accounts=$(echo "$unused_accounts" | tr -s ' ' | sed 's/^ *//;s/ *$//')
        inspection_summary="최근 로그인 기록이 없는 계정의 업무상 필요 여부 확인 필요: ${unused_accounts}"
    else
        inspection_summary="로컬 계정의 업무상 필요 여부를 확인 필요. 점검 대상 필터(UID 1000 이상) 밖의 계정과 외부 저장소 계정은 확인하지 않음"
    fi

    local policy="${CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS:-}" policy_input counts total excess valid_policy
    if [ -n "$policy" ]; then
        policy_input=/dev/null
        if [[ -f "$policy" && -r "$policy" ]]; then
            policy_input="$policy"
            # awk가 '이름=값' 형태의 경로를 대입문으로 읽지 않게 한다.
            [[ "$policy_input" == /* ]] || policy_input="./$policy_input"
        fi
        if [[ -f /etc/passwd && -r /etc/passwd ]] &&
            counts=$(LC_ALL=C awk -F: '
                FILENAME == ARGV[1] {
                    sub(/\r$/, "")
                    if ($0 == "") next
                    if ($0 ~ /[[:space:]:]/ || ("name:" $0) in approved) policy_invalid=1
                    approved["name:" $0]=1
                    entries++
                    next
                }
                NF != 7 || $1 == "" || $1 ~ /^[+-]/ || $1 ~ /[[:space:]]/ || $3 !~ /^-?[0-9]+$/ || seen[$1]++ {
                    invalid=1
                    next
                }
                {
                    total++
                    if (!(("name:" $1) in approved)) excess++
                }
                END {
                    if (invalid || !total) exit 1
                    print total, excess+0, (entries>0 && !policy_invalid)
                }
            ' "$policy_input" /etc/passwd); then
            read -r total excess valid_policy <<< "$counts"
            command_executed+="; /etc/passwd 전체 계정과 기관 승인 목록 대조"
            if (( valid_policy )); then
                command_result+="${newline}${newline}[승인 목록 대조] 로컬 계정 ${total}개, 승인 목록에 없는 계정 ${excess}개"
                if (( excess )); then
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="기관의 승인 목록에 없는 로컬 계정이 있습니다."
                else
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="모든 로컬 계정이 기관의 승인 목록에 포함되어 있습니다."
                fi
            else
                inspection_summary="승인 목록을 읽을 수 있는지 확인하고 계정명을 중복 없이 한 줄에 하나씩 지정하세요."
            fi
        else
            inspection_summary="로컬 계정 파일을 읽을 수 있는지와 계정 행 형식을 확인하세요."
        fi
    fi

    ciip_account_gate passwd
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

    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
