#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-07
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 하
# @Title       : 불필요한 계정 제거
# @Description : 로컬 계정 승인 목록 및 보존된 로그인 기록 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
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
    
    # 일반 사용자 UID의 시작 값은 서버마다 다르므로 로그인 가능한 계정을 UID와 함께 모두 표시한다.
    local checkable_accounts="" account_state="확인 불가"
    if [ -f /etc/passwd ]; then
        if checkable_accounts=$(command_exec awk -F: 'NF >= 7 && $1 !~ /^([#+-]|$)/ && $7 !~ /nologin|false|\/dev\/null/ {print $1 ":" $3}' /etc/passwd 2>/dev/null); then
            account_state="없음"
        fi
    fi
    
    # AIX last는 GNU -s 상대일자를 지원하지 않는다. 보존된 기록의 한정 범위를 수집한다.
    local recent_login_accounts="" last_output="" last_state=missing last_counts="" last_records=0
    if command -v last >/dev/null 2>&1; then
        if last_output=$(command_exec LC_ALL=C last -X -n 1000 </dev/null 2>/dev/null); then
            last_counts=$(awk '
                NF == 0 || $1 ~ /^(reboot|shutdown|wtmp|date)$/ || $1 ~ /\/wtmp$/ { next }
                $1 == "USER" && $2 ~ /^(TTY|LINE)$/ { next }
                {
                    valid=0
                    # AIX last는 요일 없이 "월 일 시:분"으로 표시한다.
                    for (i=2; i<NF; i++) {
                        if ($i ~ /^(Sun|Mon|Tue|Wed|Thu|Fri|Sat)$/ && $(i+1) ~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/) valid=1
                        if (i+2 <= NF && $i ~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/ && $(i+1) ~ /^[0-9][0-9]?$/ && $(i+2) ~ /^[0-9][0-9]?:[0-9][0-9]$/) valid=1
                    }
                    if (valid && NF >= 5) records++
                    else unknown++
                }
                END { print records+0, unknown+0 }
            ' <<< "$last_output")
            local last_unknown=0
            read -r last_records last_unknown <<< "$last_counts"
            if (( last_unknown > 0 )); then
                last_state=unparsed
            else
                last_state=complete
                recent_login_accounts=$(awk '
                    NF == 0 || $1 ~ /^(reboot|shutdown|wtmp|date)$/ || $1 ~ /\/wtmp$/ { next }
                    $1 == "USER" && $2 ~ /^(TTY|LINE)$/ { next }
                    { print $1 }
                ' <<< "$last_output" | sort -u)
            fi
        else
            last_state=failed
        fi
    fi

    if [[ "$last_state" == complete && -n "$checkable_accounts" ]]; then
        while IFS= read -r account; do
            account="${account%%:*}"
            [ -z "$account" ] && continue
            if ! grep -Fx -- "$account" <<< "$recent_login_accounts" >/dev/null 2>&1; then
                unused_accounts="${unused_accounts}${account} "
                is_vulnerable=true
            fi
        done <<< "$checkable_accounts"
    fi

    local last_check_output=""
    local account uid shown_accounts=""
    while IFS=: read -r account uid; do
        [[ -n "$account" ]] || continue
        ciip_display_name account "$account"
        shown_accounts+="${shown_accounts:+, }${account}(UID ${uid})"
    done <<< "$checkable_accounts"
    command_result="- 점검 대상: 로그인 가능 계정 (${shown_accounts:-$account_state})"
    command_none "/etc/passwd 파일과 last 명령을 찾을 수 없음"
    
    case "$last_state" in
        complete)
            local recent="${recent_login_accounts//$newline/, }"
            last_check_output="로그인 기록 ${last_records}건${newline}- 로그인 계정: ${recent:-없음}"
            ;;
        failed) last_check_output="last 조회 실패; 로그인 기록 건수 미확인" ;;
        unparsed) last_check_output="last 출력 해석 불가; 로그인 기록 건수 미확인" ;;
        *) last_check_output="last 명령어 없음; 로그인 기록 건수 미확인" ;;
    esac
    command_result+="${newline}- last 조회: ${last_check_output}"

    # 로그인 기록만으로는 업무상 필요 여부를 확정할 수 없다.
    diagnosis_result="MANUAL"
    status="수동진단"
    if [ ! -r /etc/passwd ]; then
        inspection_summary="/etc/passwd를 읽을 수 없어 계정 목록을 확인하지 못함"
    elif [[ "$last_state" != complete ]]; then
        inspection_summary="로그인 기록을 확인하지 못했습니다. 로컬 계정의 업무상 필요 여부와 기록 수집 상태를 확인하세요."
    elif [ "$is_vulnerable" = true ]; then
        unused_accounts=$(echo "$unused_accounts" | tr -s ' ' | sed 's/^ *//;s/ *$//')
        inspection_summary="수집 범위에서 로그인 기록이 확인되지 않은 계정의 업무상 필요 여부 확인 필요: ${unused_accounts}"
    else
        inspection_summary="로컬 계정의 업무상 필요 여부를 확인 필요. 로그인 차단 셸을 쓰는 계정과 외부 저장소 계정은 확인하지 않음"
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
            counts=$(command_exec LC_ALL=C awk -F: '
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
                    if (!(("name:" $1) in approved)) missing[++excess]=$1
                }
                END {
                    if (invalid || !total) exit 1
                    print total, excess+0, (entries>0 && !policy_invalid)
                    if (entries && !policy_invalid) for (i=1; i<=excess; i++) print missing[i]
                }
            ' "$policy_input" /etc/passwd); then
            read -r total excess valid_policy <<< "$counts"
            if (( valid_policy )); then
                command_result+="${newline}- 승인 목록 대조: 로컬 계정 ${total}개, 승인 목록에 없는 계정 ${excess}개"
                if (( excess )); then
                    local missing_name shown
                    while IFS= read -r missing_name; do
                        ciip_display_name shown "$missing_name"
                        command_result+="${newline}  - $shown"
                    done <<< "${counts#*$'\n'}"
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="기관의 승인 목록에 없는 로컬 계정이 있습니다."
                else
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="모든 로컬 계정이 기관의 승인 목록에 포함되어 있습니다."
                fi
            else
                command_result+="${newline}- 승인 목록: 읽기 또는 형식 확인 필요"
                inspection_summary="승인 목록을 읽을 수 있는지 확인하고 계정명을 중복 없이 한 줄에 하나씩 지정하세요."
            fi
        else
            command_result+="${newline}- 승인 목록 대조: 로컬 계정 파일 조회 불가"
            inspection_summary="로컬 계정 파일을 읽을 수 있는지와 계정 행 형식을 확인하세요."
        fi
    fi

    ciip_account_gate passwd
    command_result+="${newline}- 확인 범위: 보존된 wtmp 최대 1000행 (보존 기간·전체 로그인 이력 미확인)"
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
