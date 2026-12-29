#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-12
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 세션 종료 시간 설정
# @Description : TMOUT 설정 확인 (/etc/profile, /etc/bash.bashrc, /etc/bashrc, /etc/profile.d/)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-12"
ITEM_NAME="세션 종료 시간 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 고의 또는 실수로 시스템에 계정이 접속된 상태로 방치됨을 차단하기 위함"
GUIDELINE_THREAT="Sessiontimeout 값이 설정되지 않을 경우, 유휴 시간 내 비인가자가 시스템에 접근하여 불필요한 내부 정보를 노출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Session Timeout이 600초(10분)이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="Session Timeout이 600초(10분)이하로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="600초(10분)동안 입력이 없는 경우 접속된 Session을 끊도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="전역 Bash 시작 파일의 TMOUT 설정을 확인할 수 없습니다."
    local command_result="- 전역 Bash TMOUT 설정: 확인 불가 (시작 파일 목록 또는 내용 조회 실패)" counts
    local global_bash_compliant=false
    local files=() file
    local -a unreadable=()
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        unreadable+=(/etc/profile.d)
    fi
    for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh; do
        if [[ -f "$file" && -r "$file" ]]; then
            files+=("$file")
        elif [[ -e "$file" || -L "$file" ]]; then
            unreadable+=("$file")
        fi
    done

    if (( ${#unreadable[@]} )); then
        command_result="- 전역 Bash TMOUT 설정: 확인 불가 (조회하지 못한 경로 ${unreadable[*]})"
        command_none "전역 Bash 시작 파일을 읽을 수 없음 (${unreadable[*]})"
    elif (( ! ${#files[@]} )); then
        command_none "전역 Bash 시작 파일을 찾을 수 없음"
    elif (( ${#files[@]} )) &&
       counts="$(command_exec awk '
            # A literal assignment in a file with other commands may be conditional.
            function finish_file() {
                if (other_commands && (file_compliant || file_out_of_range))
                    complex += file_compliant + file_out_of_range
                else {
                    compliant += file_compliant
                    out_of_range += file_out_of_range
                }
                file_compliant = file_out_of_range = other_commands = 0
            }
            FNR == 1 { finish_file() }
            /^[[:space:]]*(#|$)/ { next }
            /^[[:blank:]]*export[[:blank:]]+TMOUT([[:blank:]]+#.*)?[[:blank:]]*$/ {
                export_seen = 1
                next
            }
            /^[[:blank:]]*((export|readonly)[[:blank:]]+)?TMOUT=[0-9]+([[:blank:]]+#.*)?[[:blank:]]*$/ {
                value=$0
                sub(/^.*TMOUT=/, "", value)
                sub(/[^0-9].*$/, "", value)
                if (value+0 >= 1 && value+0 <= 600) file_compliant++
                else file_out_of_range++
                next
            }
            /^[[:blank:]]*readonly[[:blank:]]+TMOUT([[:blank:]]+#.*)?[[:blank:]]*$/ &&
                (file_compliant || file_out_of_range) { next }
            /(^|[^[:alnum:]_])TMOUT([^[:alnum:]_]|$)/ { complex++ }
            { other_commands = 1 }
            END {
                finish_file()
                if (export_seen && !compliant && !out_of_range && !complex) complex++
                printf "%d:%d:%d", compliant, out_of_range, complex
            }
       ' "${files[@]}" 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local compliant="${BASH_REMATCH[1]}" out_of_range="${BASH_REMATCH[2]}"
        local complex="${BASH_REMATCH[3]}"
        command_result="- 전역 Bash TMOUT 1~600초 지정: ${compliant}건"$'\n'"- 전역 Bash TMOUT 범위 밖 지정: ${out_of_range}건"$'\n'"- 실행 조건 확인이 필요한 TMOUT: ${complex}건"
        if (( complex > 0 || (compliant > 0 && out_of_range > 0) )); then
            inspection_summary="세션별 시작 파일의 실행 순서와 실제 TMOUT 적용값을 확인하세요."
        elif (( compliant > 0 )); then
            global_bash_compliant=true
            # Global literals do not establish effective policy for each user shell.
            # readonly is not a guideline requirement or proof of complete scope.
            inspection_summary="전역 Bash 파일에는 1~600초 설정이 있으나 사용자별 실제 적용 범위와 승인 예외는 확인이 필요합니다."
            command_result+=$'\n'"- 확인하지 못한 범위: 사용자 시작 파일의 재정의·실제 셸 적용값, 외부 계정과 기관 대상 계정·셸, 승인된 모니터링 예외 (담당자 진술만으로 양호를 확정하지 않음)"
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 전역 Bash 시작 파일에 1~600초의 TMOUT 설정이 없습니다."
        fi
    fi

    # 결과 생성
    # csh 계열 로그인 계정은 TMOUT이 아니라 autologout(분)을 사용한다.
    if [ "$global_bash_compliant" = true ]; then
        local csh_users="" csh_file csh_values="" csh_value csh_problem="" csh_unknown=false
        if [ -r /etc/passwd ]; then
            local shell_inventory=""
            if shell_inventory=$(command_exec awk -F: '
                $7 ~ /\/bash$/ { bash_count++; next }
                $7 ~ /\/t?csh$/ { csh_count++; next }
                { other_count++ }
                END { printf "bash %d, csh계열 %d, 그 외 %d(잠금 셸 포함)", bash_count, csh_count, other_count }
            ' /etc/passwd 2>/dev/null); then
                command_result+=$'\n'"- 로컬 계정 셸(참고): ${shell_inventory} (전체 NSS 또는 기관 적용 대상 목록을 확정한 자료가 아님)"
            else
                command_result+=$'\n'"- 로컬 계정 셸(참고): 확인 불가 (/etc/passwd 조회 실패)"
                csh_unknown=true
            fi
            if ! csh_users=$(command_exec awk -F: '$7 ~ /\/t?csh$/ { printf "%s ", $1 }' /etc/passwd 2>/dev/null); then
                command_result+=$'\n- csh 로그인 계정: 확인 불가 (/etc/passwd 조회 실패)'
                [[ -n "$csh_users" ]] || csh_unknown=true
            fi
        else
            csh_unknown=true
        fi
        if [ -n "$csh_users" ]; then
            for csh_file in /etc/csh.cshrc /etc/csh.login /etc/profile.d/*.csh; do
                [ -e "$csh_file" ] || continue
                if ! csh_value=$(command_exec awk '
                    { sub(/#.*/, "") }
                    /(^|[;)[:space:]])unset[[:space:]]+autologout/ { print "0"; next }
                    /(^|[;)[:space:]])set[[:space:]]+autologout([[:space:]]*=|[[:space:]]|$)/ {
                        sub(/.*set[[:space:]]+autologout[[:space:]]*=?[[:space:]]*[(]?[[:space:]]*/, "")
                        sub(/[[:space:]);].*/, "")
                        print ($0 == "" ? "unknown" : $0)
                    }
                ' "$csh_file" 2>/dev/null); then
                    csh_unknown=true
                    continue
                fi
                csh_values="${csh_values} ${csh_value}"
            done
            for csh_value in $csh_values; do
                if [[ ! "$csh_value" =~ ^[0-9]+$ ]]; then
                    csh_unknown=true
                elif (( 10#$csh_value < 1 || 10#$csh_value > 10 )); then
                    csh_problem="autologout ${csh_value}"
                fi
            done
            [ -n "${csh_values// /}" ] || csh_problem="autologout 미설정"
            if [[ "$csh_unknown" == true ]]; then
                csh_values="확인 불가 (설정 조회 또는 해석 실패)"
            elif [[ -z "${csh_values// /}" ]]; then
                csh_values="설정 없음"
            else
                csh_values="${csh_values# }"
            fi
            command_result+=$'\n'"- csh 로그인 계정: ${csh_users% }"$'\n'"- autologout: ${csh_values:-설정 없음}"
        fi
        if [ "$csh_unknown" = true ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="csh 사용 계정 또는 autologout 설정을 확인하지 못함"
        elif [ -n "$csh_problem" ]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="csh 로그인 계정(${csh_users% })의 자동 종료 설정이 기준(10분 이하)에 맞지 않음: ${csh_problem}"
        fi

    fi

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
