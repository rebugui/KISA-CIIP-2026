#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-12
# @Category    : Unix Server
# @Platform    : RedHat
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
source "${SCRIPT_DIR}/lib/linux_session_timeout.sh" || exit 1
source "${SCRIPT_DIR}/lib/account_sources.sh" || exit 1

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
    local command_result="- TMOUT: 확인 불가 (전역 Bash 시작 파일 조회 실패)" tmout_final=""
    local compliant=0 out_of_range=0 complex=0 ok_list="" out_list="" review_list="" unsure_list=""
    local global_bash_compliant=false
    local files=() file
    local -a unreadable=()
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        unreadable+=(/etc/profile.d)
    fi
    for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/profile.d/sh.local; do
        if [[ -f "$file" && -r "$file" ]]; then
            files+=("$file")
        elif [[ -e "$file" || -L "$file" ]]; then
            unreadable+=("$file")
        fi
    done

    if (( ${#unreadable[@]} )); then
        command_result="- 전역 Bash 시작 파일: 확인 불가 (${unreadable[*]})"
        command_none "일부 전역 Bash 시작 파일 또는 디렉터리에 접근할 수 없음"
    elif (( ! ${#files[@]} )); then
        command_result="- 전역 Bash 시작 파일: 파일 없음"
        command_none "기본 경로에 검사할 전역 Bash 시작 파일이 없음"
    elif linux_tmout_counts "${files[@]}"; then
        command_result="- 초기 분류: TMOUT 1~600초: ${compliant}건$ok_list"
        command_result+=$'\n'"- 초기 분류: 범위 밖: ${out_of_range}건$out_list"
        command_result+=$'\n'"- 초기 분류: 다른 명령과 함께 있거나 해석이 필요한 TMOUT: ${complex}건$review_list"
        [[ -z "$unsure_list" ]] || command_result+=$'\n'"- 적용을 확인하지 못한 TMOUT$unsure_list"
        if [[ -n "$tmout_final" ]]; then
            command_result="- 전역 파일 최종 TMOUT: ${tmout_final}초 (독립 대입 확인, 기준 1~600초)"$'\n'"$command_result"
            inspection_summary="세션 종료 설정의 사용자별 적용 범위를 확인하세요."
        elif [[ -n "$unsure_list" ]] || (( complex > 0 || (compliant > 0 && out_of_range > 0) )); then
            inspection_summary="세션별 시작 파일의 실행 순서와 실제 TMOUT 적용값을 확인하세요."
        elif (( compliant > 0 )); then
            inspection_summary="전역 Bash 파일에는 1~600초 설정이 있으나 사용자별 실제 적용 범위와 승인 예외는 확인이 필요합니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 전역 Bash 시작 파일에 1~600초의 TMOUT 설정이 없습니다."
        fi
        if (( compliant > 0 && complex == 0 && out_of_range == 0 )); then global_bash_compliant=true; fi
    fi

    # 결과 생성
    # csh 계열 로그인 계정은 TMOUT이 아니라 autologout(분)을 사용한다.
    if [[ -n "$tmout_final" ]] && (( tmout_final == 0 || tmout_final > 600 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="전역 TMOUT이 ${tmout_final}초로 1~600초 범위를 벗어납니다."
    elif [[ "$global_bash_compliant" == true || -n "$tmout_final" ]]; then
        local csh_users="" csh_problem="" csh_unknown=false
        if [ -r /etc/passwd ]; then
            local shell_inventory=""
            command_read_files /etc/passwd
            if shell_inventory=$(command_exec awk -F: '
                $7 ~ /\/bash$/ { bash_count++; next }
                $7 ~ /\/t?csh$/ { csh_count++; next }
                { other_count++ }
                END { printf "bash %d, csh계열 %d, 그 외 %d(잠금 셸 포함)", bash_count, csh_count, other_count }
            ' /etc/passwd 2>/dev/null); then
                command_result+=$'\n'"- 로컬 passwd 셸(참고): ${shell_inventory} (전체 NSS 목록 미확인)"
            else
                command_result+=$'\n- 로컬 passwd 셸(참고): 확인 불가 (조회 실패)'
                csh_unknown=true
            fi
            if ! csh_users=$(command_exec awk -F: '$7 ~ /\/t?csh$/ { printf "%s ", $1 }' /etc/passwd 2>/dev/null); then
                command_result+=$'\n- csh 계정: 확인 불가 (/etc/passwd 조회 실패)'
                tmout_final=""
                [[ -n "$csh_users" ]] || csh_unknown=true
            fi
        else
            csh_unknown=true
        fi
        if [ -n "$csh_users" ]; then
            command_result+=$'\n'"- csh 계정: ${csh_users% }"
            linux_autologout /etc/csh.cshrc /etc/csh.login /etc/profile.d/*.csh /etc/profile.d/csh.local
        fi
        if [ "$csh_unknown" = true ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="csh 사용 계정 또는 autologout 설정을 확인하지 못함"
        elif [[ -n "$csh_problem" && "$global_bash_compliant" == true ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="csh 로그인 계정(${csh_users% })의 자동 종료 설정이 기준(10분 이하)에 맞지 않음: ${csh_problem}"
        elif [[ -z "$csh_problem" && -n "$tmout_final" ]]; then
            linux_tmout_verdict /etc/passwd
        fi
        command_result+=$'\n- 기관의 승인 예외와 실제 세션 적용값은 별도 확인'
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
