#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : U-45
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 메일 서비스 버전 점검
# @Description : 사용 중인 Sendmail 등 메일 서비스 프로그램의 최신 버전 사용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-45"; ITEM_NAME="메일 서비스 버전 점검"; SEVERITY="(상)"

GUIDELINE_PURPOSE="메일 서비스 사용 목적 검토 및 취약점이 없는 버전의 사용 유무 점검으로 최적화된 메일 서비스의 운영하기 위함"
GUIDELINE_THREAT="취약점이 발견된 메일 버전의 경우 버퍼 오버 플로우(Buffer Overflow) 공격에 의한 시스템 권한 획득 및 주요 정보 노출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="메일 서비스 버전이 최신 버전인 경우"
GUIDELINE_CRITERIA_BAD="메일 서비스 버전이 최신 버전이 아닌 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 패치 관리 정책을 수립하여 주기적으로 패치 적용 설정"

diagnose() {
    local status="미진단"
    diagnosis_result="unknown"
    local inspection_summary=""
    local command_result=""
    local newline=$'\n'

    # 메일 서비스 버전 확인
    local mail_installed=false
    local mail_info=""
    local mail_version=""

    # Raw command outputs
    local sendmail_cmd_output=""
    local postconf_cmd_output=""
    local exim_cmd_output=""

    # 1) Sendmail 확인
    local missing_tools=""
    if command -v sendmail &>/dev/null; then
        mail_installed=true
        mail_version="확인 불가 (버전 응답 없음)"
        sendmail_cmd_output=$(command_exec sendmail -d0.4 -bv </dev/null 2>/dev/null) ||
            mail_version="확인 불가 (sendmail 조회 실패)"
        # 수신자 없이 실행하면 버전을 출력한 뒤에도 실패로 종료할 수 있다.
        if [[ "$sendmail_cmd_output" =~ (^|$'\n')Version[[:blank:]]+([0-9][^[:space:]]*) ]]; then
            mail_version="Version ${BASH_REMATCH[2]}"
        fi
        mail_info+="- sendmail 명령 응답: ${mail_version}${newline}"
    else
        missing_tools+="${newline}- sendmail: 명령 없음"
    fi

    # 2) Postfix 확인
    if command -v postconf &>/dev/null; then
        mail_installed=true
        mail_version="확인 불가 (버전 응답 없음)"
        postconf_cmd_output=$(command_exec postconf mail_version 2>/dev/null) ||
            mail_version="확인 불가 (postconf 조회 실패)"
        if [[ "$postconf_cmd_output" =~ (^|$'\n')mail_version[[:blank:]]*=[[:blank:]]*([0-9][^[:space:]]*) ]]; then
            mail_version="${BASH_REMATCH[2]}"
        fi
        mail_info+="- postconf 명령 응답: ${mail_version}${newline}"
    else
        missing_tools+="${newline}- postconf: 명령 없음"
    fi

    # 3) Exim 확인
    if command -v exim &>/dev/null; then
        mail_installed=true
        mail_version="확인 불가 (버전 응답 없음)"
        exim_cmd_output=$(command_exec exim --version 2>/dev/null) ||
            mail_version="확인 불가 (exim 조회 실패)"
        if [[ "$exim_cmd_output" =~ (^|$'\n')(Exim[[:blank:]]+version[[:blank:]]+[0-9][^$'\n']*) ]]; then
            mail_version="${BASH_REMATCH[2]}"
        fi
        mail_info+="- exim 명령 응답: ${mail_version}${newline}"
    else
        missing_tools+="${newline}- exim: 명령 없음"
    fi

    # 4) 서비스 실행 확인
    if command_exec systemctl is-active --quiet sendmail 2>/dev/null; then
        mail_installed=true
        mail_info+="- Sendmail 서비스: 실행 중${newline}"
    fi

    if command_exec systemctl is-active --quiet postfix 2>/dev/null; then
        mail_installed=true
        mail_info+="- Postfix 서비스: 실행 중${newline}"
    fi

    if command_exec systemctl is-active --quiet exim 2>/dev/null; then
        mail_installed=true
        mail_info+="- Exim 서비스: 실행 중${newline}"
    fi

    # 최종 판정
    if [ "$mail_installed" = false ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기본 명령과 서비스 조회에서 메일 서버를 확인하지 못했습니다. 실제 사용 여부를 확인하세요."
        command_result="- 메일 명령 및 서비스: 기본 조회에서 확인되지 않음"
        local service
        for service in sendmail postfix exim; do
            if command_exec systemctl is-active --quiet "$service" 2>/dev/null; then
                command_result+="${newline}- $service 서비스 재조회: 실행 중"
            elif [[ $? == 3 ]]; then
                command_result+="${newline}- $service 서비스 재조회: 실행 중 아님"
            else
                command_result+="${newline}- $service 서비스 재조회: 실행 여부 미확인"
            fi
        done
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="메일 서비스 설치됨 - 버전 확인 필요: 최신 보안 패치 적용 여부 수동 확인 권장"
        command_result="${mail_info%$'\n'}"
    fi

    command_result+="$missing_tools"
    local package version missing=0
    local -a products=(postfix sendmail exim) installed=() matched=(0 0 0)
    local index
    local approved="${CIIP_REDHAT_APPROVED_MTA_VERSIONS:-}"
    local approval_available=false
    if [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       command_exec awk '
           /^$/ { next }
           /^(postfix|sendmail|exim)=[0-9]+:[0-9A-Za-z.+~_-]+$/ { valid++; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"; then
        approval_available=true
    fi
    for index in 0 1 2; do
        package="${products[index]}"
        if version="$(command_exec rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' -- "$package" 2>/dev/null)" &&
           [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]]; then
            installed[index]=1
            command_result+="${newline}- ${package} RPM 버전: ${version}"
            if [[ "$approval_available" == true ]] && ! command_exec grep -Fxq -- "$package=$version" "$approved"; then
                missing=$((missing + 1))
            fi
        fi
    done

    if (( ${#installed[@]} > 0 )); then
        local proc_dir executable proc_error=false
        [[ -r /proc && -x /proc && -L /proc/1/exe ]] || proc_error=true
        for proc_dir in /proc/[0-9]*; do
            executable="$(command_exec readlink "$proc_dir/exe" 2>/dev/null)" || {
                [[ ! -L "$proc_dir/exe" ]] || proc_error=true
                continue
            }
            case "$executable" in
                /usr/libexec/postfix/master) index=0 ;;
                /usr/sbin/sendmail.sendmail) index=1 ;;
                /usr/sbin/exim) index=2 ;;
                *) continue ;;
            esac
            package="${products[index]}"
            if [[ "${installed[index]:-}" == 1 && "$proc_dir/exe" -ef "$executable" &&
               "$(command_exec rpm -qf --qf '%{NAME}' -- "$executable" 2>/dev/null)" == "$package" ]]; then
                matched[index]=$((matched[index] + 1))
            fi
        done
        for index in 0 1 2; do
            package="${products[index]}"
            [[ "${installed[index]:-}" == 1 ]] || continue
            if [[ "$proc_error" == true ]]; then
                command_result+="${newline}- ${package} RPM 실행 파일과 일치하는 프로세스: 확인 불가 (/proc 실행 파일 조회 실패)"
            else
                command_result+="${newline}- ${package} RPM 실행 파일과 일치하는 프로세스: ${matched[index]}개"
            fi
        done
    fi

    if [[ "$approval_available" == true ]]; then
        command_result+="${newline}- 승인 목록: 사용 ($approved), 불일치 ${missing}개"
    else
        command_result+="${newline}- 승인 목록: 사용하지 않음 (미지정 또는 유효한 목록 확인 불가)"
    fi
    if (( missing > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기관 승인 목록과 일치하지 않는 메일 서버 버전이 있습니다. 승인 목록 갱신 여부, 실제 사용 여부, 최신 보안 패치 적용을 확인하세요."
    elif [[ "$mail_installed" == true ]] && (( ${#installed[@]} == 0 )); then
        inspection_summary="메일 관련 명령 또는 실행 중인 서비스만 확인했습니다. postfix·sendmail·exim RPM은 확인되지 않아 설치된 제품과 버전을 알 수 없습니다. 실제 사용 제품과 패치 적용 여부를 확인하세요."
    fi

    local service_state service_evidence
    read_linux_service_state smtp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state SMTP
    else
        command_result+=$'\n'"$service_evidence"
    fi

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect '실행 중인 메일 데몬의 실행 파일·패키지 버전과 승인된 패치 목록을 대조하세요.' \
            /proc /usr/sbin/sendmail /usr/libexec/postfix/master /usr/sbin/exim
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
