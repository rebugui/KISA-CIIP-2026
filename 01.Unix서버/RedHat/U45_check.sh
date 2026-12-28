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
    local command_executed=""
    local newline=$'\n'

    # 메일 서비스 버전 확인
    local mail_installed=false
    local mail_info=""
    local mail_version=""

    # Raw command outputs
    local sendmail_cmd_output=""
    local postconf_cmd_output=""
    local exim_cmd_output=""
    local sendmail_svc_output=""
    local postfix_svc_output=""
    local exim_svc_output=""

    # 1) Sendmail 확인
    if command -v sendmail &>/dev/null; then
        mail_installed=true
        sendmail_cmd_output=$(command_ran "sendmail -d0.4 -bv"; sendmail -d0.4 -bv < /dev/null 2>&1 || echo "Command failed")
        mail_version=$(echo "$sendmail_cmd_output" | grep "Version" | head -1 || echo "제품·버전 확인 안 됨")
        mail_info="${mail_info}sendmail 명령 응답: ${mail_version}${newline}"
    else
        sendmail_cmd_output="sendmail 명령어 없음"
    fi

    # 2) Postfix 확인
    if command -v postconf &>/dev/null; then
        mail_installed=true
        postconf_cmd_output=$(command_ran "postconf mail_version"; postconf mail_version 2>/dev/null || echo "Command failed")
        mail_version=$(echo "$postconf_cmd_output" | grep "mail_version" | awk '{print $3}' || echo "제품·버전 확인 안 됨")
        mail_info="${mail_info}postconf 명령 응답: ${mail_version}${newline}"
    else
        postconf_cmd_output="postconf 명령어 없음"
    fi

    # 3) Exim 확인
    if command -v exim &>/dev/null; then
        mail_installed=true
        exim_cmd_output=$(command_ran "exim --version"; exim --version 2>&1 || echo "Command failed")
        mail_version=$(echo "$exim_cmd_output" | head -1 || echo "제품·버전 확인 안 됨")
        mail_info="${mail_info}exim 명령 응답: ${mail_version}${newline}"
    else
        exim_cmd_output="exim 명령어 없음"
    fi

    # 4) 서비스 실행 확인
    command_ran "systemctl is-active sendmail"
    if systemctl is-active --quiet sendmail 2>/dev/null; then
        mail_installed=true
        sendmail_svc_output="active"
        mail_info="${mail_info}Sendmail 서비스 실행 중${newline}"
    else
        sendmail_svc_output="inactive or not installed"
    fi

    command_ran "systemctl is-active postfix"
    if systemctl is-active --quiet postfix 2>/dev/null; then
        mail_installed=true
        postfix_svc_output="active"
        mail_info="${mail_info}Postfix 서비스 실행 중${newline}"
    else
        postfix_svc_output="inactive or not installed"
    fi

    command_ran "systemctl is-active exim"
    if systemctl is-active --quiet exim 2>/dev/null; then
        mail_installed=true
        exim_svc_output="active"
        mail_info="${mail_info}Exim 서비스 실행 중${newline}"
    else
        exim_svc_output="inactive or not installed"
    fi

    # 최종 판정
    if [ "$mail_installed" = false ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기본 명령과 서비스 조회에서 메일 서버를 확인하지 못했습니다. 실제 사용 여부를 확인하세요."
        local cmd_check=$(command -v sendmail postconf exim 2>&1 || echo "No mail commands found")
        local svc_check=$(command_ran "systemctl is-active --quiet sendmail"; systemctl is-active --quiet sendmail 2>/dev/null && echo "Sendmail: active" || echo "Sendmail: inactive"; systemctl is-active --quiet postfix 2>/dev/null && echo "Postfix: active" || echo "Postfix: inactive"; systemctl is-active --quiet exim 2>/dev/null && echo "Exim: active" || echo "Exim: inactive")
        command_result="[Command: command -v sendmail postconf exim]${newline}${cmd_check}${newline}${newline}[Command: systemctl is-active mail services]${newline}${svc_check}"
        command_executed="sendmail·postconf·exim 명령 존재 확인 (없어서 버전은 조회하지 않음); sendmail·postfix·exim 서비스 활성 상태 조회"
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="메일 서비스 설치됨 - 버전 확인 필요: 최신 보안 패치 적용 여부 수동 확인 권장"
        command_result="${mail_info}${newline}${newline}[Sendmail Command Output]${newline}${sendmail_cmd_output}${newline}${newline}[Postfix Command Output]${newline}${postconf_cmd_output}${newline}${newline}[Exim Command Output]${newline}${exim_cmd_output}${newline}${newline}[Service Status]${newline}Sendmail: ${sendmail_svc_output}${newline}Postfix: ${postfix_svc_output}${newline}Exim: ${exim_svc_output}"
        command_executed="sendmail·postconf·exim 명령 존재 확인 후 있는 명령만 버전 조회; sendmail·postfix·exim 서비스 활성 상태 조회"
    fi

    local package version missing=0
    local -A installed=() matched=([postfix]=0 [sendmail]=0 [exim]=0)
    local approved="${CIIP_REDHAT_APPROVED_MTA_VERSIONS:-}"
    local approval_available=false
    if [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       command_ran "awk (승인 버전 목록) $approved" && awk '
           /^$/ { next }
           /^(postfix|sendmail|exim)=[0-9]+:[0-9A-Za-z.+~_-]+$/ { valid++; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"; then
        approval_available=true
    fi
    for package in postfix sendmail exim; do
        if version="$(command_ran "rpm -q --qf %{EPOCHNUM}:%{VERSION}-%{RELEASE} -- $package"; rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' -- "$package" 2>/dev/null)" &&
           [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]]; then
            installed["$package"]=1
            command_result+="${newline}${package}=${version}"
            if [[ "$approval_available" == true ]] && ! grep -Fxq -- "$package=$version" "$approved"; then
                missing=$((missing + 1))
            fi
        fi
    done
    command_executed+="; rpm -q postfix/sendmail/exim"

    if (( ${#installed[@]} > 0 )); then
        local proc_dir executable
        command_ran "/proc/[0-9]* 읽기"
        for proc_dir in /proc/[0-9]*; do
            executable="$(readlink "$proc_dir/exe" 2>/dev/null)" || continue
            case "$executable" in
                /usr/libexec/postfix/master) package=postfix ;;
                /usr/sbin/sendmail.sendmail) package=sendmail ;;
                /usr/sbin/exim) package=exim ;;
                *) continue ;;
            esac
            if [[ "${installed[$package]:-}" == 1 && "$proc_dir/exe" -ef "$executable" &&
                  "$(command_ran "rpm -qf --qf %{NAME} -- $executable"; rpm -qf --qf '%{NAME}' -- "$executable" 2>/dev/null)" == "$package" ]]; then
                matched["$package"]=$((matched[$package] + 1))
            fi
        done
        for package in postfix sendmail exim; do
            [[ "${installed[$package]:-}" == 1 ]] || continue
            command_result+="${newline}${package} RPM 실행 파일과 일치하는 프로세스 ${matched[$package]}개"
        done
        command_executed+="; /proc 실행 파일 및 메일 서버 RPM 소유권 확인"
    fi

    command_result+="${newline}승인 목록 사용 ${approval_available}, 불일치 ${missing}개"
    if (( missing > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기관 승인 목록과 일치하지 않는 메일 서버 버전이 있습니다. 승인 목록 갱신 여부, 실제 사용 여부, 최신 보안 패치 적용을 확인하세요."
    elif [[ "$mail_installed" == true ]] && (( ${#installed[@]} == 0 )); then
        inspection_summary="메일 관련 명령 또는 실행 중인 서비스만 확인했습니다. postfix·sendmail·exim RPM은 확인되지 않아 설치된 제품과 버전을 알 수 없습니다. 실제 사용 제품과 패치 적용 여부를 확인하세요."
    fi

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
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
