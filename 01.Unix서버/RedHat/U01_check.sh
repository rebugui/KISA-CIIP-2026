#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-04-20
# ============================================================================
# [점검 항목 상세]
# @ID          : U-01
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : root 계정 원격 접속 제한
# @Description : 원격 터미널을 이용한 root 계정의 직접 접속 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

ITEM_ID="U-01"
ITEM_NAME="root 계정 원격 접속 제한"
SEVERITY="(상)"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 계정 탈취로 인한 시스템 장악을 방지하기 위해 외부 비인가자의 root 계정 접근 시도를 원천적으로 차단하기 위함"
GUIDELINE_THREAT="root 계정은 운영 체제의 모든 기능을 설정 및 변경이 가능하여(프로세스, 커널 변경 등) root 계정을 탈취하여 외부에서 원격을 이용한 시스템 장악 및 각종 공격으로(무차별 대입 공격, 사전 대입 공격 등) 인한 root 계정 사용 불가 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="원격 터미널 서비스를 사용하지 않거나, 사용 시 root 직접 접속을 차단한 경우"
GUIDELINE_CRITERIA_BAD="원격 터미널 서비스 사용 시 root 직접 접속을 허용한 경우"
GUIDELINE_REMEDIATION="원격 접속 시 root 계정으로 접속할 수 없도록 파일 내용 설정"

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="root 계정 원격 접속 제한 설정이 적절합니다."
    local command_result=""
    local command_executed="systemctl 및 /proc에서 SSH 서비스·소켓 확인; sshd -T -f /etc/ssh/sshd_config; Telnet 서비스·프로세스 및 TCP 23 수신 프로세스 확인"

    local newline=$'\n'

    # ==========================================================================
    # 1. 서비스 실행 상태 확인
    # ==========================================================================
    local ssh_active=false
    local telnet_active=false
    local process_file process_name

    # SSH 서비스 확인
    if systemctl is-active --quiet sshd.service ssh.service sshd.socket ssh.socket 2>/dev/null; then
        ssh_active=true
    else
        for process_file in /proc/[0-9]*/comm; do
            if { IFS= read -r process_name < "$process_file"; } 2>/dev/null &&
                [[ "$process_name" == sshd ]]; then
                ssh_active=true
                break
            fi
        done
    fi

    # Telnet 서비스 확인
    if systemctl is-active --quiet telnetd.service telnet.socket 2>/dev/null; then
        telnet_active=true
    elif ps aux 2>/dev/null | grep -E "in\.telnetd|telnetd" | grep -v grep >/dev/null 2>&1; then
        telnet_active=true
    elif ss -H -ltnp 'sport = :23' 2>/dev/null |
        grep -E 'users:.*\("(inetd|xinetd|telnetd|in\.telnetd)",' >/dev/null; then
        telnet_active=true
    fi

    # ==========================================================================
    # 2. 서비스 미사용 시 양호 판정
    # ==========================================================================
    if [ "$ssh_active" = false ] && [ "$telnet_active" = false ]; then
        command_result="[SSH] 서비스 미실행${newline}[Telnet] 서비스 미실행"
        save_dual_result \
            "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
            "${inspection_summary}" "${command_result}" "${command_executed}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
            "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        verify_result_saved "${ITEM_ID}"
        return 0
    fi

    # ==========================================================================
    # 3. 서비스 실행 중인 경우 상세 진단
    # ==========================================================================
    local ssh_secure=true
    local ssh_review=false
    local telnet_secure=true
    local telnet_review=false
    local details=""

    # --- SSH 진단 ---
    if [ "$ssh_active" = true ]; then
        local sshd_config="/etc/ssh/sshd_config" ssh_effective ssh_val ssh_scoped_config
        if ! ssh_effective=$(sshd -T -f "$sshd_config" 2>/dev/null); then
            ssh_review=true
            details="[SSH] 유효 설정 조회 불가. "
        elif ! ssh_scoped_config=$(awk '
            tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ { scoped=1 }
            END { print scoped+0 }
        ' "$sshd_config" 2>/dev/null) || [[ "$ssh_scoped_config" != 0 ]]; then
            ssh_review=true
            details="[SSH] Include·Match 적용 범위 및 접속 조건별 root 접속 정책 확인 필요. "
        else
            ssh_val=$(awk '$1 == "permitrootlogin" { print $2; exit }' <<< "$ssh_effective")
            case "$ssh_val" in
                no)
                    details="[SSH] PermitRootLogin=no (양호). "
                    ;;
                yes|prohibit-password|without-password|forced-commands-only)
                    ssh_secure=false
                    details="[SSH] PermitRootLogin=${ssh_val} (취약). "
                    ;;
                *)
                    ssh_review=true
                    details="[SSH] 유효 PermitRootLogin 값 확인 필요. "
                    ;;
            esac
        fi
    fi

    # --- Telnet 진단 ---
    if [ "$telnet_active" = true ]; then
        if grep -Eq '^[[:space:]]*pts/' /etc/securetty 2>/dev/null; then
            telnet_secure=false
            details="${details}[Telnet] /etc/securetty에 pts 설정 존재 (취약). "
        else
            telnet_review=true
            details="${details}[Telnet] /etc/securetty 및 실제 로그인 PAM 정책의 root 차단 여부 확인 필요. "
        fi
    fi

    # ==========================================================================
    # 4. 종합 판정
    # ==========================================================================
    if [[ "$ssh_secure" == false || "$telnet_secure" == false ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="root 계정 원격 접속 제한 미설정 또는 부적절 (${details})"
    elif [[ "$ssh_review" == true || "$telnet_review" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="접속 조건에 적용되는 root 계정 원격 접속 제한을 확인하세요."
    fi

    command_result="${details}"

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
        redhat_limited_check files '관리자 SSH 접속 조건의 sshd -T 결과와 Telnet 리스너의 root 로그인 차단을 확인하세요.' \
            /etc/ssh/sshd_config /etc/securetty /etc/pam.d/login /proc/net/tcp
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
