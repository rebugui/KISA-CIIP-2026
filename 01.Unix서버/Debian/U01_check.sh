#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-01
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : root 계정 원격 접속 제한
# @Description : PermitRootLogin no 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/bounded_check.sh"
source "${SCRIPT_DIR}/lib/linux_sshd_scope.sh"

ITEM_ID="U-01"
ITEM_NAME="root 계정 원격 접속 제한"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 계정 탈취로 인한 시스템 장악을 방지하기 위해 외부 비인가자의 root 계정 접근 시도를 원천적으로 차단하기 위함"
GUIDELINE_THREAT="root 계정은 운영 체제의 모든 기능을 설정 및 변경이 가능하여(프로세스, 커널 변경 등) root 계정을 탈취하여 외부에서 원격을 이용한 시스템 장악 및 각종 공격으로(무차별 대입 공격, 사전 대입 공격 등) 인한 root 계정 사용 불가 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="원격 터미널 서비스를 사용하지 않거나, 사용 시 root 직접 접속을 차단한 경우"
GUIDELINE_CRITERIA_BAD="원격 터미널 서비스 사용 시 root 직접 접속을 허용한 경우"
GUIDELINE_REMEDIATION="원격 접속 시 root 계정으로 접속할 수 없도록 파일 내용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # ==========================================================================
    # 서비스 실행 상태 확인
    # 가이드라인 기준: "원격터미널서비스를 사용하지 않거나" → 서비스 미실행 시 양호(GOOD)
    # ==========================================================================
    local ssh_active=false    # SSH 서비스 실행 상태 (true/false)
    local telnet_active=false # Telnet 서비스 실행 상태 (true/false)
    local ssh_service_output="" # SSH 서비스 확인 결과
    local telnet_service_output="" # Telnet 서비스 확인 결과

    # SSH 서비스 실행 확인 (systemctl 또는 service 명령어 사용)
    local ssh_checked=false
    local newline=$'\n'

    # 1. systemctl 시도 (systemd 환경)
    if command -v systemctl >/dev/null 2>&1 && systemctl --version >/dev/null 2>&1; then
        command_ran "systemctl is-active ssh.service sshd.service"
        if systemctl is-active --quiet ssh.service sshd.service 2>/dev/null; then
            ssh_active=true
            ssh_checked=true
            ssh_service_output="[SSH Service] systemd SSH 서비스 활성${newline}"
        elif { command_ran "systemctl is-active ssh.socket sshd.socket"; systemctl is-active --quiet ssh.socket sshd.socket 2>/dev/null; }; then
            ssh_active=true
            ssh_checked=true
            ssh_service_output="[SSH Socket] systemd SSH 수신 소켓 활성${newline}${newline}"
        fi
    fi

    # 2. service 명령어 시도 (systemctl 실패 또는 미설치)
    if [ "$ssh_checked" = false ] && command -v service >/dev/null 2>&1; then
        if service ssh status >/dev/null 2>&1 || service sshd status >/dev/null 2>&1; then
            ssh_active=true
            ssh_checked=true
            ssh_service_output="[SSH Service] service 상태 조회에서 SSH 서비스 활성${newline}"
        fi
    fi

    # Telnet 서비스 실행 확인 (서비스, 프로세스, 로컬 수신 포트)
    local telnet_checked=false

    # 1. systemctl 시도 (systemd 환경)
    if command -v systemctl >/dev/null 2>&1 && systemctl --version >/dev/null 2>&1; then
        local telnet_status_output=""
        command_ran "systemctl is-active telnetd"
        if systemctl is-active --quiet telnetd 2>/dev/null; then
            telnet_active=true
            telnet_checked=true
            telnet_status_output="systemd Telnet 서비스 활성"
        fi
        if [ -n "$telnet_status_output" ]; then
            telnet_service_output="[Telnet Service Status]${newline}${telnet_status_output}${newline}${newline}"
        fi
    fi

    # 2. service 명령어 시도 (systemctl 실패 또는 미설치)
    if [ "$telnet_checked" = false ] && command -v service >/dev/null 2>&1; then
        local telnet_status_output=""
        if service telnetd status >/dev/null 2>&1; then
            telnet_active=true
            telnet_checked=true
            telnet_status_output="service 상태 조회에서 Telnet 서비스 활성"
        fi
        if [ -n "$telnet_status_output" ]; then
            telnet_service_output="[Telnet Service Status]${newline}${telnet_status_output}${newline}${newline}"
        fi
    fi

    # Process identity and TCP listeners are independent observations.
    local process_file process_name process_state process_seen=false process_unknown=false dispatcher=false
    local proc_scope="현재 PID 네임스페이스" socket_note="" uncertain=false
    if [[ $EUID != 0 ]] && { [[ ! -r /proc/mounts ]] ||
        { command_ran "awk (hidepid) /proc/mounts"; true; } && awk '$2=="/proc" && $4 ~ /(^|,)hidepid=([12]|4|noaccess|invisible|ptraceable)(,|$)/ {hidden=1} END {exit !hidden}' /proc/mounts; }; then
        process_unknown=true
    fi
    if command -v systemctl >/dev/null &&
        { command_ran "systemctl is-active telnet.socket telnetd.socket"; systemctl is-active --quiet telnet.socket telnetd.socket 2>/dev/null; }; then
        dispatcher=true
    fi
    local -a ssh_processes=()
    command_ran "/proc/[0-9]*/comm 읽기"
    for process_file in /proc/[0-9]*/comm; do
        if ! { IFS= read -r process_name < "$process_file"; } 2>/dev/null; then
            [[ ! -d "${process_file%/comm}" ]] || process_unknown=true
            continue
        fi
        process_seen=true
        case "$process_name" in
            sshd|in.telnetd|telnetd|*inetd|dropbear*) ;;
            *) continue ;;
        esac
        # A zombie retains its comm but cannot serve requests.
        if ! process_state="$(command_ran "awk \$1==\"State:\" {print \$2} ${process_file%/comm}/status"; awk '$1=="State:" {print $2}' "${process_file%/comm}/status" 2>/dev/null)" ||
            [[ -z "$process_state" ]]; then
            [[ ! -d "${process_file%/comm}" ]] || process_unknown=true
            continue
        fi
        [[ "$process_state" != Z && "$process_state" != X ]] || continue
        case "$process_name" in
            sshd) ssh_processes+=("${process_file%/comm}"); ssh_active=true; ssh_service_output="[SSH] /proc에서 sshd 확인${newline}" ;;
            in.telnetd|telnetd) telnet_active=true; telnet_service_output="[Telnet] /proc에서 Telnet 데몬 확인${newline}" ;;
            *inetd|dropbear*) dispatcher=true ;;
        esac
    done
    [[ "$process_seen" == true ]] || process_unknown=true
    local -a socket_tables=(/proc/net/tcp)
    local ports="" listener
    if [[ -e /proc/net/tcp6 || -d /proc/sys/net/ipv6 ]]; then
        socket_tables+=(/proc/net/tcp6)
    fi
    if ports="$(command_ran "awk ${socket_tables[*]}"; LC_ALL=C awk '
        FNR==1 {if ($2!="local_address" || $4!="st") exit 1; tables++; next}
        $4=="0A" {
            split($2, a, ":")
            if (a[2]=="0016") ssh=1
            if (a[2]=="0017") telnet=1
        }
        END {
            if (tables!=ARGC-1) exit 1
            if (ssh) print 22
            if (telnet) print 23
        }
    ' "${socket_tables[@]}" 2>/dev/null)"; then
        socket_note="[TCP] 현재 네트워크 네임스페이스: TCP 22·23 수신 없음"
        if [[ -n "$ports" ]]; then
            socket_note="[TCP] 현재 네트워크 네임스페이스 수신:"
            while IFS= read -r listener; do
                socket_note+=" ${listener}"
                if [[ "$listener" == 22 && "$ssh_active" == false ||
                      "$listener" == 23 && "$telnet_active" == false ]]; then
                    uncertain=true
                fi
            done <<< "$ports"
        fi
    else
        socket_note="[TCP] IPv4/IPv6 수신 목록 조회 불가"
        uncertain=true
    fi
    if [[ "$dispatcher" == true || "$process_unknown" == true ]]; then
        uncertain=true
        proc_scope+=": 위임 서비스 또는 프로세스 가시성 추가 확인"
    fi
    local inventory="[${proc_scope}] SSH 식별=${ssh_active}, Telnet 식별=${telnet_active}${newline}${socket_note}"

    # ==========================================================================
    # 서비스 미사용 시 양호 판정 (가이드라인: "원격터미널서비스를 사용하지 않거나")
    # ==========================================================================
    if [ "$ssh_active" = false ] && [ "$telnet_active" = false ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="SSH/Telnet 서비스 미사용으로 root 원격 접속 불가"

        if [[ "$uncertain" == true ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="수신 소켓의 소유 서비스 및 원격 root 접속 정책을 확인하세요."
        fi
        command_result="$inventory"
        command_executed="SSH·Telnet 서비스 상태, /proc 프로세스와 TCP 수신 목록 확인"
    else
        # ==========================================================================
        # 서비스 실행 중인 경우 상세 진단
        # ==========================================================================
        local ssh_secure=false
        local telnet_secure=false
        local telnet_manual=false
        local config_details=""
        local ssh_config_output=""
        local telnet_config_output=""

    # -------------------------------------------------------------------------
    # 1. SSH 진단 (SSH 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    if [ "$ssh_active" = true ]; then
        local ssh_manual=false
        ciip_linux_sshd_policy /etc/ssh/sshd_config ${ssh_processes[@]+"${ssh_processes[@]}"}
        ssh_config_output="$ciip_ssh_evidence"
        config_details="$ciip_ssh_evidence"
        case "$ciip_ssh_verdict" in
            GOOD) ssh_secure=true ;;
            MANUAL) ssh_manual=true ;;
        esac
    else
        # SSH 서비스 미실행: 양호로 처리
        ssh_secure=true
        config_details="[SSH] 서비스 식별 근거 없음"
        ssh_config_output="N/A"
    fi

    # -------------------------------------------------------------------------
    # 2. Telnet 진단 (Telnet 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    local telnet_details=""
    local securetty_output=""
    local pam_login_output=""

    if [ "$telnet_active" = true ]; then
        # Check /etc/securetty
        local securetty_file="/etc/securetty"
        if [ -f "$securetty_file" ] && [ ! -r "$securetty_file" ]; then
            telnet_secure=true
            telnet_manual=true
            telnet_details="[Telnet] /etc/securetty 읽기 불가 (확인 필요)"
        elif [ -f "$securetty_file" ]; then
            securetty_output=$(command_ran "grep -E ^[\s]*pts $securetty_file"; grep -E "^[\s]*pts" "$securetty_file" 2>/dev/null || echo "")
            if [ -n "$securetty_output" ]; then
                telnet_secure=false
                telnet_details="[Telnet] /etc/securetty에 pts 설정 존재 (취약)"
            else
                telnet_secure=true
                telnet_details="[Telnet] /etc/securetty에 pts 설정 없음 (양호)"
            fi
        else
            # CentOS 8+, Ubuntu 20.04+: securetty 파일이 존재하지 않는 경우
            # 가이드라인: "CentOS 8, Ubuntu 20.04 이상부터 /etc/securetty 파일이 존재하지 않으며... 기본적으로 Telnet 서비스가 비활성화됨"
            # Telnet 서비스가 실행 중이면 securetty가 없는 것은 취약할 수 있음
            telnet_secure=false
            telnet_details="[Telnet] /etc/securetty 파일 없음 (취약)"
            securetty_output="파일 없음"
        fi

        # Check /etc/pam.d/login for pam_securetty.so
        local pam_login_file="/etc/pam.d/login"
        if [ -f "$pam_login_file" ] && [ ! -r "$pam_login_file" ]; then
            telnet_manual=true
            telnet_details="${telnet_details}, [PAM] /etc/pam.d/login 읽기 불가"
        elif [ -f "$pam_login_file" ]; then
            pam_login_output=$(command_ran "grep -E ^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]].*pam_securetty.so $pam_login_file"; grep -E "^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]].*pam_securetty.so" "$pam_login_file" 2>/dev/null || echo "")
            if [ -n "$pam_login_output" ]; then
                # pam_securetty.so가 설정되어 있으면 /etc/securetty가 있어야 함
                telnet_details="${telnet_details}, [PAM] pam_securetty.so 설정됨"
            else
                # securetty 파일이 있지만 모듈이 없으면 securetty가 무시됨
                telnet_secure=false
                telnet_details="${telnet_details}, [PAM] pam_securetty.so 설정 없음 (취약)"
            fi
        else
            telnet_manual=true
            telnet_details="${telnet_details}, [PAM] /etc/pam.d/login 파일 없음"
            pam_login_output="파일 없음"
        fi
    else
        # Telnet 서비스 미실행: 양호로 처리
        telnet_secure=true
        telnet_details="[Telnet] 서비스 식별 근거 없음"
        securetty_output="N/A"
        pam_login_output="N/A"
    fi

    # -------------------------------------------------------------------------
    # 3. 종합 판정
    # -------------------------------------------------------------------------
    local is_secure=false
    if [ "$ssh_secure" = true ] && [ "$telnet_secure" = true ]; then
        is_secure=true
    else
        is_secure=false
    fi

    config_details="${config_details} | ${telnet_details}"

    # -------------------------------------------------------------------------
    # 4. command_result 및 command_executed 구성
    # -------------------------------------------------------------------------
    # SSH 부분
    if [ "$ssh_active" = true ]; then
        command_result="${ssh_service_output}[식별된 SSH 실행 설정 범위]${newline}${ssh_config_output}${newline}${newline}"
        command_executed="systemctl·service·/proc에서 SSH 서비스·소켓 확인; 식별된 sshd 실행 -f/-o 범위의 sshd -T (10초 제한)"
    else
        command_result="[SSH] 원격 SSH 서비스 식별 근거 없음${newline}"
        command_executed="SSH 서비스·소켓·프로세스 확인"
    fi

    # Telnet 부분 추가
    if [ "$telnet_active" = true ]; then
        command_result="${command_result}${telnet_service_output}[/etc/securetty]${newline}${securetty_output}${newline}${newline}[/etc/pam.d/login]${newline}${pam_login_output}"
        command_executed="${command_executed}; Telnet 서비스·프로세스 및 TCP 23 수신 상태 확인; /etc/securetty 및 /etc/pam.d/login 조회"
    else
        command_result+="[Telnet] Telnet 서비스 식별 근거 없음"
        command_executed+="; Telnet 서비스·프로세스 확인"
    fi
    command_result+="${newline}${inventory}"
    # -------------------------------------------------------------------------
    # 5. 최종 판정
    # -------------------------------------------------------------------------
    if [[ "${ssh_manual:-false}" == true && "$telnet_secure" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="root 계정 원격 접속 제한 추가 확인 필요 (${config_details})"
    elif [[ "$is_secure" == true && "${telnet_manual:-false}" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="Telnet의 root 접속 제한 추가 확인 필요 (${config_details})"
    elif [[ "$is_secure" == true && "$uncertain" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="확인한 서비스 외 원격 접속 경로와 수신 소켓의 운영 범위를 확인하세요."
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="root 계정 원격 접속 제한 적절 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root 계정 원격 접속 제한 미설정 또는 부적절 (${config_details})"
    fi
    fi

    # 결과 저장 (전통적 모드)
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
