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

    # ==========================================================================
    # 서비스 실행 상태 확인
    # 가이드라인 기준: "원격터미널서비스를 사용하지 않거나" → 서비스 미실행 시 양호(GOOD)
    # ==========================================================================
    local ssh_active=false    # SSH 서비스 실행 상태 (true/false)
    local telnet_active=false # Telnet 서비스 실행 상태 (true/false)
    local ssh_state="식별되지 않음"    # SSH 서비스 확인 결과
    local telnet_state="식별되지 않음" # Telnet 서비스 확인 결과

    # SSH 서비스 실행 확인 (systemctl 또는 service 명령어 사용)
    local ssh_checked=false ssh_socket_only=false
    local newline=$'\n'

    # 1. systemctl 시도 (systemd 환경)
    if command -v systemctl >/dev/null 2>&1 && command_exec systemctl --version >/dev/null 2>&1; then
        if command_exec systemctl is-active --quiet ssh.service sshd.service 2>/dev/null; then
            ssh_active=true
            ssh_checked=true
            ssh_state="실행 중 (systemd 서비스 활성)"
        elif command_exec systemctl is-active --quiet ssh.socket sshd.socket 2>/dev/null; then
            ssh_socket_only=true
            ssh_active=true
            ssh_checked=true
            ssh_state="실행 중 (systemd 수신 소켓 활성)"
        fi
    fi

    # 2. service 명령어 시도 (systemctl 실패 또는 미설치)
    if [ "$ssh_checked" = false ] && command -v service >/dev/null 2>&1; then
        if command_exec service ssh status >/dev/null 2>&1 || command_exec service sshd status >/dev/null 2>&1; then
            ssh_active=true
            ssh_checked=true
            ssh_state="실행 중 (service 상태 조회)"
        fi
    fi

    # Telnet 서비스 실행 확인 (서비스, 프로세스, 로컬 수신 포트)
    local telnet_checked=false

    # 1. systemctl 시도 (systemd 환경)
    if command -v systemctl >/dev/null 2>&1 && command_exec systemctl --version >/dev/null 2>&1; then
        if command_exec systemctl is-active --quiet telnetd 2>/dev/null; then
            telnet_active=true
            telnet_checked=true
            telnet_state="실행 중 (systemd 서비스 활성)"
        fi
    fi

    # 2. service 명령어 시도 (systemctl 실패 또는 미설치)
    if [ "$telnet_checked" = false ] && command -v service >/dev/null 2>&1; then
        if command_exec service telnetd status >/dev/null 2>&1; then
            telnet_active=true
            telnet_checked=true
            telnet_state="실행 중 (service 상태 조회)"
        fi
    fi

    # Process identity and TCP listeners are independent observations.
    local process_file process_name process_state process_seen=false process_unknown=false dispatcher=false
    local proc_scope="현재 PID·네트워크 네임스페이스" socket_note="" uncertain=false
    if [[ $EUID != 0 ]] && { [[ ! -r /proc/mounts ]] ||
        command_exec awk '$2=="/proc" && $4 ~ /(^|,)hidepid=([12]|4|noaccess|invisible|ptraceable)(,|$)/ {hidden=1} END {exit !hidden}' /proc/mounts; }; then
        process_unknown=true
    fi
    if command -v systemctl >/dev/null &&
        command_exec systemctl is-active --quiet telnet.socket telnetd.socket 2>/dev/null; then
        dispatcher=true
    fi
    local -a ssh_processes=()
    command_processes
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
        if ! process_state="$(command_exec awk '$1=="State:" {print $2}' "${process_file%/comm}/status" 2>/dev/null)" ||
            [[ -z "$process_state" ]]; then
            [[ ! -d "${process_file%/comm}" ]] || process_unknown=true
            continue
        fi
        [[ "$process_state" != Z && "$process_state" != X ]] || continue
        case "$process_name" in
            sshd) ssh_processes+=("${process_file%/comm}"); ssh_active=true; ssh_state="실행 중 (sshd 프로세스 확인)" ;;
            in.telnetd|telnetd) telnet_active=true; telnet_state="실행 중 (Telnet 데몬 프로세스 확인)" ;;
            *inetd|dropbear*) dispatcher=true ;;
        esac
    done
    [[ "$process_seen" == true ]] || process_unknown=true
    local -a socket_tables=(/proc/net/tcp)
    local ports="" listener
    if [[ -e /proc/net/tcp6 || -d /proc/sys/net/ipv6 ]]; then
        socket_tables+=(/proc/net/tcp6)
    fi
    if ports="$(command_exec LC_ALL=C awk '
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
        socket_note="- TCP 22·23: 수신 없음"
        if [[ -n "$ports" ]]; then
            socket_note="- TCP 22·23: 수신 중 (${ports//$newline/, })"
            while IFS= read -r listener; do
                if [[ "$listener" == 22 && "$ssh_active" == false ||
                      "$listener" == 23 && "$telnet_active" == false ]]; then
                    uncertain=true
                fi
            done <<< "$ports"
        fi
    else
        socket_note="- TCP 22·23: 확인 불가 (IPv4·IPv6 수신 목록 조회 실패)"
        uncertain=true
    fi
    if [[ "$dispatcher" == true || "$process_unknown" == true ]]; then
        uncertain=true
        proc_scope+=" (위임 서비스 또는 프로세스 가시성 추가 확인)"
    fi
    command_result="- SSH: ${ssh_state}${newline}- Telnet: ${telnet_state}${newline}${socket_note}${newline}"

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

    else
        # ==========================================================================
        # 서비스 실행 중인 경우 상세 진단
        # ==========================================================================
        local ssh_secure=false
        local telnet_secure=false
        local telnet_manual=false


    # -------------------------------------------------------------------------
    # 1. SSH 진단 (SSH 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    if [ "$ssh_active" = true ]; then
        local ssh_manual=false
        ciip_linux_sshd_policy /etc/ssh/sshd_config ${ssh_processes[@]+"${ssh_processes[@]}"}
        command_result+="$ciip_ssh_evidence"
        case "$ciip_ssh_verdict" in
            GOOD) ssh_secure=true ;;
            MANUAL) ssh_manual=true ;;
        esac
    else
        # SSH 서비스 미실행: 양호로 처리
        ssh_secure=true
    fi

    # -------------------------------------------------------------------------
    # 2. Telnet 진단 (Telnet 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    local securetty_output=""
    local pam_login_output=""

    if [ "$telnet_active" = true ]; then
        # Check /etc/securetty
        local securetty_file="/etc/securetty"
        if [ -f "$securetty_file" ] && [ ! -r "$securetty_file" ]; then
            telnet_secure=true
            telnet_manual=true
            command_result+="- /etc/securetty: 확인 불가 (읽기 권한 없음)${newline}"
        elif [ -f "$securetty_file" ]; then
            securetty_output=$(command_exec grep -E "^[\s]*pts" "$securetty_file" 2>/dev/null || echo "")
            if [ -n "$securetty_output" ]; then
                telnet_secure=false
                command_result+="- /etc/securetty: pts 설정 있음 (${securetty_output//$newline/, })${newline}"
            else
                telnet_secure=true
                command_result+="- /etc/securetty: pts 설정 없음${newline}"
            fi
        else
            # CentOS 8+, Ubuntu 20.04+: securetty 파일이 존재하지 않는 경우
            # 가이드라인: "CentOS 8, Ubuntu 20.04 이상부터 /etc/securetty 파일이 존재하지 않으며... 기본적으로 Telnet 서비스가 비활성화됨"
            # Telnet 서비스가 실행 중이면 securetty가 없는 것은 취약할 수 있음
            telnet_secure=false
            command_result+="- /etc/securetty: 파일 없음${newline}"
        fi

        # Check /etc/pam.d/login for pam_securetty.so
        local pam_login_file="/etc/pam.d/login"
        if [ -f "$pam_login_file" ] && [ ! -r "$pam_login_file" ]; then
            telnet_manual=true
            command_result+="- /etc/pam.d/login: 확인 불가 (읽기 권한 없음)${newline}"
        elif [ -f "$pam_login_file" ]; then
            # 제어 필드 뒤의 모듈만 본다. 주석이나 다른 모듈의 인자는 제외한다.
            local pam_row pam_rules="" pam_review=false pam_incomplete=false
            if ! pam_login_output=$(command_exec awk '
                {
                    # 이어진 행의 경계만 공백 하나로 바꾸고 보고용 대소문자는 유지한다.
                    if (held == "") {
                        # 양호 근거는 첫 줄에 제어값과 모듈이 모두 있는 경우로 제한한다.
                        direct=($0 ~ /^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*\/)?pam_securetty[.]so/)
                    } else {
                        sub(/^[[:space:]]+/, "")
                        $0=held $0
                        held=""
                    }
                    if ($0 !~ /#/ && sub(/[[:space:]]*\\[[:space:]]*$/, " ")) {
                        held=$0
                        next
                    }
                    if (tolower($1) !~ /^-?auth$/) next
                    line=$0
                    sub(/#.*/, "", line)
                    sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "", line)
                    if (line ~ /^\[/) {
                        if (!sub(/^\[[^]]*\][[:space:]]+/, "", line)) next
                    } else if (!sub(/^[^[:space:]]+[[:space:]]+/, "", line)) next
                    if (line ~ /^([^[:space:]]*\/)?pam_securetty[.]so([[:space:]]|$)/) {
                        print
                        if (!direct) review=1
                    }
                }
                END {
                    if (review) print "REVIEW"
                    if (tolower(held) ~ /^[[:space:]]*-?auth[[:space:]]/) print "INCOMPLETE"
                }
            ' "$pam_login_file" 2>/dev/null); then
                telnet_manual=true
                command_result+="- /etc/pam.d/login: 확인 불가 (조회 실패)${newline}"
            elif [ -n "$pam_login_output" ]; then
                while IFS= read -r pam_row; do
                    case "$pam_row" in
                        REVIEW) pam_review=true ;;
                        INCOMPLETE) pam_incomplete=true ;;
                        *) pam_rules+="${pam_rules:+, }$pam_row" ;;
                    esac
                done <<< "$pam_login_output"
                if [[ -n "$pam_rules" ]]; then
                    command_result+="- /etc/pam.d/login: $pam_rules${newline}"
                fi
                if [[ "$pam_review" == true ]]; then
                    telnet_manual=true
                    command_result+="- pam_securetty.so 제어값과 실제 로그인 차단 여부 확인 필요${newline}"
                fi
                if [[ "$pam_incomplete" == true ]]; then
                    telnet_manual=true
                    command_result+="- /etc/pam.d/login: 확인 불가 (미완성 auth 행)${newline}"
                fi
            else
                # securetty 파일이 있지만 모듈이 없으면 securetty가 무시됨
                telnet_secure=false
                command_result+="- /etc/pam.d/login: pam_securetty.so 설정 없음${newline}"
            fi
        else
            telnet_manual=true
            command_result+="- /etc/pam.d/login: 파일 없음${newline}"
        fi
    else
        # Telnet 서비스 미실행: 양호로 처리
        telnet_secure=true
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

    # -------------------------------------------------------------------------
    # 4. 최종 판정
    # -------------------------------------------------------------------------
    if [[ "${ssh_manual:-false}" == true && "$telnet_secure" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="root 계정 원격 접속 제한 추가 확인 필요"
    elif [[ "$is_secure" == true && "${telnet_manual:-false}" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="Telnet의 root 접속 제한 추가 확인 필요"
    elif [[ "$is_secure" == true && "$uncertain" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="확인한 서비스 외 원격 접속 경로와 수신 소켓의 운영 범위를 확인하세요."
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="root 계정 원격 접속 제한 적절"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root 계정 원격 접속 제한 미설정 또는 부적절"
    fi
    fi
    command_result+="- 확인 범위: ${proc_scope}"

    # 결과 저장 (전통적 모드)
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
