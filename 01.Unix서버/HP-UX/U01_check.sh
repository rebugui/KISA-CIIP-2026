#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-01
# @Category    : Unix Server
# @Platform    : HP-UX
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

# 진단 수행
diagnose() {

    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # ==========================================================================
    # 서비스 실행 상태 확인 (HP-UX 특화)
    # 가이드라인 기준: "원격터미널서비스를 사용하지 않거나" → 서비스 미실행 시 양호(GOOD)
    # HP-UX 명령어: ps -ef, /sbin/init.d, inetd -q, netstat -an
    # ==========================================================================
    local ssh_active=false    # SSH 서비스 실행 상태 (true/false)
    local telnet_active=false # Telnet 서비스 실행 상태 (true/false)
    local ssh_service_output="" # SSH 서비스 확인 결과
    local telnet_service_output="" # Telnet 서비스 확인 결과
    local newline=$'\n'
    local unverified=""
    command_ran "ps -ef"
    if ! { command_ran "ps -ef"; ps -ef >/dev/null 2>&1; } || ! { command_ran "netstat -an"; netstat -an >/dev/null 2>&1; }; then
        unverified="프로세스 또는 포트 조회 실패; "
    fi

    # -------------------------------------------------------------------------
    # 1. SSH 서비스 실행 확인 (HP-UX: ps -ef | grep sshd)
    # -------------------------------------------------------------------------
    local ssh_ps_output=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "(^|[[:space:]/])sshd([[:space:]]|$)" | grep -v grep || echo "")
    if [ -n "$ssh_ps_output" ]; then
        ssh_active=true
        ssh_service_output="[SSH Process]${newline}${ssh_ps_output}${newline}${newline}"
    fi

    # -------------------------------------------------------------------------
    # 2. Telnet 서비스 실행 확인 (HP-UX: inetd, ps -ef, netstat)
    # -------------------------------------------------------------------------
    # 2-1. inetd 프로세스 확인 (HP-UX는 inetd가 Telnet을 담당)
    local inetd_ps_output=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "inetd" | grep -v grep || echo "")
    # inetd 실행만으로는 Telnet 사용으로 보지 않는다(telnetd·23번 포트로 판단, 조회 실패는 수동진단).
    if [ -n "$inetd_ps_output" ]; then
        telnet_service_output="[inetd Process]${newline}${inetd_ps_output}${newline}${newline}"
    fi

    # 2-2. telnetd 프로세스 확인
    local telnet_ps_output=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "in\.telnetd|telnetd" | grep -v grep || echo "")
    if [ -n "$telnet_ps_output" ]; then
        telnet_active=true
        telnet_service_output="${telnet_service_output}[Telnet Process]${newline}${telnet_ps_output}${newline}${newline}"
    fi

    # 2-3. 포트 확인 (HP-UX: netstat -an | grep :23)
    local telnet_port_output=$(command_ran "netstat -an"; netstat -an 2>/dev/null | grep -E "\.23 " || echo "")
    if [ -n "$telnet_port_output" ]; then
        telnet_active=true
        telnet_service_output="${telnet_service_output}[Telnet Port]${newline}${telnet_port_output}${newline}${newline}"
    fi

    # ==========================================================================
    # 서비스 미사용 시 양호 판정 (가이드라인: "원격터미널서비스를 사용하지 않거나")
    # ==========================================================================
    if [ "$ssh_active" = false ] && [ "$telnet_active" = false ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="SSH/Telnet 서비스 미사용으로 root 원격 접속 불가"

        local ssh_check=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "(^|[[:space:]/])sshd([[:space:]]|$)" | grep -v grep || echo "No SSH process found")
        local telnet_check=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "inetd" | grep -v grep || echo "No inetd process found")
        command_result="[SSH Service Status]${newline}${ssh_check}${newline}${newline}[Telnet Service Status]${newline}${telnet_check}"
        command_executed="ps -ef | grep sshd; ps -ef | grep inetd; netstat -an | grep \":23 \""
    else
        # ==========================================================================
        # 서비스 실행 중인 경우 상세 진단
        # ==========================================================================
        local ssh_secure=false
        local ssh_config_missing=false
        local telnet_secure=false
        local config_details=""
        local ssh_config_output=""
        local telnet_config_output=""

    # -------------------------------------------------------------------------
    # 1. SSH 진단 (SSH 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    if [ "$ssh_active" = true ]; then
        local sshd_config_file="/etc/ssh/sshd_config"
        # HP-UX Secure Shell의 설정 경로
        if [ -e /opt/ssh/etc/sshd_config ]; then
            sshd_config_file="/opt/ssh/etc/sshd_config"
        fi

        # SSH 설정 파일 존재 확인
        if [ -f "$sshd_config_file" ] && [ ! -r "$sshd_config_file" ]; then
            unverified="${unverified}sshd_config 읽기 불가; "
            config_details="[SSH] 설정 읽기 불가"
            ssh_config_output="[READ FAILED]"
            ssh_secure=true
        elif [ ! -f "$sshd_config_file" ]; then
            ssh_config_missing=true
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="SSH 설정 파일 없음 (${sshd_config_file})"

            local ssh_config_ls=$(command_ran "ls -l $sshd_config_file"; ls -l "$sshd_config_file" 2>/dev/null || echo "File not found: $sshd_config_file")
            ssh_config_output="${ssh_config_ls}"
            ssh_secure=false
        else
            # PermitRootLogin 설정 확인 (주석 포함)
            local ssh_config_commented=$(command_ran "grep -E ^[\s]*#*[\s]*PermitRootLogin $sshd_config_file"; grep -E "^[\s]*#*[\s]*PermitRootLogin" "$sshd_config_file" 2>/dev/null | head -1 || true)
            ssh_config_output=$(command_ran "sed /^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]]/,\$d $sshd_config_file"; sed '/^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]]/,$d' "$sshd_config_file" 2>/dev/null | grep -i "^[[:space:]]*PermitRootLogin[[:space:]=]" | head -1 || true)
            local permit_root_setting=$(echo "$ssh_config_output" | sed 's/=/ /' | awk '{print $2}' | tr '[:upper:]' '[:lower:]' | tr -d '"')

            if [ -z "$permit_root_setting" ]; then
                config_details="[SSH] PermitRootLogin 설정 없음 (기본값: yes)"
                ssh_secure=false
                # 주석으로 된 설정이 있으면 보여주기
                if [ -n "$ssh_config_commented" ]; then
                    ssh_config_output="${ssh_config_commented} (주석 처리됨)"
                else
                    ssh_config_output="설정 없음 (기본값 yes 사용)"
                fi
            else
                config_details="[SSH] PermitRootLogin ${permit_root_setting}"
                case "$permit_root_setting" in
                    no)
                        ssh_secure=true
                        ;;
                    prohibit-password|without-password)
                        # 비밀번호 외 방식의 root 직접 접속은 허용된다.
                        ssh_secure=false
                        ;;
                    yes)
                        ssh_secure=false
                        ;;
                    *)
                        config_details="${config_details} (알 수 없는 설정)"
                        ssh_secure=false
                        ;;
                esac
            fi
            if [ "$ssh_secure" = true ] && [ -n "$(command_ran "awk tolower(\$1) == \"match\" { m=1; next } m && tolower(\$1) == \"permitrootlogin\" && tolower(\$2) != \"no\" { print } $sshd_config_file"; awk 'tolower($1) == "match" { m=1; next } m && tolower($1) == "permitrootlogin" && tolower($2) != "no" { print }' "$sshd_config_file" 2>/dev/null)" ]; then
                unverified="${unverified}Match 블록의 조건부 root 접속 허용; "
                config_details="${config_details} (Match 블록에서 허용)"
            fi
            # sshd는 처음 읽은 값을 적용한다. 앞선 Include를 확인하지 못하면 yes·미설정도 확정하지 않는다.
            if [ "$ssh_secure" = false ] && [ -n "$(command_ran "awk { k = tolower(\$1); sub(/=.*/, \"\", k) } k == \"match\" || k == \"permitrootlogin\" { exit } k == \"include\" { print; exit } $sshd_config_file"; awk '{ k = tolower($1); sub(/=.*/, "", k) } k == "match" || k == "permitrootlogin" { exit } k == "include" { print; exit }' "$sshd_config_file" 2>/dev/null)" ]; then
                ssh_secure=true
            fi
            # 포함 파일은 먼저 적용되거나 Match로 허용할 수 있으므로 양호를 확정하지 않는다.
            if [ "$ssh_secure" = true ] && grep -Eiq '^[[:space:]]*include([[:space:]=]|$)' "$sshd_config_file" 2>/dev/null; then
                unverified="${unverified}sshd_config의 Include 대상 미확인; "
                config_details="${config_details} (Include 확인 필요)"
            fi
        fi
    else
        # SSH 서비스 미실행: 양호로 처리
        ssh_secure=true
        config_details="[SSH] 서비스 미실행 (양호)"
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
            unverified="${unverified}securetty 읽기 불가; "
            telnet_secure=true
            telnet_details="[Telnet] /etc/securetty 읽기 불가"
            securetty_output="[READ FAILED]"
        elif [ -f "$securetty_file" ]; then
            securetty_output=$(command_ran "grep -E ^[\s]*pts $securetty_file"; grep -E "^[\s]*pts" "$securetty_file" 2>/dev/null || echo "")
            if [ -n "$securetty_output" ]; then
                telnet_secure=false
                telnet_details="[Telnet] /etc/securetty에 pts 설정 존재 (취약)"
            else
                telnet_secure=true
                telnet_details="[Telnet] /etc/securetty에 pts 설정 없음 (양호)"
                if [ "$(command_ran "awk { sub(/#.*/, \"\") } NF { if (\$0 ~ /^[[:space:]]*console[[:space:]]*\$/) c++; else o++ } END { print (c && !o) ? \"ok\" : \"no\" } $securetty_file"; awk '{ sub(/#.*/, "") } NF { if ($0 ~ /^[[:space:]]*console[[:space:]]*$/) c++; else o++ } END { print (c && !o) ? "ok" : "no" }' "$securetty_file" 2>/dev/null)" != ok ]; then
                    unverified="${unverified}securetty가 console만 허용하는지 확인 필요; "
                    telnet_details="[Telnet] /etc/securetty가 console 단독 설정이 아님"
                fi
            fi
        else
            # HP-UX에서 securetty 파일이 없는 경우
            # Telnet 서비스가 실행 중이면 securetty가 없는 것은 취약할 수 있음
            telnet_secure=false
            telnet_details="[Telnet] /etc/securetty 파일 없음 (취약)"
            local securetty_ls=$(command_ran "ls -l $securetty_file"; ls -l "$securetty_file" 2>/dev/null || echo "File not found: $securetty_file")
            securetty_output="${securetty_ls}"
        fi

        # Check /etc/pam.d/login for pam_securetty.so (HP-UX도 PAM 사용)
        local pam_login_file="/etc/pam.d/login"
        if [ -f "$pam_login_file" ] && [ ! -r "$pam_login_file" ]; then
            unverified="${unverified}pam.d/login 읽기 불가; "
            pam_login_output="[READ FAILED]"
        elif [ -f "$pam_login_file" ]; then
            pam_login_output=$(command_ran "grep -E ^[\s]*auth.*required.*pam_securetty.so $pam_login_file"; grep -E "^[\s]*auth.*required.*pam_securetty.so" "$pam_login_file" 2>/dev/null || echo "")
            if [ -n "$pam_login_output" ]; then
                # pam_securetty.so가 설정되어 있으면 /etc/securetty가 있어야 함
                telnet_details="${telnet_details}, [PAM] pam_securetty.so 설정됨"
            else
                # securetty 파일이 있지만 모듈이 없으면 securetty가 무시됨
                telnet_secure=false
                telnet_details="${telnet_details}, [PAM] pam_securetty.so 설정 없음 (취약)"
            fi
        else
            telnet_details="${telnet_details}, [PAM] /etc/pam.d/login 파일 없음"
            local pam_login_ls=$(command_ran "ls -l $pam_login_file"; ls -l "$pam_login_file" 2>/dev/null || echo "File not found: $pam_login_file")
            pam_login_output="${pam_login_ls}"
        fi
    else
        # Telnet 서비스 미실행: 양호로 처리
        telnet_secure=true
        telnet_details="[Telnet] 서비스 미실행 (양호)"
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
        command_result="${ssh_service_output}[${sshd_config_file}]${newline}${ssh_config_output}${newline}${newline}"
        command_executed="ps -ef | grep sshd; grep -E '^[\\s]*PermitRootLogin' ${sshd_config_file}"
    else
        local ssh_ps_check=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "(^|[[:space:]/])sshd([[:space:]]|$)" | grep -v grep || echo "No SSH process found")
        command_result="[SSH Service Status]${newline}${ssh_ps_check}${newline}${newline}"
        command_executed="ps -ef | grep sshd"
    fi

    # Telnet 부분 추가
    if [ "$telnet_active" = true ]; then
        command_result="${command_result}${telnet_service_output}[/etc/securetty]${newline}${securetty_output}${newline}${newline}[/etc/pam.d/login]${newline}${pam_login_output}"
        command_executed="${command_executed}; ps -ef | grep -E 'inetd|telnetd'; netstat -an | grep ':23 '; grep -E '^[\\s]*pts' /etc/securetty; grep -E '^[\\s]*auth.*required.*pam_securetty.so' /etc/pam.d/login"
    else
        local telnet_ps_check=$(command_ran "ps -ef"; ps -ef 2>/dev/null | grep -E "inetd" | grep -v grep || echo "No telnet process found")
        command_result="${command_result}[Telnet Service Status]${newline}${telnet_ps_check}"
        command_executed="${command_executed}; ps -ef | grep inetd"
    fi

    # -------------------------------------------------------------------------
    # 5. 최종 판정
    # -------------------------------------------------------------------------
    if [ "$is_secure" = true ]; then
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
    if [ "$diagnosis_result" = "GOOD" ] && [ -n "$unverified" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="원격 접속 설정을 모두 확인하지 못함: ${unverified%; }"
    fi

    if [ "${ssh_config_missing:-false}" = true ] && [ "${telnet_secure:-false}" = true ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="SSH 설정 파일을 찾지 못해 root 접속 제한을 확인하지 못함"
    fi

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
