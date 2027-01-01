#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-01
# @Category    : Unix Server
# @Platform    : AIX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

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
    # 서비스 실행 상태 확인 (AIX 플랫폼 특화: lssrc)
    # ==========================================================================
    local ssh_active=false
    local telnet_active=false
    local ssh_service_output="식별되지 않음"
    local telnet_service_output="식별되지 않음"
    local newline=$'\n'
    local unverified=""
    # comm은 실행 이름만 반환한다. 헤더만 있거나 이름을 읽지 못하면 미사용을 확정하지 않는다.
    local names name seen=false names_ok=true hidden=false ssh_process=false telnet_process=false
    # 명령 치환에서 끝의 빈 행이 사라지지 않도록 표시를 붙인 뒤 줄바꿈 하나만 제거한다.
    if names=$(command_exec LC_ALL=C ps -e -o comm 2>/dev/null && printf .); then
        names=${names%.}
        names=${names%$'\n'}
        # 일반 계정에 init이 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
        (( EUID == 0 )) || hidden=true
        while read -r name; do
            case "${name##*/}" in
                CMD|COMMAND|COMM) continue ;;
                ''|'?'|'-') names_ok=false; continue ;;
                init) hidden=false ;;
                sshd) ssh_process=true ;;
                telnetd|in.telnetd) telnet_process=true ;;
            esac
            seen=true
        done <<< "$names"
        [[ "$hidden" == false ]] || names_ok=false
    fi
    local ssh_ports=0 telnet_ports=0
    if [[ "$seen" != true ]] || ! ssh_ports=$(count_unix_service_ports TCP 22) ||
       ! telnet_ports=$(count_unix_service_ports TCP 23); then
        unverified="프로세스 또는 포트 조회 실패; "
        ssh_service_output="확인 불가 (프로세스 또는 포트 조회 실패)"
        telnet_service_output="$ssh_service_output"
    fi

    # -------------------------------------------------------------------------
    # SSH 서비스 실행 확인 (lssrc -s sshd)
    # -------------------------------------------------------------------------
    if command -v lssrc >/dev/null 2>&1; then
        local ssh_lssrc=$(command_exec lssrc -s sshd 2>/dev/null || echo "")
        if echo "$ssh_lssrc" | grep -q "active"; then
            ssh_active=true
            ssh_service_output="SRC 활성 상태"
        fi
    fi

    # 프로세스 확인 (최후의 수단)
    if [ "$ssh_active" = false ]; then
        if [ "$ssh_process" = true ]; then
            ssh_active=true
            ssh_service_output="sshd 프로세스 확인"
        fi
    fi

    # -------------------------------------------------------------------------
    # Telnet은 inetd 하위 서비스다.
    # -------------------------------------------------------------------------
    if command -v lssrc >/dev/null 2>&1; then
        local telnet_lssrc=$(command_exec LC_ALL=C lssrc -t telnet 2>/dev/null || echo "")
        if awk '$1=="telnet" && $NF=="active" { found=1 } END { exit !found }' <<< "$telnet_lssrc"; then
            telnet_active=true
            telnet_service_output="SRC 활성 상태"
        fi
    fi

    if [[ "$telnet_active" == false && "$telnet_process" == true ]]; then
        telnet_active=true
        telnet_service_output="Telnet 프로세스 확인"
    fi

    # ==========================================================================
    # 서비스 미사용 시 양호 판정
    # ==========================================================================
    command_result="- SSH: ${ssh_service_output}${newline}- Telnet: ${telnet_service_output}"
    if [ "$ssh_active" = false ] && [ "$telnet_active" = false ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="SSH/Telnet 서비스 미사용 (root 원격 접속 제한 양호)"

        command_exec lssrc -s sshd >/dev/null 2>&1 || :
        command_exec LC_ALL=C lssrc -t telnet >/dev/null 2>&1 || :
        if [[ "$names_ok" != true && -z "$unverified" ]]; then
            unverified="일부 프로세스 이름 확인 불가; "
            command_result="- SSH 및 Telnet: 확인 불가 (일부 프로세스 이름 누락)"
        fi
    else
        # ==========================================================================
        # 서비스 실행 중인 경우 상세 진단
        # ==========================================================================
        local ssh_secure=false
        local ssh_config_missing=false
        local telnet_secure=false
        local config_details=""
        local ssh_config_output=""

    # -------------------------------------------------------------------------
    # 1. SSH 진단 (SSH 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    if [ "$ssh_active" = true ]; then
        local sshd_config_file="/etc/ssh/sshd_config"

        if [ -f "$sshd_config_file" ] && [ ! -r "$sshd_config_file" ]; then
            unverified="${unverified}sshd_config 읽기 불가; "
            config_details="[SSH] 설정 읽기 불가"
            ssh_config_output="확인 불가 (읽기 권한 없음)"
            ssh_secure=true
        elif [ ! -f "$sshd_config_file" ]; then
            ssh_config_missing=true
            diagnosis_result="MANUAL"
            status="수동 진단"
            inspection_summary="SSH 설정 파일이 존재하지 않음 (${sshd_config_file})"
            ssh_config_output="파일 없음"
            ssh_secure=false
        else
            # PermitRootLogin 설정 확인
            local ssh_config_commented=$(command_exec grep -E "^\s*#\s*PermitRootLogin" "$sshd_config_file" 2>/dev/null | head -1 || true)
            ssh_config_output=$(command_exec sed '/^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]]/,$d' "$sshd_config_file" 2>/dev/null | grep -i "^[[:space:]]*PermitRootLogin[[:space:]=]" | head -1 || true)
            local permit_root_setting=$(echo "$ssh_config_output" | sed 's/=/ /' | awk '{print $2}' | tr '[:upper:]' '[:lower:]' | tr -d '"')

            if [ -z "$permit_root_setting" ]; then
                config_details="[SSH] PermitRootLogin 설정 없음 (기본값: yes)"
                ssh_secure=false
                if [ -n "$ssh_config_commented" ]; then
                    ssh_config_output="${ssh_config_commented} (commented out)"
                else
                    ssh_config_output="설정 없음 (기본값: yes)"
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
            if [ "$ssh_secure" = true ] && [ -n "$(command_exec awk 'tolower($1) == "match" { m=1; next } m && tolower($1) == "permitrootlogin" && tolower($2) != "no" { print }' "$sshd_config_file" 2>/dev/null)" ]; then
                unverified="${unverified}Match 블록의 조건부 root 접속 허용; "
                config_details="${config_details} (Match 블록에서 허용)"
            fi
            # sshd는 처음 읽은 값을 적용한다. 앞선 Include를 확인하지 못하면 yes·미설정도 확정하지 않는다.
            if [ "$ssh_secure" = false ] && [ -n "$(command_exec awk '{ k = tolower($1); sub(/=.*/, "", k) } k == "match" || k == "permitrootlogin" { exit } k == "include" { print; exit }' "$sshd_config_file" 2>/dev/null)" ]; then
                ssh_secure=true
            fi
            # 포함 파일은 먼저 적용되거나 Match로 허용할 수 있으므로 양호를 확정하지 않는다.
            if [ "$ssh_secure" = true ] && command_exec grep -Eiq '^[[:space:]]*include([[:space:]=]|$)' "$sshd_config_file" 2>/dev/null; then
                unverified="${unverified}sshd_config의 Include 대상 미확인; "
                config_details="${config_details} (Include 확인 필요)"
            fi
        fi
    else
        ssh_secure=true
        config_details="[SSH] 서비스 미실행 (양호)"
        [[ "$ssh_service_output" != "확인 불가"* ]] || config_details="[SSH] $ssh_service_output"
        ssh_config_output="N/A"
    fi

    # -------------------------------------------------------------------------
    # 2. Telnet 진단 (Telnet 서비스 실행 중인 경우에만 검사)
    # -------------------------------------------------------------------------
    local telnet_details=""
    local login_cfg_output=""

    if [ "$telnet_active" = true ]; then
        # AIX는 /etc/security/user의 root(없으면 default) 구획 rlogin 값으로 원격 root 로그인을 제한한다.
        local user_cfg="/etc/security/user" rlogin_value=""
        if [ ! -r "$user_cfg" ]; then
            unverified="${unverified}/etc/security/user 읽기 불가; "
            telnet_secure=true
            telnet_details="[Telnet] /etc/security/user 읽기 불가"
            login_cfg_output="확인 불가 (읽기 실패)"
        else
            rlogin_value=$(command_exec awk '
                /^[[:space:]]*([*#]|$)/ { next }
                /^[^[:space:]=:]+:/ { stanza=$1; sub(/:.*/, "", stanza); next }
                /^[[:space:]]*rlogin([[:space:]=]|$)/ {
                    value=$0
                    if (!sub(/^[[:space:]]*rlogin[[:space:]]*=[[:space:]]*/, "", value)) value="확인 불가"
                    sub(/[[:space:]]+$/, "", value)
                    if (stanza == "root" || stanza == "default") setting[stanza]=tolower(value)
                }
                END { print (setting["root"] != "" ? setting["root"] : setting["default"]) }
            ' "$user_cfg" 2>/dev/null) || rlogin_value="확인 불가 (조회 실패)"
            login_cfg_output="root rlogin = ${rlogin_value:-미설정(기본값 true)}"
            case "$rlogin_value" in
                false) telnet_secure=true ;;
                ""|true) telnet_secure=false ;;
                *) telnet_secure=true; unverified="${unverified}root rlogin 값을 해석할 수 없음; " ;;
            esac
            telnet_details="[Telnet] ${login_cfg_output}"
        fi
    else
        telnet_secure=true
        telnet_details="[Telnet] 서비스 미실행 (양호)"
        [[ "$telnet_service_output" != "확인 불가"* ]] || telnet_details="[Telnet] $telnet_service_output"
        login_cfg_output="N/A"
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
    # 4. 서비스별 설정 현황
    # -------------------------------------------------------------------------
    # SSH 부분
    if [ "$ssh_active" = true ]; then
        command_result+="${newline}- /etc/ssh/sshd_config: ${ssh_config_output}"
    else
        command_exec lssrc -s sshd >/dev/null 2>&1 || :
    fi

    # Telnet 부분 추가
    if [ "$telnet_active" = true ]; then
        case "${rlogin_value:-}" in
            false) command_result+="${newline}- root 원격 로그인: 차단" ;;
            true) command_result+="${newline}- root 원격 로그인: 허용" ;;
            *) command_result+="${newline}- /etc/security/user: ${login_cfg_output}" ;;
        esac
    else
        command_exec LC_ALL=C lssrc -t telnet >/dev/null 2>&1 || :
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
    if [[ "$ssh_active" == false && "$ssh_ports" -gt 0 ]]; then
        unverified+="TCP 22 수신 서비스 확인 필요; "
        command_result+="${newline}- TCP 22: 수신 서비스 확인 필요"
    fi
    if [[ "$telnet_active" == false && "$telnet_ports" -gt 0 ]]; then
        unverified+="TCP 23 수신 서비스 확인 필요; "
        command_result+="${newline}- TCP 23: 수신 서비스 확인 필요"
    fi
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
