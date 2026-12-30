#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-55
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : FTP 계정 shell 제한
# @Description : FTP 계정의 Shell 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
command_log_start

ITEM_ID="U-55"
ITEM_NAME="FTP 계정 shell 제한"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 계정의 쉘을 통한 시스템 접근을 차단하기 위함"
GUIDELINE_THREAT="FTP 기본 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여되어 있지 않은 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 계정에 /bin/false 쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행


diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 FTP 서비스 계정과 해당 계정의 로그인 셸을 확인하세요."
    local command_result="- FTP 계정의 로그인 셸: 확인 불가 (/etc/passwd 읽기 실패)"
    local config file result configured username entry matched blocked_missing checked=0 violations=0 unresolved=0
    # 이름과 그 이름을 적은 설정 파일을 같은 순서로 담는다. 설정에 없는 기본 이름은 파일이 비어 있다.
    local -a accounts=(ftp anonymous) origins=("" "")
    local index
    remember_account() {
        for ((index=0; index<${#accounts[@]}; index++)); do
            [[ "${accounts[index]}" != "$1" ]] || break
        done
        accounts[index]="$1"
        origins[index]="$2"
    }
    local checked_names="" bad_names="" pending_names="" shells display
    for config in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$config" ]] || continue
        if configured="$(command_exec awk '
            /^[[:space:]]*(ftp_username|guest_username|guest_enable)[[:space:]]*=/ {
                key=$0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
                value=$0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value)
                settings[key]=value
            }
            END {
                if (settings["ftp_username"] != "") print settings["ftp_username"]
                guest=settings["guest_enable"]
                if (guest == "YES") print ("guest_username" in settings ? settings["guest_username"] : "ftp")
                else if (guest != "" && guest != "NO") print "?"
            }
        ' "$config" 2>/dev/null)"; then
            while IFS= read -r username; do
                [[ -n "$username" ]] || continue
                if [[ "$username" =~ ^[A-Za-z0-9_.-]+$ ]]; then
                    remember_account "$username" "$config"
                else
                    unresolved=$((unresolved + 1))
                    pending_names+=$'\n'"  - $config (계정 설정 해석 불가)"
                fi
            done <<< "$configured"
        else
            unresolved=$((unresolved + 1))
            pending_names+=$'\n'"  - $config (조회 실패)"
        fi
    done
    for file in "/etc/proftpd.conf" "/etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            tolower($1) == "include" { print "?" }
            $1 ~ /^<\// {
                if (!depth) { print "?"; next }
                if (anonymous_depth == depth) {
                    if (tolower($1) == "</anonymous>" && account != "") print account
                    else print "?"
                    anonymous_depth=0
                }
                if (conditional[depth]) active_conditions--
                delete conditional[depth]
                depth--
                next
            }
            $1 ~ /^</ {
                depth++
                if (tolower($1) ~ /^<if/) {
                    conditional[depth]=1
                    active_conditions++
                }
                if (tolower($1) == "<anonymous") {
                    anonymous_depth=depth
                    account=(active_conditions ? "?" : "")
                }
                next
            }
            anonymous_depth && tolower($1) == "user" {
                value=$2
                if (value ~ /^"[^"]+"$/) value=substr(value, 2, length(value)-2)
                if (depth != anonymous_depth || value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ ||
                    (account != "" && account != value)) account="?"
                else account=value
            }
            END { if (depth) print "?" }
        ' "$file" 2>/dev/null); then
            while IFS= read -r username; do
                [[ -n "$username" ]] || continue
                if [[ "$username" == "?" ]]; then
                    unresolved=$((unresolved + 1))
                    pending_names+=$'\n'"  - $file (계정 설정 확인 필요)"
                else
                    remember_account "$username" "$file"
                fi
            done <<< "$result"
        else
            unresolved=$((unresolved + 1))
            pending_names+=$'\n'"  - $file (조회 실패)"
        fi
    done

    if [[ -r /etc/passwd ]]; then
        for ((index=0; index<${#accounts[@]}; index++)); do
            username="${accounts[index]}"
            if ! entry="$(command_value awk -F: -v name="$username" '
                $1 == name && NF == 7 {
                    n++
                    shells=shells (n>1 ? ", " : "") ($7=="" ? "(빈 셸)" : $7)
                    if ($7 !~ /^(\/bin\/false|\/usr\/bin\/false|\/sbin\/nologin|\/usr\/sbin\/nologin)$/) bad++
                }
                END { print n+0, bad+0, shells }
            ' /etc/passwd)"; then
                unresolved=$((unresolved + 1))
                pending_names+=$'\n'"  - $username (/etc/passwd 조회 실패)"
                continue
            fi
            read -r matched blocked_missing shells <<< "$entry"
            ciip_display_name display "$shells"
            local account="$username (${origins[index]:-/etc/passwd}, $display)"
            if (( matched == 1 || blocked_missing > 0 )); then
                checked=$((checked + 1))
                checked_names+=$'\n'"  - $account"
                if (( blocked_missing > 0 )); then
                    violations=$((violations + 1))
                    bad_names+=$'\n'"  - $account"
                fi
            elif (( matched > 1 )); then
                unresolved=$((unresolved + 1))
                pending_names+=$'\n'"  - $account (중복)"
            elif [[ -n "${origins[index]}" ]]; then
                unresolved=$((unresolved + 1))
                pending_names+=$'\n'"  - $username (${origins[index]}, /etc/passwd에 없음)"
            fi
        done
        command_result="- 확인한 로컬 FTP 계정: ${checked}개$checked_names"$'\n'"- 로그인 차단 셸이 없는 계정: ${violations}개$bad_names"$'\n'"- 추가 확인 필요: ${unresolved}건$pending_names"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 FTP 계정에 로그인 차단 셸이 설정되어 있지 않습니다."
        elif (( checked > 0 && unresolved == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 FTP 계정에 로그인 차단 셸이 설정되어 있습니다."
        fi
    fi

    local service_state="" service_evidence=""
    read_linux_service_state ftp
    apply_linux_service_state FTP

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
