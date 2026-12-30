#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-53
# @Category    : UNIX > 3. FTP 서비스 관리
# @Platform    : RedHat
# @Severity    : (하)
# @Title       : FTP 서비스 정보 노출 제한
# @Description : FTP 배너 정보 제거 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1
command_log_start

ITEM_ID="U-53"
ITEM_NAME="FTP 서비스 정보 노출 제한"
SEVERITY="(하)"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 서비스 접속 배너를 통한 불필요한 정보 노출을 방지하기 위함"
GUIDELINE_THREAT="서비스 접속 배너가 차단되지 않을 경우, 비인가자가 FTP 접속 시도 시 노출되는 접속 배너 정보를 수집하여 악의적인 공격에 이용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 접속 배너에 노출되는 정보가 없는 경우"
GUIDELINE_CRITERIA_BAD="FTP 접속 배너에 노출되는 정보가 있는 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 설정 파일을 통해 접속 배너 설정 ※ 접속 배너에 서비스 이름이나 버전 정보를 노출하지 않는 것을 권고"

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 FTP 서비스의 접속 배너에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    local command_result=""
    local file config counts line display banners files
    command_none "기본 경로에서 vsftpd·ProFTPD 설정 파일을 찾지 못함"
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] || continue
        if counts="$(command_exec awk -F= '
            /^[[:space:]]*#/ { next }
            $1 ~ /^[[:space:]]*(ftpd_banner|banner_file)[[:space:]]*$/ && $2 ~ /[^[:space:]]/ {
                sub(/^[[:space:]]*/, ""); print NR ":" $0
            }
        ' "$file" 2>/dev/null)"; then
            local banner_rows="" file_rows=""
            banners=0 files=0
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                ciip_display_name display "$line"
                if [[ "${line#*:}" == ftpd_banner* ]]; then
                    banners=$((banners+1))
                    banner_rows+=$'\n'"  - $file:$display"
                else
                    files=$((files+1))
                    file_rows+=$'\n'"  - $file:$display"
                fi
            done <<< "$counts"
            command_result+="- ${file} 사용자 지정 배너: ${banners}건$banner_rows"$'\n'
            command_result+="- ${file} 배너 파일 지정: ${files}건$file_rows"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (설정 조회 실패)"$'\n'
        fi
    done
    for config in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        if [[ -f "$config" ]] &&
           counts="$(command_exec awk '
               tolower($1) == "serverident" {
                   rows=rows "\n" NR ":" $0
                   mode=tolower($2)
                   if (mode == "off") disabled++
                   else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
                   else if (mode == "on") custom++
                   else unknown++
               }
               END { printf "%d:%d:%d:%d%s", standard, disabled, custom, unknown, rows }
           ' "$config" 2>/dev/null)" &&
           [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            command_result+="- ProFTPD ServerIdent ($config): 기본 On ${BASH_REMATCH[1]}건, Off ${BASH_REMATCH[2]}건, 사용자 지정 On ${BASH_REMATCH[3]}건, 추가 확인 ${BASH_REMATCH[4]}건"$'\n'
            while IFS= read -r line; do
                [[ "$line" =~ ^[0-9]+:[[:space:]]*[Ss] ]] || continue
                ciip_display_name display "$line"
                command_result+="  - $config:$display"$'\n'
            done <<< "$counts"
        elif [[ -f "$config" ]]; then
            command_result+="- ProFTPD ServerIdent ($config): 확인 불가 (설정 조회 실패)"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- FTP 배너 설정: 확인 불가 (기본 경로의 설정 파일 미확인)}"

    local service_state service_evidence
    read_linux_service_state ftp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state FTP
    else
        command_result+=$'\n'"$service_evidence"
        judge_vsftpd_banner /etc/vsftpd/vsftpd.conf
    fi

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"

    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect '운영 FTP 데몬의 배너 설정과 실제 접속 배너의 제품·버전 노출을 확인하세요.' \
            /etc/vsftpd/vsftpd.conf /etc/vsftpd.conf /etc/proftpd/proftpd.conf
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
