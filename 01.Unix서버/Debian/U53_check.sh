#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-53
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : FTP 서비스 정보 노출 제한
# @Description : FTP 배너 정보 제거 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1
command_log_start

ITEM_ID="U-53"
ITEM_NAME="FTP 서비스 정보 노출 제한"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 서비스 접속 배너를 통한 불필요한 정보 노출을 방지하기 위함"
GUIDELINE_THREAT="서비스 접속 배너가 차단되지 않을 경우, 비인가자가 FTP 접속 시도 시 노출되는 접속 배너 정보를 수집하여 악의적인 공격에 이용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 접속 배너에 노출되는 정보가 없는 경우"
GUIDELINE_CRITERIA_BAD="FTP 접속 배너에 노출되는 정보가 있는 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 설정 파일을 통해 접속 배너 설정 ※ 접속 배너에 서비스 이름이나 버전 정보를 노출하지 않는 것을 권고"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 FTP 서비스의 접속 배너에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    local command_result=""
    local file counts line display banners files
    command_none "기본 경로에 vsftpd·ProFTPD 설정 파일이 없음"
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
            command_result+="- ${file} 사용자 지정 배너(ftpd_banner): ${banners}건$banner_rows"$'\n'
            command_result+="- ${file} 배너 파일 지정(banner_file): ${files}건$file_rows"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    for file in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        if [[ -f "$file" ]] &&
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
           ' "$file" 2>/dev/null)" &&
           [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            command_result+="- ProFTPD ServerIdent ($file): 기본 문구 On ${BASH_REMATCH[1]}건, Off ${BASH_REMATCH[2]}건, 사용자 지정 On ${BASH_REMATCH[3]}건, 추가 확인 필요 ${BASH_REMATCH[4]}건"$'\n'
            while IFS= read -r line; do
                [[ "$line" =~ ^[0-9]+:[[:space:]]*[Ss] ]] || continue
                ciip_display_name display "$line"
                command_result+="  - $file:$display"$'\n'
            done <<< "$counts"
        elif [[ -f "$file" ]]; then
            command_result+="- ProFTPD ServerIdent ($file): 확인 불가 (조회 실패)"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- FTP 배너 설정: 기본 경로에서 찾지 못함}"

    local service_state service_evidence
    read_linux_service_state ftp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state FTP
    else
        command_result+=$'\n'"$service_evidence"
        judge_vsftpd_banner /etc/vsftpd.conf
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
