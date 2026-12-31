#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-54
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 중
# @Title       : 암호화되지 않는 FTP 서비스 비활성화
# @Description : 암호화되지 않은 FTP 서비스 실행 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_ftp_transport() {
    local platform="$1" etc="$2" file result configs=0

    audit_unix_inet_services "$platform" ftp "$etc/inetd.conf" "$etc/xinetd.d"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        command_result+=$'\n'"- TLS 설정 파일: $file"
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*(ssl_enable|force_local_logins_ssl|force_local_data_ssl|anonymous_enable|allow_anon_ssl|force_anon_logins_ssl|force_anon_data_ssl)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=/, "", value)
                sub(/^[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (value !~ /^(YES|NO)$/ || (key in values && values[key] != value)) values[key]="확인 필요"
                else values[key]=value
            }
            END {
                count=split("ssl_enable force_local_logins_ssl force_local_data_ssl anonymous_enable allow_anon_ssl force_anon_logins_ssl force_anon_data_ssl", keys)
                for (i=1; i<=count; i++)
                    printf "%s%s=%s", (i==1 ? "" : ", "), keys[i], (keys[i] in values ? values[keys[i]] : "미선언")
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"- vsftpd: ${result//, /$'\n- vsftpd: '}"
        else
            command_result+=$'\n- vsftpd TLS 설정: 조회 불가'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        command_result+=$'\n'"- TLS 설정 파일: $file"
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            tolower($1) == "tlsengine" && tolower($2) == "on" { engine++ }
            tolower($1) == "tlsrequired" {
                if (tolower($2) == "on") required++
                else if (tolower($2) == "off") optional++
                else conditional++
            }
            END {
                printf "TLSEngine On %d건, TLSRequired On %d건, Off %d건, 기타 %d건",
                    engine, required, optional, conditional
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"- ProFTPD: ${result}"
        else
            command_result+=$'\n- ProFTPD TLS 설정: 조회 불가'
        fi
    done

    file="$etc/pure-ftpd/conf/TLS"
    if [[ -e "$file" || -L "$file" ]]; then
        command_result+=$'\n'"- TLS 설정 파일: $file"
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk 'NF { print $1 }' "$file" 2>/dev/null) &&
           [[ "$result" =~ ^[0-3]$ ]]; then
            command_result+=$'\n'"- Pure-FTPd TLS: ${result}"
        else
            command_result+=$'\n- Pure-FTPd TLS 설정: 조회 불가'
        fi
    fi

    if [[ "$platform" == AIX && ( -e "$etc/ftpd.cnf" || -L "$etc/ftpd.cnf" ) ]]; then
        command_result+=$'\n'"- TLS 설정 파일: $etc/ftpd.cnf"
        configs=$((configs + 1))
        command_read_files "$etc/ftpd.cnf"
        if [[ -f "$etc/ftpd.cnf" ]] && result=$(command_exec LC_ALL=C awk '
            $1 ~ /^(SSLv3|TLSv1([.][123])?|CIPHER_LIST)$/ {
                count++
                lines=lines "\n- ftpd.cnf:" NR " " $1
            }
            END { printf "%d건%s", count, lines }
        ' "$etc/ftpd.cnf" 2>/dev/null); then
            command_result+=$'\n'"- AIX ftpd 프로토콜·암호군 설정: ${result}"
        else
            command_result+=$'\n- AIX ftpd TLS 설정: 조회 불가'
        fi
    fi

    if [[ "$diagnosis_result" != GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 FTP 서비스가 계정 유형별 평문 로그인과 평문 데이터 전송을 차단하는지 확인하세요."
    fi
}





ITEM_ID="U-54"
ITEM_NAME="암호화되지 않는 FTP 서비스 비활성화"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="암호화되지 않은 FTP 서비스를 비활성화함으로써 계정 및 중요 정보 유출 방지하기 위함"
GUIDELINE_THREAT="암호화되지 않은 FTP 서비스를 사용할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="암호화되지 않은 FTP 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="암호화되지 않은 FTP 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="암호화되지 않은 FTP 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_ftp_transport AIX /etc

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
