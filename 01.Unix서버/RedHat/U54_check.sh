#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-54
# @Category    : Unix Server
# @Platform    : RedHat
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

source "$SCRIPT_DIR/lib/linux_report_details.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1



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
    local status="" inspection_summary="" command_result=""
    audit_linux_inet_services 'ftp' '21|990' '^(vsftpd|proftpd|pure-ftpd|in[.]ftpd|ftpd)$' \
        ftp vsftpd proftpd pure-ftpd wu-ftpd

    local file options found=0
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] || continue
        found=1
        if options="$(command_exec awk -F= '
            function show(key) { return (key in values) ? values[key] : (seen[key] ? "미확인" : "설정 없음") }
            /^[[:space:]]*#/ { next }
            {
                gsub(/[[:space:]]/, "", $1)
                gsub(/[[:space:]]/, "", $2)
                if ($1 ~ /^(ssl_enable|force_local_logins_ssl|force_local_data_ssl|anonymous_enable)$/) {
                    seen[$1]=1
                    if ($2 ~ /^(YES|NO)$/) values[$1]=$2
                }
            }
            END {
                printf "TLS=%s, 로컬 로그인 TLS 강제=%s, 로컬 데이터 TLS 강제=%s, 익명 접근=%s",
                    show("ssl_enable"), show("force_local_logins_ssl"),
                    show("force_local_data_ssl"), show("anonymous_enable")
            }
        ' "$file" 2>/dev/null)"; then
            command_result+=$'\n'"- $file: $options"
        else
            command_result+=$'\n'"- ${file}: 확인 불가 (조회 실패)"
        fi
    done
    if [[ "$diagnosis_result" != GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 FTP 서비스의 평문 로그인과 데이터 전송 차단 여부를 확인하세요."
        judge_vsftpd_tls /etc/vsftpd/vsftpd.conf
    fi
    if (( ! found )); then
        if [[ -x /etc && ! -e /etc/vsftpd.conf && ! -L /etc/vsftpd.conf &&
              ( ( ! -e /etc/vsftpd && ! -L /etc/vsftpd ) ||
                ( -d /etc/vsftpd && -x /etc/vsftpd && ! -e /etc/vsftpd/vsftpd.conf && ! -L /etc/vsftpd/vsftpd.conf ) ) ]]; then
            command_result+=$'\n- vsftpd 설정: 기본 경로에 파일 없음'
        else
            command_result+=$'\n- vsftpd 설정: 기본 경로 조회 불가'
        fi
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
