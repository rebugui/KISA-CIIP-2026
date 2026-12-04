#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-55
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : FTP 계정 Shell 제한
# @Description : FTP 계정의 Shell 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/command_validator.sh"
source "${LIB_DIR}/timeout_handler.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"
source "${LIB_DIR}/metadata_parser.sh"


ITEM_ID="U-55"
ITEM_NAME="FTP 계정 Shell 제한"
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
    local command_result="" command_executed="로컬 FTP 계정과 vsftpd ftp_username의 로그인 셸 조회"
    local config configured username entry shell checked=0 violations=0 unresolved=0
    local -A accounts=([ftp]=1 [anonymous]=1)
    for config in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$config" ]] || continue
        if configured="$(awk -F= '$1 ~ /^[[:space:]]*ftp_username[[:space:]]*$/ {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2
        }' "$config" 2>/dev/null)"; then
            while IFS= read -r username; do
                [[ -n "$username" ]] || continue
                if [[ "$username" =~ ^[A-Za-z0-9_.-]+$ ]]; then
                    accounts["$username"]=2
                else
                    unresolved=$((unresolved + 1))
                fi
            done <<< "$configured"
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if [[ -r /etc/passwd ]]; then
        for username in "${!accounts[@]}"; do
            if entry="$(awk -F: -v name="$username" '$1 == name && NF == 7 { print $7; n++ } END { if (n != 1) exit 1 }' /etc/passwd)"; then
                shell="$entry"
                checked=$((checked + 1))
                case "$shell" in
                    /bin/false|/usr/bin/false|/sbin/nologin|/usr/sbin/nologin) ;;
                    *) violations=$((violations + 1)) ;;
                esac
            elif [[ "${accounts[$username]}" == 2 ]]; then
                unresolved=$((unresolved + 1))
            fi
        done
        command_result="확인된 로컬 FTP 계정 ${checked}개, 로그인 차단 셸 미설정 ${violations}개, 추가 확인 ${unresolved}건"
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
