#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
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
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/command_validator.sh"
source "${LIB_DIR}/timeout_handler.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"
source "${LIB_DIR}/metadata_parser.sh"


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
    local command_result="" command_executed="FTP 기본 설정의 배너 관련 지시자 조회"
    local file counts
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] || continue
        if counts="$(awk -F= '
            /^[[:space:]]*#/ { next }
            $1 ~ /^[[:space:]]*ftpd_banner[[:space:]]*$/ && $2 ~ /[^[:space:]]/ { banners++ }
            $1 ~ /^[[:space:]]*banner_file[[:space:]]*$/ && $2 ~ /[^[:space:]]/ { files++ }
            END { printf "%d:%d", banners, files }
        ' "$file" 2>/dev/null)" &&
           [[ "$counts" =~ ^([0-9]+):([0-9]+)$ ]]; then
            command_result+="${file} 사용자 지정 배너 ${BASH_REMATCH[1]}건, 배너 파일 지정 ${BASH_REMATCH[2]}건"$'\n'
        else
            command_result+="${file} 설정 조회 불가"$'\n'
        fi
    done
    if [[ -f /etc/proftpd/proftpd.conf ]] &&
       counts="$(awk '
           tolower($1) == "serverident" {
               mode=tolower($2)
               if (mode == "off") disabled++
               else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
               else if (mode == "on") custom++
               else unknown++
           }
           END { printf "%d:%d:%d:%d", standard, disabled, custom, unknown }
       ' /etc/proftpd/proftpd.conf 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        command_result+="ProFTPD ServerIdent 기본 On ${BASH_REMATCH[1]}건, Off ${BASH_REMATCH[2]}건, 사용자 지정 On ${BASH_REMATCH[3]}건, 추가 확인 ${BASH_REMATCH[4]}건"$'\n'
    fi
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP 배너 설정을 확인하지 못했습니다.}"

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
