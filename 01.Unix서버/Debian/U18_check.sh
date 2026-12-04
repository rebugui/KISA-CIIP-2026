#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-18
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : /etc/shadow 파일 소유자 및 권한 설정
# @Description : root:root 600 또는 400 확인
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


ITEM_ID="U-18"
ITEM_NAME="/etc/shadow 파일 소유자 및 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="/etc/shadow 파일을 관리자만 제어할 수 있게하여 비인가자들의 임의적인 파일 변조를 방지하기 위함"
GUIDELINE_THREAT="/etc/shadow 파일에 저장된 암호화된 해시 값을 복호화하여(크래킹)비밀번호를 탈취할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/etc/shadow 또는 플랫폼별 패스워드 저장소의 소유자가 root이고 권한이 0400 허용 범위인 경우"
GUIDELINE_CRITERIA_BAD="/etc/shadow 또는 플랫폼별 패스워드 저장소의 소유자가 root가 아니거나 권한이 0400 허용 범위를 벗어난 경우"
GUIDELINE_REMEDIATION="플랫폼별 패스워드 저장소를 확인하고 소유자와 권한을 가이드 기준에 맞게 조정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
source "${LIB_DIR}/linux_file_permissions.sh"

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_linux_root_file /etc/shadow 0400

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
