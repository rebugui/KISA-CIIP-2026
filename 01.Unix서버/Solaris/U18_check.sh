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
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : /etc/shadow 파일 소유자 및 권한 설정
# @Description : root:root 400 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"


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
diagnose() {


    local target_file="/etc/shadow"
    local metadata
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/etc/shadow의 소유자와 권한을 확인할 수 없습니다."
    local command_result=""
    local command_executed="stat or Perl stat (/etc/shadow)"

    if [[ -f "$target_file" && ! -L "$target_file" ]]; then
        metadata=$(stat -c '%u:%a' "$target_file" 2>/dev/null) || metadata=""
        if [[ ! "$metadata" =~ ^[0-9]+:[0-7]{1,4}$ ]]; then
            metadata=$(perl -e 'my @s = stat(shift); @s or exit 1; printf "%d:%04o", $s[4], $s[2] & 07777' "$target_file" 2>/dev/null) || metadata=""
        fi
        if [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4})$ ]]; then
            local owner=${BASH_REMATCH[1]} mode=${BASH_REMATCH[2]}
            command_result="/etc/shadow 소유자 UID ${owner}, 권한 ${mode}"
            if [[ "$owner" != 0 ]] || (( (8#$mode & ~0400) != 0 )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="/etc/shadow 소유자가 root가 아니거나 0400의 허용 비트를 벗어났습니다."
            else
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="/etc/shadow 소유자가 root이고 권한이 0400 허용 범위입니다."
            fi
        fi
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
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
