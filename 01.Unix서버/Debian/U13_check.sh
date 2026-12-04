#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : 안전한 비밀번호 암호화 알고리즘 사용
# @Description : SHA512 또는 더 강한 알고리즘 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

audit_linux_password_algorithms() {
    local pam_file="$1"
    local counts
    diagnosis_result="MANUAL"
    inspection_summary="로컬 계정의 비밀번호 해시 알고리즘을 확인할 수 없습니다."
    command_executed="/etc/shadow 해시 알고리즘 분류 및 /etc/login.defs, $pam_file 확인"
    local encrypt_method pam_method
    encrypt_method="$(awk '$1 == "ENCRYPT_METHOD" && $2 ~ /^[[:alnum:]_-]+$/ { method=$2 } END { print method }' /etc/login.defs 2>/dev/null || true)"

    pam_method="$(awk '
        { sub(/#.*/, "") }
        $1 == "password" || $1 == "-password" {
            for (i=2; i<=NF; i++) {
                if ($i !~ /(^|\/)pam_unix[.]so$/) continue
                modules++
                for (j=i+1; j<=NF; j++) {
                    if ($j ~ /^(sha256|sha512|yescrypt|md5|bigcrypt|blowfish|des)$/) {
                        method=$j; options++
                    }
                }
            }
        }
        END { if (modules == 1 && options == 1) print method }
    ' "$pam_file" 2>/dev/null || true)"

    if counts="$(awk -F: '
        NF != 9 || $1 == "" { unknown++; next }
        $2 == "" || $2 ~ /^[!*]/ { next }
        $2 ~ /^[$](5|6|y)[$]/ { approved++; next }
        $2 ~ /^[$]1[$]/ || ($2 ~ /^[./0-9A-Za-z]+$/ && length($2) == 13) { weak++; next }
        { unknown++ }
        END { printf "%d:%d:%d", approved, weak, unknown }
    ' /etc/shadow 2>/dev/null)" && [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local approved="${BASH_REMATCH[1]}" weak="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}"
        command_result="ENCRYPT_METHOD=${encrypt_method:-미확인}, $pam_file pam_unix=${pam_method:-미확인}, 안전한 해시 ${approved}건, 취약한 해시 ${weak}건, 형식 추가 확인 ${unknown}건"
        if (( weak )); then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="취약한 해시 알고리즘을 사용하는 활성 로컬 비밀번호가 있습니다."
        elif [[ "$pam_method" =~ ^(md5|bigcrypt|des)$ ]]; then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="PAM pam_unix 비밀번호 변경 설정에 취약한 해시 알고리즘이 지정되어 있습니다."
        elif (( approved > 0 && unknown == 0 )) &&
             [[ "$encrypt_method" =~ ^(SHA256|SHA512|YESCRYPT)$ && "$pam_method" =~ ^(sha256|sha512|yescrypt)$ ]]; then
            status="양호"
            diagnosis_result="GOOD"
            inspection_summary="확인된 로컬 비밀번호 해시와 기본 알고리즘 및 PAM이 안전한 설정을 사용합니다."
        fi
    fi

}



ITEM_ID="U-13"
ITEM_NAME="안전한 비밀번호 암호화 알고리즘 사용"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 비밀번호 암호화 알고리즘을 사용하여 사용자 계정 정보를 보호하기 위함"
GUIDELINE_THREAT="취약한 비밀번호 암호화 알고리즘을 사용할 경우, 노출된 계정에 대해 비인가자가 암호 복호화 공격을 통해 비밀번호를 획득할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="취약한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_REMEDIATION="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="수동진단" inspection_summary="" command_result="" command_executed=""
    audit_linux_password_algorithms "/etc/pam.d/common-password"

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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
