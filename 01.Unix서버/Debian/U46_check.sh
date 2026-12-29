#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-46
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 일반 사용자의 메일 서비스 실행 방지
# @Description : mail 실행 제한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-46"
ITEM_NAME="일반 사용자의 메일 서비스 실행 방지"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="일반 사용자의 q 옵션을 제한하여 메일 서비스 설정 및 메일 큐를 강제적으로 drop시킬 수 없게하여 비인가자에 의한 SMTP 서비스 오류 방지하기 위함"
GUIDELINE_THREAT="일반 사용자가 q 옵션을 이용해서 메일 큐, 메일 서비스 설정을 보거나 메일 큐를 강제적으로 drop시킬 수 있어 악의적으로 SMTP 서버의 오류를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 메일 서비스 실행 방지가 설정된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 메일 서비스 실행 방지가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 메일 서비스의 q 옵션 제한 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_mail_policy.sh" || exit 1

diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="대상 메일 서버 종류와 일반 사용자의 큐 관리 권한을 확인하세요."
    local command_result=""
    local file mode evidence="" checked=0 violations=0 unknown=0
    local service_state="" service_evidence="" product=""
    read_linux_service_state smtp
    if [[ "$service_state" == running ]]; then product=$(linux_mail_product) || product=""; fi
    for file in /usr/sbin/postsuper /usr/sbin/exiqgrep /usr/bin/exiqgrep; do
        if [[ "$product" == Postfix ]]; then
            checked=1
            linux_postsuper_policy "$file" || unknown=1
            break
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && mode="$(command_exec stat -Lc '%a' -- "$file" 2>/dev/null)" &&
           [[ "$mode" =~ ^[0-7]{1,4}$ ]]; then
            checked=$((checked + 1))
            evidence+="- ${file}: 권한 ${mode}"$'\n'
            if [[ "$file" == /usr/sbin/postsuper ]]; then
                unknown=$((unknown + 1))
                evidence+="- Postfix 큐 관리 권한: 확인 필요 (postsuper 내부의 관리자 검사와 대조)"$'\n'
            elif (( (8#$mode & 0001) != 0 )); then
                violations=$((violations + 1))
            fi
        else
            unknown=$((unknown + 1))
        fi
    done

    local options
    for file in /etc/mail/sendmail.cf /etc/sendmail.cf; do
        [[ "$product" != Postfix ]] || break
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && options="$(command_exec awk '
            /^[[:space:]]*O[[:space:]]+PrivacyOptions[[:space:]]*=/ {
                sub(/^[^=]*=/, "")
                if ($0 ~ /(^|[[:space:],])restrictqrun([[:space:],]|$)/) found=1
            }
            END { print found+0 }
        ' "$file" 2>/dev/null)"; then
            checked=$((checked + 1))
            evidence+="- ${file} restrictqrun: $([[ "$options" == 0 ]] && echo '설정 없음' || echo 설정됨)"$'\n'
            if [[ "$options" == 0 ]]; then violations=$((violations + 1)); fi
        else
            unknown=$((unknown + 1))
        fi
    done
    if [[ "$product" != Postfix && -d /etc/mail && ! -x /etc/mail ]]; then
        unknown=$((unknown + 1))
    fi
    command_result="- 확인한 파일: ${checked}건"$'\n'"- 큐 관리 권한 기준 미충족: ${violations}건"$'\n'"- 추가 확인 필요: ${unknown}건"$'\n'"${evidence}"
    command_result="${command_result%$'\n'}"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="메일 큐 관리 명령의 기타 사용자 실행 또는 Sendmail의 큐 실행 제한을 확인한 결과 기준을 충족하지 않습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="조회한 기본 경로의 메일 큐 관리 제한이 기준을 충족합니다."
    fi
    apply_linux_service_state SMTP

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
