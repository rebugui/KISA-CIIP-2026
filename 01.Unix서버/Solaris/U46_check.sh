#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-46
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_mail_queue() {
    local etc="$1" usr="$2" file metadata mode policy ls_flags product
    ls_flags="$(unix_access_ls_flags)"
    local checked=0 violations=0 unknown=0 restricted=0 open=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="대상 메일 서버의 실제 큐 관리 권한을 확인하세요."
    command_executed=""
    command_result=""

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        if unix_mail_product_idle Sendmail; then
            [[ ! -e "$file" ]] || command_result+="- $file: 실행 중이 아닌 Sendmail의 설정 (참고)"$'\n'
            continue
        fi
        if unix_path_blocked "$file"; then
            unknown=$((unknown + 1))
            command_result+="- $file: 접근 거부로 조회 불가"$'\n'
            continue
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && policy=$(read_sendmail_privacy_policy "$file" queue); then
            case "$policy" in
                restricted) restricted=$((restricted + 1)) ;;
                open) open=$((open + 1)) ;;
                *) unknown=$((unknown + 1)) ;;
            esac
            case "$policy" in
                restricted) command_result+="- $file restrictqrun: 실행 제한"$'\n' ;;
                open) command_result+="- $file restrictqrun: 제한 없음"$'\n' ;;
                *) command_result+="- $file restrictqrun: 확인 불가"$'\n' ;;
            esac
        else
            unknown=$((unknown + 1))
            command_result+="- $file: 조회 불가"$'\n'
        fi
    done
    checked=$((checked + restricted + open))
    if (( open > 0 && restricted == 0 && unknown == 0 )); then
        violations=$((violations + open))
    elif (( restricted > 0 && open > 0 )); then
        unknown=$((unknown + 1))
    fi

    for file in "$usr/sbin/postsuper" "$usr/local/sbin/postsuper"                 "$usr/sbin/exiqgrep" "$usr/bin/exiqgrep" "$usr/local/sbin/exiqgrep" "$usr/local/bin/exiqgrep"; do
        product=Exim
        [[ "${file##*/}" != postsuper ]] || product=Postfix
        if unix_mail_product_idle "$product"; then
            [[ ! -e "$file" ]] || command_result+="- $file: 실행 중이 아닌 ${product}의 파일 (참고)"$'\n'
            continue
        fi
        if unix_path_blocked "$file"; then
            unknown=$((unknown + 1))
            command_result+="- $file: 접근 거부로 조회 불가"$'\n'
            continue
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):[0-9]+$ ]]; then
            unknown=$((unknown + 1))
            command_result+="- ${file##*/} 권한: 조회 불가"$'\n'
            continue
        fi
        mode="${BASH_REMATCH[1]}"
        checked=$((checked + 1))
        command_result+="- $file 권한: ${mode}"$'\n'
        if (( (8#$mode & 0001) != 0 )); then
            if [[ "$product" == Postfix && ( "$mail_products" != Postfix || "$mail_config" != standard ||
                  "$(command_exec LC_ALL=C postconf -h command_directory 2>/dev/null)" != "${file%/*}" ) ]]; then
                unknown=$((unknown + 1))
                command_result+="- Postfix 내부 관리자 검사: 확인 필요"$'\n'
            else
                violations=$((violations + 1))
            fi
        elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
            unknown=$((unknown + 1))
            command_result+="- ${file##*/} 확장 권한 또는 조회 상태: 추가 확인 필요"$'\n'
        fi
    done

    command_result+="- 확인: ${checked}건"$'\n'"- 기준 미충족: ${violations}건"$'\n'"- 추가 확인 필요: ${unknown}건"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="Sendmail 큐 실행 제한 또는 postsuper·exiqgrep의 기타 사용자 실행 권한이 기준을 충족하지 않습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 경로에서 메일 큐 관리 제한이 기준을 충족합니다."
    fi
}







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
diagnose() {


    local status inspection_summary command_result command_executed
    local service_state="" service_evidence="" service_query="" mail_products="" mail_config=""
    read_unix_service_state Solaris smtp /etc
    read_unix_mail_product /etc
    audit_unix_mail_queue /etc /usr
    apply_unix_service_state SMTP

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_privacy /etc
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
