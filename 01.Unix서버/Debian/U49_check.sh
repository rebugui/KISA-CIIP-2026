#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-49
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : DNS 보안 버전 패치
# @Description : BIND 버전 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-49"
ITEM_NAME="DNS 보안 버전 패치"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="취약점이 발표되지 않은 BIND 버전을 사용하여 시스템 보안성을 높이기 위함"
GUIDELINE_THREAT="취약점이 내포된 BIND 버전을 사용할 경우, DoS 공격, 버퍼 오버 플로우(Buffer Overflow) 및 DNS 서버 원격 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주기적으로 패치를 관리하는 경우"
GUIDELINE_CRITERIA_BAD="주기적으로 패치를 관리하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 패치 관리 정책 수립 및 주기적으로 패치 적용 설정 ※ DNS 서비스의 경우 대부분의 버전에서 취약점이 보고되고 있으므로 OS 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수리 후 적용"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="설치 및 실행 중인 DNS 서버의 패치 이력을 배포판 보안 권고와 대조하세요."
    local command_result="" packages="" package_errors=0
    local package package_info version count=0 proc_dir process_name running=0 matched=0
    for package in bind9 unbound dnsmasq dnsmasq-base pdns-server pdns-recursor knot; do
        package_info="$(command_exec dpkg-query -W -f='${Status}|${Version}' "$package" 2>/dev/null)" || {
            if (( $? > 1 )); then package_errors=$((package_errors + 1)); fi
            continue
        }
        if [[ "${package_info%%|*}" == "install ok installed" ]]; then
            version="${package_info#*|}"
            if [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]]; then
                count=$((count + 1))
                packages+="- 설치 패키지: ${package} ${version}"$'\n'
            fi
        fi
    done
    local proc_error=false exe_error=false
    [[ -r /proc/1/comm && -r /proc && -x /proc ]] || proc_error=true
    command_processes
    for proc_dir in /proc/[0-9]*; do
        if ! { read -r process_name <"$proc_dir/comm"; } 2>/dev/null || [[ -z "$process_name" ]]; then
            [[ ! -d "$proc_dir" ]] || proc_error=true
            continue
        fi
        [[ "$process_name" == named ]] || continue
        running=$((running + 1))
        if [[ "$proc_dir/exe" -ef /usr/sbin/named ]]; then
            matched=$((matched + 1))
        elif [[ ! -e "$proc_dir/exe" ]]; then
            exe_error=true
        fi
    done
    if ! command -v dpkg-query >/dev/null 2>&1; then
        command_result="- 설치된 DNS 패키지: 확인 불가 (dpkg-query 없음)"$'\n'
    elif (( package_errors )); then
        command_result="- 설치된 DNS 패키지: 확인 불가 (dpkg-query 실패 ${package_errors}건)"$'\n'"${packages}"
    else
        command_result="- 설치된 DNS 패키지: ${count}개"$'\n'"${packages}"
    fi
    if [[ "$proc_error" == true ]]; then
        command_result+="- 실행 중인 named: 확인 불가 (/proc 프로세스 이름 조회 실패)"
    elif [[ "$exe_error" == true ]]; then
        command_result+="- 실행 중인 named: ${running}개 (/usr/sbin/named와 일치 여부 확인 불가, 실행 파일 조회 실패)"
    else
        command_result+="- 실행 중인 named: ${running}개 (/usr/sbin/named와 일치 ${matched}개)"
    fi

    local service_state service_evidence
    read_linux_service_state dns
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state DNS
    else
        command_result+=$'\n'"$service_evidence"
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
