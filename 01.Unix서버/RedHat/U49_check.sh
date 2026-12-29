#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-49
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : DNS 보안 버전 패치
# @Description : DNS 서비스(BIND)의 최신 보안 패치 적용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-49"
ITEM_NAME="DNS 보안 버전 패치"
SEVERITY="(상)"

GUIDELINE_PURPOSE="취약점이 발표되지 않은 BIND 버전을 사용하여 시스템 보안성을 높이기 위함"
GUIDELINE_THREAT="취약점이 내포된 BIND 버전을 사용할 경우, DoS 공격, 버퍼 오버 플로우(Buffer Overflow) 및 DNS 서버 원격 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주기적으로 패치를 관리하는 경우"
GUIDELINE_CRITERIA_BAD="주기적으로 패치를 관리하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 패치 관리 정책 수립 및 주기적으로 패치 적용 설정 ※ DNS 서비스의 경우 대부분의 버전에서 취약점이 보고되고 있으므로 OS 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수리 후 적용"

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="설치 및 실행 중인 DNS 서버의 패치 이력을 배포판 보안 권고와 대조하세요."
    local command_result=""
    local package version count=0 proc_dir process_name running=0 matched=0
    local rpm_error=false proc_error=false exe_error=false
    for package in bind unbound dnsmasq pdns pdns-recursor knot; do
        version="$(command_exec rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' -- "$package" 2>/dev/null)" || {
            (( $? == 1 )) || rpm_error=true
            continue
        }
        if [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]]; then
            count=$((count + 1))
            command_result+="- ${package} RPM 버전: ${version}"$'\n'
        else
            rpm_error=true
        fi
    done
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
    if [[ "$rpm_error" == true ]]; then
        command_result+="- DNS 패키지: 확인 불가 (RPM 버전 조회 실패)"
    else
        command_result+="- 버전을 확인한 DNS 패키지: ${count}개"
    fi
    if [[ "$proc_error" == true ]]; then
        command_result+=$'\n- 확인한 named 프로세스: 확인 불가 (/proc 프로세스 이름 조회 실패)'
    else
        command_result+=$'\n'"- 확인한 named 프로세스: ${running}개"
        if [[ "$exe_error" == true ]]; then
            command_result+=$'\n- /usr/sbin/named와 일치 여부: 확인 불가 (실행 파일 조회 실패)'
        else
            command_result+=$'\n'"- /usr/sbin/named와 실행 파일이 일치하는 프로세스: ${matched}개"
        fi
    fi

    local service_state service_evidence
    read_linux_service_state dns
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state DNS
    else
        command_result+=$'\n'"$service_evidence"
    fi

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect '실제 named PID의 실행 파일과 설치 DNS 패키지·보안 권고를 대조하세요.' \
            /proc /usr/sbin/named /etc/named.conf
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
