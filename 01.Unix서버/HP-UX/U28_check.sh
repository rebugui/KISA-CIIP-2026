#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-28
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 접속 IP 및 포트 제한
# @Description : /etc/hosts.allow, hosts.deny 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_access_control_evidence() {
    local platform="$1" file rules
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="수집한 inetd.sec, 방화벽 및 TCP Wrappers 증적을 실제 수신 서비스와 기관의 허용 IP·포트 정책에 대조하세요."
    command_none "TCP Wrappers 설정 파일과 사용 가능한 필터 조회 도구 없음"
    command_result=""

    for file in "$@"; do
        if [[ -f "$file" ]] &&
           rules=$(command_exec awk '
               {
                   continued=more
                   sub(/#.*/, "")
                   more=($0 ~ /\\[[:space:]]*$/)
               }
               /[^[:space:]]/ {
                   # 서비스와 클라이언트만 표시한다. 대괄호 안의 IPv6 콜론은 구분자가 아니다.
                   n++
                   if (continued) {
                       printf "- %s:%d: 이어진 규칙 (전체 내용은 참고 줄 참조)\n", FILENAME, NR
                       next
                   }
                   bracket=fields=0
                   for (i=1; i<=length($0); i++) {
                       c=substr($0,i,1)
                       if (c=="[") bracket=1
                       if (c=="]") bracket=0
                       if (c==":" && !bracket && ++fields==2) break
                   }
                   line=substr($0,1,i-1)
                   sub(/[[:space:]]+$/, "", line)
                   printf "- %s:%d: %s\n", FILENAME, NR, line
               }
               END { print n+0 }
           ' "$file" 2>/dev/null); then
            command_result+="- $file: 주석 제외 ${rules##*$'\n'}줄"$'\n'
            if [[ "$rules" == *$'\n'* ]]; then
                command_result+="${rules%$'\n'*}"$'\n'
            fi
        elif [[ -e "$file" || -L "$file" ]]; then
            command_result+="- $file: 조회 불가"$'\n'
        else
            command_result+="- $file: 파일 없음"$'\n'
        fi
    done

    # 가이드가 HP-UX에 정한 설정이다. 저장된 규칙만 보여 주고 적용 여부는 판단하지 않는다.
    for file in /var/adm/inetd.sec /etc/ipf/ipf.conf; do
        if [[ -f "$file" ]] &&
           rules=$(command_exec awk '
               /^[[:space:]]*(#|$)/ { next }
               { n++; sub(/^[[:space:]]+/, ""); printf "- %s:%d: %s\n", FILENAME, NR, $0 }
               END { print n+0 }
           ' "$file" 2>/dev/null); then
            command_result+="- $file (저장된 설정): 주석 제외 ${rules##*$'\n'}줄"$'\n'
            if [[ "$rules" == *$'\n'* ]]; then
                command_result+="${rules%$'\n'*}"$'\n'
            fi
        elif [[ -e "$file" || -L "$file" ]]; then
            command_result+="- $file: 조회 불가"$'\n'
        elif unix_path_blocked "$file"; then
            command_result+="- $file: 확인 불가 (상위 디렉터리 접근 거부)"$'\n'
        else
            command_result+="- $file: 파일 없음"$'\n'
        fi
    done

    record_unix_native_filter_evidence "$platform"
    command_result="${command_result%$'\n'}"
}



ITEM_ID="U-28"
ITEM_NAME="접속 IP 및 포트 제한"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="허용한 호스트만 서비스를 사용하게하여 서비스 취약점을 이용한 외부자 공격을 방지하기 위함"
GUIDELINE_THREAT="허용할 호스트에 대한 IP 및 포트 제한이 적용되지 않을 경우, Telnet, FTP 같은 보안에 취약한 네트워크 서비스를 통하여 불법적인 접근 및 시스템 침해 사고가 발생할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정한 경우"
GUIDELINE_CRITERIA_BAD="접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="OS에 기본으로 제공하는 방화벽 애플리케이션이나 TCP Wrapper와 같은 호스트별 서비스 제한 애플리케이션을 사용하여 접근 허용 IP 등록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_access_control_evidence HP-UX /etc/hosts.allow /etc/hosts.deny

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_wrappers /etc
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
