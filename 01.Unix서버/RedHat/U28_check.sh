#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-28
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 접속 IP 및 포트 제한
# @Description : 허용할 호스트에 대한 접속 IP주소 제한 및 포트 제한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-28"
ITEM_NAME="접속 IP 및 포트 제한"
SEVERITY="(상)"

# 가이드라인 정보 (PDF 55페이지 내용 반영)
GUIDELINE_PURPOSE="허용한 호스트만 서비스를 사용하게하여 서비스 취약점을 이용한 외부자 공격을 방지하기 위함"
GUIDELINE_THREAT="허용할 호스트에 대한 IP 및 포트 제한이 적용되지 않을 경우, Telnet, FTP 같은 보안에 취약한 네트워크 서비스를 통하여 불법적인 접근 및 시스템 침해 사고가 발생할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정한 경우"
GUIDELINE_CRITERIA_BAD="접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="OS에 기본으로 제공하는 방화벽 애플리케이션이나 TCP Wrapper와 같은 호스트별 서비스 제한 애플리케이션을 사용하여 접근 허용 IP 등록 설정"

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 수신 서비스가 사용하는 방화벽·접근제어 정책을 기관의 허용 IP 및 포트 목록과 대조하세요."
    local command_result=""
    local file rules nft_ruleset rows line display details
    for file in /etc/hosts.allow /etc/hosts.deny; do
        if [[ -f "$file" ]] &&
           rows="$(command_exec awk '{ sub(/#.*/, "") } /[^[:space:]]/ { print }' "$file" 2>/dev/null)"; then
            rules=0; details=""
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                ciip_display_name display "$line"
                details+=$'\n'"  - $display"
                rules=$((rules+1))
            done <<< "$rows"
            command_result+="- ${file} 유효 내용 행: ${rules}개$details"$'\n'
        elif [[ ! -e "$file" && ! -L "$file" && -x /etc ]]; then
            command_result+="- ${file}: 파일 없음"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패 또는 일반 파일 아님)"$'\n'
        fi
    done

    if nft_ruleset="$(command_exec nft list ruleset 2>/dev/null)"; then
        # 입력 훅별로 테이블·체인과 직접 연결된 규칙을 함께 표시한다.
        rows="$(awk '
            $1 == "table" { table=$2 " " $3 }
            $1 == "chain" { chain=$2 }
            /^[[:space:]]*type[[:space:]].*hook[[:space:]]+input([[:space:];]|$)/ {
                if (active) print ""
                printf "%s %s: %s", table, chain, $0
                active=1; next
            }
            active && $1 == "}" { print ""; active=0; next }
            active && NF { sub(/^[[:space:]]+/, ""); printf " | %s", $0 }
        ' <<< "$nft_ruleset")"
        rules=0; details=""
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            ciip_display_name display "$line"
            details+=$'\n'"  - $display"
            rules=$((rules+1))
        done <<< "$rows"
        command_result+="- nftables input 훅 선언: ${rules}개$details"
    else
        command_result+="- nftables 실행 규칙: 확인 불가 (조회 종료코드 $?)"
    fi

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect '실제 방화벽의 입력 체인과 서비스별 TCP Wrappers 정책을 확인하세요.' \
            /etc/hosts.allow /etc/hosts.deny /etc/nftables /etc/firewalld
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
