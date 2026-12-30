#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-28
# @Category    : Unix Server
# @Platform    : Debian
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
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done

    command_none "/etc/hosts.allow와 /etc/hosts.deny 파일이 없고 nft 명령도 없음"
    if command -v nft >/dev/null 2>&1 && nft_ruleset="$(command_exec nft list ruleset 2>/dev/null)"; then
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
        command_result+="- nftables 실행 규칙: 확인 불가 (nft 명령 없음 또는 조회 실패)"
    fi

    # iptables-legacy 규칙은 nft 결과에 나오지 않는다. 모듈을 새로 불러오지 않도록 이미 로드된 filter 테이블만 읽는다.
    local family tables save version
    for family in ip ip6; do
        command_result+=$'\n'"- ${family}tables(legacy) 입력 규칙: "
        tables="/proc/net/${family}_tables_names"
        if [[ -d /proc/net && ! -e "$tables" ]]; then
            command_result+="없음 (커널에 로드되지 않음)"
            continue
        elif ! tables="$(command_exec cat -- "$tables" 2>/dev/null)"; then
            command_result+="확인 불가 (로드된 테이블 조회 실패)"
            continue
        elif [[ $'\n'"$tables"$'\n' != *$'\nfilter\n'* ]]; then
            command_result+="없음 (로드된 filter 테이블 없음)"
            continue
        fi
        save="${family}tables-legacy-save"
        if ! type -P "$save" >/dev/null; then
            save="${family}tables-save"
            # nf_tables 방식의 명령은 legacy 규칙을 보여 주지 않는다.
            version="$(command_exec "${family}tables" -V 2>/dev/null)" && [[ "$version" != *nf_tables* ]] || save=""
        fi
        if [[ -z "$save" ]] || ! rows="$(command_exec "$save" -t filter 2>/dev/null)"; then
            command_result+="확인 불가 (filter 테이블이 있으나 legacy 명령이 없거나 조회 실패)"
            continue
        fi
        rules=0; details=""
        while IFS= read -r line; do
            case "$line" in
                ":INPUT "*) line="기본 정책 ${line#:INPUT }" ;;
                "-A INPUT "*) rules=$((rules+1)) ;;
                *) continue ;;
            esac
            ciip_display_name display "$line"
            details+=$'\n'"  - $display"
        done <<< "$rows"
        command_result+="${rules}개$details"
    done
    command_result+=$'\n- 확인 범위: 입력 체인에 직접 있는 규칙. 하위 체인은 실행 명령 결과의 전체 규칙에서 확인. firewall-cmd --list-all과 ufw status numbered는 실행하지 않음'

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
