#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-56
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : FTP 서비스 접근 제어 설정
# @Description : FTP 접속 원본의 IP 주소·호스트 제한 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
command_log_start

ITEM_ID="U-56"
ITEM_NAME="FTP 서비스 접근 제어 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="접근 권한이 없는 비인가자의 접근을 통제하기 위함"
GUIDELINE_THREAT="FTP 서비스의 접근 제한 설정이 적절하지 않을 경우, 인증 절차 없이 비인가자가 디렉터리나 파일에 접근할 수 있어 중요 파일 변조 및 유출을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="특정 IP 주소 또는 호스트에서만 FTP 서버에 접속할 수 있도록 접근 제어 설정을 적용한 경우"
GUIDELINE_CRITERIA_BAD="FTP 서버에 접근 제어 설정을 적용하지 않은 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 접근 제어 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 FTP 수신 주소와 방화벽·서버 접근 정책을 승인된 원본 IP 또는 호스트 목록과 대조하세요."
    local command_result=""
    local file count rules
    for file in /etc/hosts.allow /etc/hosts.deny; do
        [[ -f "$file" ]] || continue
        command_read_files "$file"
        if count="$(command_exec awk -F: '
            /^[[:space:]]*#/ { next }
            $1 ~ /(^|[[:space:],])(vsftpd|proftpd|pure-ftpd|ftpd|in[.]ftpd|ALL)([[:space:],]|$)/ { n++ }
            END { print n+0 }
        ' "$file" 2>/dev/null)"; then
            command_result+="- ${file} FTP 관련 데몬 규칙: ${count}행"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    local config line display
    for config in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        if [[ -f "$config" ]] &&
           count="$(command_exec awk '
               /^[[:space:]]*#/ { next }
               {
                   line=tolower($0)
                   sub(/[[:space:]]*#.*/, "", line)
                   directive=tolower($1)
               }
               line ~ /^[[:space:]]*<limit[[:space:]]/ {
                   login=(line ~ /[[:space:]]login([[:space:]]|>)/)
                   next
               }
               line ~ /^[[:space:]]*<[/]limit[[:space:]]*>/ { login=0; next }
               login && directive == "order" {
                   orders=orders "\n" NR ":" $0
               }
               login && directive ~ /^(allow|deny|allowall|denyall)$/ {
                   rows=rows "\n" NR ":" $0
               }
               directive ~ /^(allow|deny|allowall|denyall)$/ {
                   total++
                   if (login && directive ~ /^allow/) allowed++
                   if (login && directive ~ /^deny/) denied++
               }
               END { printf "%d:%d:%d%s%s", total, allowed, denied, rows, orders }
           ' "$config" 2>/dev/null)" &&
           [[ "${count%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            command_result+="- ProFTPD 접근 제어 지시자 ($config): ${BASH_REMATCH[1]}건 (LOGIN 허용 ${BASH_REMATCH[2]}건, LOGIN 거부 ${BASH_REMATCH[3]}건)"$'\n'
            while IFS= read -r line; do
                [[ "$line" =~ ^[0-9]+:[[:space:]]*[A-Za-z] ]] || continue
                ciip_display_name display "$line"
                if [[ "$line" =~ ^[0-9]+:[[:space:]]*[Oo] ]]; then
                    command_result+="- LOGIN 적용 순서: $config:$display"$'\n'
                else
                    command_result+="  - $config:$display (LOGIN)"$'\n'
                fi
            done <<< "$count"
        elif [[ -f "$config" ]]; then
            command_result+="- ProFTPD 접근 제어 지시자 ($config): 확인 불가 (설정 조회 실패)"$'\n'
        fi
    done
    local lists=(/etc/vsftpd.user_list /etc/vsftpd/user_list /etc/ftpusers /etc/vsftpd/ftpusers)
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] || continue
        if count=$(command_exec awk '/^[[:space:]]*userlist_(enable|deny|file)[[:space:]]*=/ { print NR ":" $0 }' "$file" 2>/dev/null); then
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                ciip_display_name display "$line"
                command_result+="- vsftpd 계정 제한 참고: $file:$display"$'\n'
                if [[ "$line" =~ userlist_file=(/[^[:space:]]+) && " ${lists[*]} " != *" ${BASH_REMATCH[1]} "* ]]; then
                    lists+=("${BASH_REMATCH[1]}")
                fi
            done <<< "$count"
        else
            command_result+="- $file 계정 제한: 확인 불가"$'\n'
        fi
    done
    local metadata
    for file in "${lists[@]}"; do
        ciip_display_name display "$file"
        command_result+="- 계정 목록 참고 ($display): "
        if [[ -f "$file" ]] && metadata=$(command_exec stat -Lc '소유자 UID %u, 권한 %a' -- "$file" 2>/dev/null); then
            command_result+="파일 있음 ($metadata)"$'\n'
        elif [[ ! -e "$file" && ! -L "$file" && ( ( -d "${file%/*}" && -x "${file%/*}" ) ||
                ( "${file%/*}" == /etc/vsftpd && -x /etc && ! -e /etc/vsftpd && ! -L /etc/vsftpd ) ) ]]; then
            command_result+="파일 없음"$'\n'
        else
            command_result+="확인 불가"$'\n'
        fi
    done
    if rules="$(command_exec nft list ruleset 2>/dev/null)"; then
        count="$(awk '/^[[:space:]]*type[[:space:]].*hook[[:space:]]+input([[:space:];]|$)/ { n++ } END { print n+0 }' <<< "$rules")"
        command_result+="- nftables input 훅 선언: ${count}개"
    else
        command_result+="- nftables 실행 규칙: 확인 불가 (nft 조회 실패)"
    fi

    local service_state service_evidence
    read_linux_service_state ftp
    local config_details="$command_result"
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state FTP
    fi
    command_result="$service_evidence"$'\n'"$config_details"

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
