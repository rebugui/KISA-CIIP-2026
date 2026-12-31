#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-56
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 하
# @Title       : FTP 서비스 접근 제어 설정
# @Description : /etc/ftpusers 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

record_unix_ftp_access_list() {
    local file="$1" label="$2" entries metadata file_status
    command_read_files "$file"
    if [[ -f "$file" ]] && entries=$(command_exec LC_ALL=C awk '
        /^[[:space:]]*#/ || !NF { next }
        { count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null) &&
       metadata=$(read_unix_file_metadata "$file") &&
       [[ "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        file_status="소유권·0640 기준 충족"
        if [[ "${BASH_REMATCH[2]}" != 0 ]] || (( (8#${BASH_REMATCH[1]} & ~0640) != 0 )); then
            file_status="소유권·0640 기준 미충족"
        elif ! unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
            file_status="확장 권한 또는 조회 상태 추가 확인 필요"
        fi
        command_result+="- ${label} ($file): 항목 ${entries}건, ${file_status}"$'\n'
    else
        command_result+="- ${label} ($file): 목록 또는 메타데이터 조회 불가"$'\n'
    fi
}

audit_unix_ftp_access() {
    local platform="$1" etc="$2" file result enabled mode list label host_allow host_deny user_rules
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 FTP 수신 서비스에 적용된 정책을 승인된 원본 IP·호스트 목록과 대조하세요."
    command_none "조회 가능한 FTP 접근 제어 파일과 필터 조회 도구 없음"
    command_result=""

    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers" "$etc/inet/ftpusers"                 "$etc/ftpdusers" "$etc/vsftpd.ftpusers" "$etc/vsftpd/ftpusers"; do
        [[ -e "$file" || -L "$file" ]] || continue
        record_unix_ftp_access_list "$file" "FTP 계정 차단 파일"
    done

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(read_unix_vsftpd_userlist "$file" "$etc/vsftpd.user_list"); then
            IFS=' ' read -r enabled mode list <<< "$result"
            if [[ "$enabled" == disabled ]]; then
                command_result+="- vsftpd 사용자 목록: 비활성"$'\n'
            elif [[ "$enabled" == enabled && "$list" == /* ]]; then
                label="차단 목록"
                [[ "$mode" != allow ]] || label="허용 목록"
                record_unix_ftp_access_list "$list" "vsftpd ${label}"
            else
                command_result+="- vsftpd 사용자 목록 설정: 확인 필요"$'\n'
            fi
        else
            command_result+="- vsftpd 설정: 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            { sub(/[[:space:]]*#.*/, ""); directive=tolower($1) }
            directive == "<limit" {
                login=(tolower($0) ~ /[[:space:]]login([[:space:]]|>)/)
                next
            }
            directive == "</limit>" { login=0; next }
            login && (directive ~ /^(allow|deny)(all|user|group)$/ ||
                      (directive ~ /^(allow|deny)$/ && tolower($2)=="from")) {
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
                print "  -", NR "행", $0
            }
            login && ((directive == "allow" && tolower($2) == "from") || directive == "allowall") { allowed++ }
            login && ((directive == "deny" && tolower($2) == "from") || directive == "denyall") { denied++ }
            login && directive ~ /^(allow|deny)(user|group)$/ { accounts++ }
            END { print allowed+0, denied+0, accounts+0 }
        ' "$file" 2>/dev/null); then
            read -r host_allow host_deny user_rules <<< "${result##*$'\n'}"
            command_result+="- ProFTPD LOGIN ($file)"$'\n'
            if [[ "$result" == *$'\n'* ]]; then command_result+="${result%$'\n'*}"$'\n'; fi
            command_result+="- ProFTPD LOGIN 호스트 허용: ${host_allow}건"$'\n'
            command_result+="- ProFTPD LOGIN 호스트 거부: ${host_deny}건"$'\n'
            command_result+="- ProFTPD LOGIN 계정·그룹 규칙: ${user_rules}건"$'\n'
        else
            command_result+="- ProFTPD 설정: 조회 불가"$'\n'
        fi
    done

    for file in "$etc/hosts.allow" "$etc/hosts.deny"; do
        [[ -e "$file" || -L "$file" ]] || continue
        command_read_files "$file"
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk -F: '
            /^[[:space:]]*#/ { next }
            tolower($1) ~ /(^|[[:space:],])(vsftpd|proftpd|pure-ftpd|ftpd|in[.]ftpd|all)([[:space:],]|$)/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+="- ${file##*/} FTP 관련 규칙 후보: ${result}건"$'\n'
        else
            command_result+="- TCP Wrappers 설정: 조회 불가"$'\n'
        fi
    done

    if [[ "$platform" == AIX && -f "$etc/ftpaccess.ctl" ]] &&
       result=$(command_exec LC_ALL=C awk '
           tolower($0) ~ /^[[:space:]]*(allow|deny)[[:space:]]*:/ { count++ }
           END { print count+0 }
       ' "$etc/ftpaccess.ctl" 2>/dev/null); then
        command_result+="- AIX ftpd 호스트 제어 선언: ${result}건"$'\n'
    fi
    record_unix_native_filter_evidence "$platform"
    command_result="${command_result%$'\n'}"
}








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


    local status inspection_summary command_result command_executed
    audit_unix_ftp_access Solaris /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris ftp /etc
    apply_unix_service_state FTP

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_ftp_lists /etc/passwd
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
