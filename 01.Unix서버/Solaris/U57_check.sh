#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-57
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : Ftpusers 파일 설정
# @Description : ftpusers 파일에 불필요한 계정 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

read_unix_ftp_root_count() {
    local file="$1" format="$2" list_type="$3" rows display
    ciip_display_name display "$file"
    command_result+="- $list_type ($display)"$'\n'
    command_read_files "$file"
    [[ -f "$file" ]] && rows=$(command_exec LC_ALL=C awk -v format="$format" '
        format == "ftpusers" {
            sub(/#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        $0 == "root" { print "  -", NR "행 root"; count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null) || return 1
    count="${rows##*$'\n'}"
    if [[ "$rows" == *$'\n'* ]]; then command_result+="${rows%$'\n'*}"$'\n'; fi
    return 0
}

record_unix_ftp_pam_evidence() {
    local etc="$1" service="$2" file rules path count pam_conf matched=0 unresolved=0 observed=0
    for file in "$etc/pam.d/$service" "$etc/pam.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        observed=$((observed + 1))
        pam_conf=0
        [[ "$file" != "$etc/pam.conf" ]] || pam_conf=1
        if [[ -f "$file" ]] && rules=$(command_exec LC_ALL=C awk -v service="$service" -v pam_conf="$pam_conf" '
            { sub(/#.*/, "") }
            pam_conf && $1 != service { next }
            {
                offset=pam_conf
                if ($(1+offset) !~ /^(auth|account)$/ ||
                    $(2+offset) !~ /^(required|requisite)$/ ||
                    $(3+offset) !~ /(^|\/)pam_listfile[.]so$/) next
                user=deny=0
                file=""
                for (i=4+offset;i<=NF;i++) {
                    if ($i == "item=user") user=1
                    if ($i == "sense=deny") deny=1
                    if ($i ~ /^file=\//) file=substr($i,6)
                }
                if (user && deny) print (file == "" ? "?" : file)
            }
        ' "$file" 2>/dev/null); then
            while IFS= read -r path; do
                [[ -n "$path" ]] || continue
                if [[ "$path" == /* ]] && read_unix_ftp_root_count "$path" exact "PAM 차단 목록"; then
                    if (( count > 0 )); then matched=$((matched + 1)); fi
                else
                    unresolved=$((unresolved + 1))
                fi
            done <<< "$rules"
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if (( observed > 0 )); then
        command_result+="- vsftpd PAM 필수 root 차단 목록: ${matched}건"$'\n'
        command_result+="- 목록 조회 불가: ${unresolved}건"$'\n'
    else
        command_result+="- vsftpd PAM 정책: 기본 경로에 파일 없음"$'\n'
    fi
}

audit_unix_ftp_root() {
    local etc="$1" file count info enabled mode path label outcome service
    local no_root yes_root uses ignores
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스가 사용하는 인증 정책에서 root의 접속 차단을 확인하세요."
    command_none "기본 경로에 읽을 수 있는 FTP 설정 파일 없음"
    command_result=""

    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers" "$etc/inet/ftpusers"                 "$etc/ftpdusers" "$etc/vsftpd.ftpusers" "$etc/vsftpd/ftpusers"                 "$etc/pure-ftpd/ftpusers" "$etc/proftpd/ftpusers"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if read_unix_ftp_root_count "$file" ftpusers "FTP 차단 목록"; then
            command_result+="- FTP 차단 파일의 root 항목: ${count}건 ($file)"$'\n'
        else
            command_result+="- FTP 차단 파일 ($file): 조회 불가"$'\n'
        fi
    done

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ ! -f "$file" ]] || ! info=$(read_unix_vsftpd_userlist "$file" "$etc/vsftpd.user_list"); then
            command_result+="- vsftpd 설정: 조회 불가"$'\n'
            continue
        fi
        IFS=' ' read -r enabled mode path <<< "$info"
        if [[ "$enabled" == disabled ]]; then
            command_result+="- vsftpd 사용자 목록: 비활성"$'\n'
        elif [[ "$enabled" == enabled && "$path" == /* ]] && read_unix_ftp_root_count "$path" exact "vsftpd 사용자 목록"; then
            if [[ "$mode" == allow ]]; then
                label="허용 목록"
                outcome="차단"
                if (( count > 0 )); then outcome="허용"; fi
            else
                label="차단 목록"
                outcome="미차단"
                if (( count > 0 )); then outcome="차단"; fi
            fi
            command_result+="- vsftpd ${label} root 항목: ${count}건"$'\n'
            command_result+="- 목록 기준: ${outcome}"$'\n'
        else
            command_result+="- vsftpd 사용자 목록 또는 모드: 확인 필요"$'\n'
        fi
        if service=$(command_exec LC_ALL=C awk '
            /^[[:space:]]*pam_service_name[[:space:]]*=/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                if ($0 !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || (seen && name != $0)) invalid=1
                seen=1
                name=$0
            }
            END { if (invalid) exit 1; print (seen ? name : "ftp") }
        ' "$file" 2>/dev/null); then
            record_unix_ftp_pam_evidence "$etc" "$service"
        else
            command_result+="- vsftpd PAM 서비스 설정: 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && info=$(command_exec LC_ALL=C awk '
            tolower($1) ~ /^(rootlogin|useftpusers)$/ && tolower($2) ~ /^(on|off)$/ { print "  -", NR "행", $1, $2 }
            tolower($1) == "rootlogin" && tolower($2) == "off" { no_root++ }
            tolower($1) == "rootlogin" && tolower($2) == "on" { yes_root++ }
            tolower($1) == "useftpusers" && tolower($2) == "on" { uses++ }
            tolower($1) == "useftpusers" && tolower($2) == "off" { ignores++ }
            END { print no_root+0, yes_root+0, uses+0, ignores+0 }
        ' "$file" 2>/dev/null); then
            read -r no_root yes_root uses ignores <<< "${info##*$'\n'}"
            command_result+="- ProFTPD ($file)"$'\n'
            if [[ "$info" == *$'\n'* ]]; then command_result+="${info%$'\n'*}"$'\n'; fi
            command_result+="- ProFTPD RootLogin Off: ${no_root}건"$'\n'
            command_result+="- ProFTPD RootLogin On: ${yes_root}건"$'\n'
            command_result+="- ProFTPD UseFtpUsers On: ${uses}건"$'\n'
            command_result+="- ProFTPD UseFtpUsers Off: ${ignores}건"$'\n'
        else
            command_result+="- ProFTPD 설정: 조회 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- FTP root 접근 제한 설정: 기본 경로에 파일 없음}"
}




ITEM_ID="U-57"
ITEM_NAME="Ftpusers 파일 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="root 계정의 FTP 직접 접속을 제한하여 root 비밀번호 정보 노출을 방지하기 위함"
GUIDELINE_THREAT="FTP 서비스에 root 계정으로 접근할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 관리자 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="root 계정 접속을 차단한 경우"
GUIDELINE_CRITERIA_BAD="root 계정 접속을 허용한 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 root 계정으로 직접 접속할 수 없도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_ftp_root /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris ftp /etc
    apply_unix_service_state FTP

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
