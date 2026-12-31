#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-57
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : Ftpusers 파일 설정
# @Description : ftpusers 파일에 불필요한 계정 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1
command_log_start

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


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 FTP 데몬이 root 차단 목록을 실제로 사용하는지 확인하세요."
    local command_result=""
    local file count observed=0
    command_none "기본 경로에 ftpusers와 vsftpd 설정 파일이 없음"
    for file in /etc/ftpusers /etc/vsftpd/ftpusers /etc/pure-ftpd/ftpusers /etc/proftpd/ftpusers; do
        [[ -e "$file" || -L "$file" ]] || continue
        observed=$((observed + 1))
        command_read_files "$file"
        if [[ -f "$file" ]] && count="$(command_exec awk '
            { sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
            $0 == "root" { n++ }
            END { print n+0 }
        ' "$file" 2>/dev/null)"; then
            command_result+="- ${file} root 차단 항목: ${count}건"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    if (( observed == 0 )); then
        command_result+="- ftpusers 파일: 기본 경로에 없음"$'\n'
    fi
    if [[ -f /etc/pam.d/vsftpd ]] && count="$(command_exec awk '
        { sub(/#.*/, "") }
        $1 == "auth" && $2 ~ /^(required|requisite)$/ && $3 ~ /(^|\/)pam_listfile[.]so$/ {
            user=deny=file=0
            for (i=4;i<=NF;i++) {
                if ($i == "item=user") user=1
                if ($i == "sense=deny") deny=1
                if ($i == "file=/etc/ftpusers") file=1
            }
            if (user && deny && file) n++
        }
        END { print n+0 }
    ' /etc/pam.d/vsftpd 2>/dev/null)"; then
        command_result+="- vsftpd PAM의 /etc/ftpusers 차단 규칙: ${count}건"$'\n'
    fi
    local config userlist mode display
    for config in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$config" ]] || continue
        userlist="$(command_exec awk '
            /^[[:space:]]*userlist_(enable|deny|file)[[:space:]]*=/ {
                key=$0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
                sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]+$/, "")
                settings[key]=$0
            }
            END {
                if (settings["userlist_enable"] != "YES") exit
                deny=settings["userlist_deny"]
                if (deny == "") deny="YES"
                if (deny != "YES" && deny != "NO") print "?"
                else print deny ":" settings["userlist_file"]
            }
        ' "$config" 2>/dev/null)" || {
            command_result+="- $config 사용자 목록: 확인 불가 (설정 조회 실패)"$'\n'
            continue
        }
        case "$userlist" in
            YES:*) mode=거부 ;;
            NO:*) mode=허용 ;;
            "") command_result+="- $config 사용자 목록: 활성 설정 미확인"$'\n'; continue ;;
            *) command_result+="- $config 사용자 목록: 확인 불가 (userlist_deny 해석 실패)"$'\n'; continue ;;
        esac
        userlist="${userlist#*:}"
        ciip_display_name display "$userlist"
        command_result+="- $config 사용자 $mode 목록 (${display:-경로 미지정})"
        if [[ "$userlist" == /* && -f "$userlist" ]] &&
           count="$(command_exec awk '$0 == "root" { n++ } END { print n+0 }' "$userlist" 2>/dev/null)"; then
            command_result+="의 root 항목: ${count}건"$'\n'
        else
            command_result+=": root 포함 여부 확인 불가 (절대 경로 미지정 또는 파일 조회 실패)"$'\n'
        fi
    done
    local declaration
    for config in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        [[ -f "$config" ]] || continue
        if count=$(command_exec awk 'tolower($1) == "useftpusers" { print NR ":" $0 }' "$config" 2>/dev/null); then
            while IFS= read -r declaration; do
                [[ -n "$declaration" ]] || continue
                ciip_display_name display "$declaration"
                command_result+="- ProFTPD 참고: $config:$display"$'\n'
            done <<< "$count"
        else
            command_result+="- $config UseFtpUsers: 확인 불가"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"

    local service_state service_evidence
    read_linux_service_state ftp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state FTP
    else
        command_result+=$'\n'"$service_evidence"
        judge_vsftpd_root /etc/vsftpd.conf /etc/vsftpd.user_list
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
