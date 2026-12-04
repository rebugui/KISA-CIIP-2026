#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_ftp_access.sh"

read_unix_ftp_root_count() {
    local file="$1" format="$2"
    [[ -f "$file" ]] && LC_ALL=C awk -v format="$format" '
        format == "ftpusers" {
            sub(/#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        $0 == "root" { count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null
}

record_unix_ftp_pam_evidence() {
    local etc="$1" service="$2" file rules path count pam_conf matched=0 unresolved=0 observed=0
    for file in "$etc/pam.d/$service" "$etc/pam.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        observed=$((observed + 1))
        pam_conf=0
        [[ "$file" != "$etc/pam.conf" ]] || pam_conf=1
        if [[ -f "$file" ]] && rules=$(LC_ALL=C awk -v service="$service" -v pam_conf="$pam_conf" '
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
                if [[ "$path" == /* ]] && count=$(read_unix_ftp_root_count "$path" exact); then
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
        command_result+="vsftpd PAM 필수 root 차단 목록 ${matched}건, 목록 조회 불가 ${unresolved}건"$'\n'
    else
        command_result+="vsftpd의 기본 경로에서 PAM 정책 조회 불가"$'\n'
    fi
}

audit_unix_ftp_root() {
    local etc="$1" file count info enabled mode path label outcome service
    local no_root yes_root uses ignores
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스가 사용하는 인증 정책에서 root의 접속 차단을 확인하세요."
    command_executed="ftpusers, vsftpd 사용자 목록·PAM, ProFTPD RootLogin 설정 읽기 전용 조회"
    command_result=""

    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers" "$etc/inet/ftpusers"                 "$etc/ftpdusers" "$etc/vsftpd.ftpusers" "$etc/vsftpd/ftpusers"                 "$etc/pure-ftpd/ftpusers" "$etc/proftpd/ftpusers"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if count=$(read_unix_ftp_root_count "$file" ftpusers); then
            command_result+="FTP 차단 파일의 root 항목 ${count}건"$'\n'
        else
            command_result+="FTP 차단 파일 조회 불가"$'\n'
        fi
    done

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ ! -f "$file" ]] || ! info=$(read_unix_vsftpd_userlist "$file" "$etc/vsftpd.user_list"); then
            command_result+="vsftpd 설정 조회 불가"$'\n'
            continue
        fi
        IFS=' ' read -r enabled mode path <<< "$info"
        if [[ "$enabled" == disabled ]]; then
            command_result+="vsftpd 사용자 목록 비활성"$'\n'
        elif [[ "$enabled" == enabled && "$path" == /* ]] && count=$(read_unix_ftp_root_count "$path" exact); then
            if [[ "$mode" == allow ]]; then
                label="허용 목록"
                outcome="차단"
                if (( count > 0 )); then outcome="허용"; fi
            else
                label="차단 목록"
                outcome="미차단"
                if (( count > 0 )); then outcome="차단"; fi
            fi
            command_result+="vsftpd ${label} root 항목 ${count}건, 목록 기준 ${outcome}"$'\n'
        else
            command_result+="vsftpd 사용자 목록 또는 모드 확인 필요"$'\n'
        fi
        if service=$(LC_ALL=C awk '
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
            command_result+="vsftpd PAM 서비스 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && info=$(LC_ALL=C awk '
            tolower($1) == "rootlogin" && tolower($2) == "off" { no_root++ }
            tolower($1) == "rootlogin" && tolower($2) == "on" { yes_root++ }
            tolower($1) == "useftpusers" && tolower($2) == "on" { uses++ }
            tolower($1) == "useftpusers" && tolower($2) == "off" { ignores++ }
            END { print no_root+0, yes_root+0, uses+0, ignores+0 }
        ' "$file" 2>/dev/null); then
            read -r no_root yes_root uses ignores <<< "$info"
            command_result+="ProFTPD RootLogin Off ${no_root}건, On ${yes_root}건, UseFtpUsers On ${uses}건, Off ${ignores}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP root 접근 제한 설정을 확인하지 못했습니다.}"
}
