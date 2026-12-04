#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_inet_services.sh"

audit_unix_ftp_transport() {
    local platform="$1" etc="$2" file result configs=0

    audit_unix_inet_services "$platform" ftp "$etc/inetd.conf" "$etc/xinetd.d"
    command_executed+=" 및 FTP 제품별 TLS 옵션을 읽기 전용으로 조회"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*(ssl_enable|force_local_logins_ssl|force_local_data_ssl|anonymous_enable|allow_anon_ssl|force_anon_logins_ssl|force_anon_data_ssl)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=/, "", value)
                sub(/^[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (value !~ /^(YES|NO)$/ || (key in values && values[key] != value)) values[key]="확인 필요"
                else values[key]=value
            }
            END {
                count=split("ssl_enable force_local_logins_ssl force_local_data_ssl anonymous_enable allow_anon_ssl force_anon_logins_ssl force_anon_data_ssl", keys)
                for (i=1; i<=count; i++)
                    printf "%s%s=%s", (i==1 ? "" : ", "), keys[i], (keys[i] in values ? values[keys[i]] : "미선언")
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"vsftpd ${result}"
        else
            command_result+=$'\n'"vsftpd TLS 설정 조회 불가"
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            tolower($1) == "tlsengine" && tolower($2) == "on" { engine++ }
            tolower($1) == "tlsrequired" {
                if (tolower($2) == "on") required++
                else if (tolower($2) == "off") optional++
                else conditional++
            }
            END {
                printf "TLSEngine On %d건, TLSRequired On %d건, Off %d건, 기타 %d건",
                    engine, required, optional, conditional
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"ProFTPD ${result}"
        else
            command_result+=$'\n'"ProFTPD TLS 설정 조회 불가"
        fi
    done

    file="$etc/pure-ftpd/conf/TLS"
    if [[ -e "$file" || -L "$file" ]]; then
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk 'NF { print $1 }' "$file" 2>/dev/null) &&
           [[ "$result" =~ ^[0-3]$ ]]; then
            command_result+=$'\n'"Pure-FTPd TLS=${result}"
        else
            command_result+=$'\n'"Pure-FTPd TLS 설정 조회 불가"
        fi
    fi

    if [[ "$platform" == AIX && ( -e "$etc/ftpd.cnf" || -L "$etc/ftpd.cnf" ) ]]; then
        configs=$((configs + 1))
        if [[ -f "$etc/ftpd.cnf" ]] && result=$(LC_ALL=C awk '
            $1 ~ /^(SSLv3|TLSv1([.][123])?|CIPHER_LIST)$/ { count++ }
            END { print count+0 }
        ' "$etc/ftpd.cnf" 2>/dev/null); then
            command_result+=$'\n'"AIX ftpd 프로토콜·암호군 설정 ${result}건"
        else
            command_result+=$'\n'"AIX ftpd TLS 설정 조회 불가"
        fi
    fi

    if [[ "$diagnosis_result" != GOOD ]] || (( configs > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 FTP 서비스가 계정 유형별 평문 로그인과 평문 데이터 전송을 차단하는지 확인하세요."
    fi
}
