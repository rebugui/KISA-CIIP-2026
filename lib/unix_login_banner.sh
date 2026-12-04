#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"
source "$(dirname "${BASH_SOURCE[0]}")/unix_ftp_banner.sh"
source "$(dirname "${BASH_SOURCE[0]}")/unix_mail_smtp.sh"

read_unix_warning_file() {
    local file="$1" pattern="$2" result
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        printf '%s' '없음'
    elif [[ ! -f "$file" || ! -r "$file" ]]; then
        printf '%s' '조회 불가'
    elif grep -qiE "$pattern" "$file" 2>/dev/null; then
        printf '%s' '경고 문구 확인'
    else
        result=$?
        if (( result == 1 )); then
            printf '%s' '경고 문구 확인 필요'
        else
            printf '%s' '조회 불가'
        fi
    fi
}

record_unix_auxiliary_banners() {
    local platform="$1" etc="$2" file result exim catalog=""
    local ftp_evidence
    [[ "$platform" != AIX ]] || catalog=/usr/lib/nls/msg/en_US/ftpd.cat
    ftp_evidence=$(
        audit_unix_ftp_banner "$platform" "$etc" "$catalog"
        printf '%s' "$command_result"
    )
    command_result+=$'\n'"${ftp_evidence}"

    for file in "$etc/default/telnetd" "$etc/security/login.cfg"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(banner|herald)[[:space:]]*=/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"${file##*/} BANNER·herald 선언 ${result}건"
        fi
    done
    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            /^O[[:space:]]+SmtpGreetingMessage[[:space:]]*=/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"Sendmail SMTP 인사말 선언 ${result}건"
        fi
    done
    if command -v postconf >/dev/null 2>&1; then
        if result=$(LC_ALL=C postconf -h smtpd_banner 2>/dev/null) && [[ -n "$result" ]]; then
            command_result+=$'\n'"Postfix SMTP 인사말 확인"
        else
            command_result+=$'\n'"Postfix SMTP 인사말 미설정 또는 조회 불가"
        fi
    fi
    if exim=$(command -v exim4 || command -v exim); then
        result=$(read_unix_exim_acl "$exim" smtp_banner)
        command_result+=$'\n'"Exim SMTP 인사말 ${result}"
    fi
    for file in "$etc/named.conf" "$etc/bind/named.conf"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            $1 == "version" { count++ }
            $1 == "include" { includes++ }
            END { printf "%d건, 포함 지시자 %d건", count, includes }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"BIND version 기본 파일 선언 ${result}"
        fi
    done
}

audit_unix_login_banner() {
    local platform="$1" etc="$2" file checker="" candidate issue motd remote banner result
    local ssh="설정 조회 불가" scoped=0 services=0 unknown=0
    local pattern='warning|unauthori[sz]ed|authorized (users|personnel) only|prohibited|경고|무단|접속.?금지'
    local daemons='(in[.])?(telnetd|ftpd)|vsftpd|proftpd|pure-ftpd|sendmail|smtpd|exim|exim4|master|named|named[0-9]+|unbound|dnsmasq|knotd|pdns_server'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로그온 시 실제 표시되는 경고 메시지를 서비스와 접속 조건별로 확인하세요."
    command_executed="로그온 파일, sshd -T, 서비스 프로세스·로컬 포트와 배너 설정 조회"

    issue=$(read_unix_warning_file "$etc/issue" "$pattern")
    motd=$(read_unix_warning_file "$etc/motd" "$pattern")
    remote=$(read_unix_warning_file "$etc/issue.net" "$pattern")
    file="$etc/ssh/sshd_config"
    if ! checker=$(command -v sshd); then
        for candidate in /usr/sbin/sshd /usr/local/sbin/sshd /opt/freeware/sbin/sshd; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -n "$checker" && -f "$file" ]] &&
       banner=$(LC_ALL=C "$checker" -T -f "$file" 2>/dev/null | awk '
           $1 == "banner" { sub(/^[^[:space:]]+[[:space:]]+/, ""); print }
       '); then
        case "$banner" in
            none|"") ssh="배너 미설정" ;;
            *$'\n'*) ssh="배너 해석 불가" ;;
            /*) ssh=$(read_unix_warning_file "$banner" "$pattern") ;;
            *) ssh="배너 해석 불가" ;;
        esac
    fi
    command_result="콘솔 issue ${issue}, motd ${motd}, SSH 배너 ${ssh}, Telnet 후보 issue.net ${remote}"
    if [[ -f "$file" ]]; then
        if result=$(LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            scoped="$result"
        else
            scoped=1
        fi
    fi
    if (( scoped > 0 )); then
        command_result+=$'\n'"SSH Include·Match 적용 범위 확인 필요"
    fi

    if result=$(count_unix_daemons "$daemons"); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    if result=$(count_unix_service_ports TCP '21|23|25|53|465|587|990'); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    if result=$(count_unix_service_ports UDP '53'); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    file="$etc/inetd.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            $1 ~ /^(telnet|ftp|smtp|submission|smtps|domain)(\/(tcp|udp)6?)?$/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            services=$((services + result))
        else
            unknown=$((unknown + 1))
        fi
    fi
    if [[ -e "$etc/xinetd.d" || -L "$etc/xinetd.d" ]]; then
        unknown=$((unknown + 1))
    fi
    command_result+=$'\n'"Telnet·FTP·SMTP·DNS 관련 서비스 근거 ${services}건, 조회 불가 또는 추가 확인 ${unknown}건"
    record_unix_auxiliary_banners "$platform" "$etc"

    if [[ "$issue" == "경고 문구 확인" && "$motd" == "경고 문구 확인" && "$ssh" == "경고 문구 확인" ]] &&
       (( scoped == 0 && services == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 콘솔과 SSH 배너에서 경고 문구가 확인되었고 기타 서비스의 활성 근거가 없습니다."
    fi
}
