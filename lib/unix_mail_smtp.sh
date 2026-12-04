#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_sendmail_privacy.sh"

read_unix_exim_acl() {
    local exim_command="$1" option="$2" result
    local query=("$exim_command" -bP "$option")
    local pattern="^${option}[[:space:]]*=[[:space:]]*([^[:space:]].*)?$"
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 5 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 5 "${query[@]}")
    fi
    if result=$(LC_ALL=C "${query[@]}" 2>/dev/null) && [[ "$result" =~ $pattern ]]; then
        if [[ -n "${BASH_REMATCH[1]-}" ]]; then
            printf '%s\n' '설정됨'
        else
            printf '%s\n' '미설정'
        fi
    else
        printf '%s\n' '조회 불가'
    fi
}

audit_unix_mail_relay() {
    local etc="$1" setting result deny early file maps rules exim_command
    local counts='^([0-9]+):([0-9]+)$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 SMTP 서비스별 승인 네트워크·인증·수신자 정책과 릴레이 제한을 대조하세요."
    command_executed="Postfix 기본 설정과 서비스별 재정의, Exim 수신자 ACL, Sendmail 접근 맵 선언 조회"
    command_result=""

    if command -v postconf >/dev/null 2>&1; then
        for setting in smtpd_relay_restrictions smtpd_recipient_restrictions; do
            if result=$(LC_ALL=C postconf -h "$setting" 2>/dev/null | awk '
                { gsub(/,/, " ") }
                {
                    for (i=1; i<=NF; i++) {
                        if ($i ~ /^(reject|defer)_unauth_destination$/) deny++
                        if ($i == "permit" && !deny) early++
                    }
                }
                END { printf "%d:%d", deny, early }
            ') && [[ "$result" =~ $counts ]]; then
                deny="${BASH_REMATCH[1]}"
                early="${BASH_REMATCH[2]}"
                command_result+="Postfix ${setting} 비인가 목적지 제한 ${deny}건, 제한 앞 무조건 허용 ${early}건"$'\n'
            else
                command_result+="Postfix ${setting} 조회 불가"$'\n'
            fi
        done
        if result=$(LC_ALL=C postconf -P 2>/dev/null | awk '
            /^[^[:space:]\/=]+\/[^[:space:]\/=]+\/(smtpd_relay_restrictions|smtpd_recipient_restrictions|mynetworks|relay_domains)[[:space:]]*=/ { count++ }
            END { print count+0 }
        '); then
            command_result+="Postfix 서비스별 릴레이 관련 재정의 ${result}건"$'\n'
        else
            command_result+="Postfix 서비스별 재정의 조회 불가"$'\n'
        fi
    fi

    if exim_command=$(command -v exim4 || command -v exim); then
        result=$(read_unix_exim_acl "$exim_command" acl_smtp_rcpt)
        command_result+="Exim SMTP 수신자 ACL ${result}"$'\n'
    fi

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^Kaccess[[:space:]]/ { maps++ }
            /^Scheck_rcpt([[:space:]]|$)/ { rules++ }
            END { printf "%d:%d", maps, rules }
        ' "$file" 2>/dev/null) && [[ "$result" =~ $counts ]]; then
            maps="${BASH_REMATCH[1]}"
            rules="${BASH_REMATCH[2]}"
            command_result+="Sendmail 접근 맵 선언 ${maps}건, check_rcpt 규칙 집합 ${rules}건"$'\n'
        else
            command_result+="Sendmail 기본 설정 조회 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 메일 서버의 릴레이 설정을 조회하지 못했습니다.}"
}

audit_unix_smtp_commands() {
    local etc="$1" result option file exim_command
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 SMTP 서비스별 EXPN·VRFY 제한과 적용 범위를 확인하세요."
    command_executed="Postfix VRFY 기본값과 서비스별 재정의, Exim 명령 ACL, Sendmail PrivacyOptions 조회"
    command_result=""

    if command -v postconf >/dev/null 2>&1; then
        if result=$(LC_ALL=C postconf -h disable_vrfy_command 2>/dev/null) &&
           [[ "$result" == yes || "$result" == no ]]; then
            command_result+="Postfix disable_vrfy_command=${result}"$'\n'
        else
            command_result+="Postfix VRFY 기본 설정 조회 불가"$'\n'
        fi
        if result=$(LC_ALL=C postconf -P 2>/dev/null | awk '
            /^[^[:space:]\/=]+\/[^[:space:]\/=]+\/disable_vrfy_command[[:space:]]*=/ {
                count++
                sub(/^[^=]+=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                if ($0 == "yes") disabled++
                else if ($0 == "no") enabled++
            }
            END { printf "%d건, 비활성 %d건, 활성 %d건", count, disabled, enabled }
        '); then
            command_result+="Postfix 서비스별 VRFY 재정의 ${result}"$'\n'
        else
            command_result+="Postfix 서비스별 VRFY 재정의 조회 불가"$'\n'
        fi
    fi

    if exim_command=$(command -v exim4 || command -v exim); then
        for option in acl_smtp_expn acl_smtp_vrfy; do
            result=$(read_unix_exim_acl "$exim_command" "$option")
            command_result+="Exim ${option} ${result}"$'\n'
        done
    fi

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(read_sendmail_privacy_policy "$file" smtp) && [[ "$result" != unknown ]]; then
            command_result+="Sendmail ${result}"$'\n'
        else
            command_result+="Sendmail 해석 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 SMTP 명령 제한 설정을 확인하지 못했습니다.}"
}
