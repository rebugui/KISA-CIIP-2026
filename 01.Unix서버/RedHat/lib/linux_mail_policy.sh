#!/bin/bash
# 실행 중인 표준 단일 인스턴스에만 로컬 설정을 연결한다.
linux_mail_product() {
    local comm name title pid line daemon="" postfix=0 sendmail=0 directory multi
    (( EUID == 0 )) || return 1
    command_processes
    for comm in /proc/[0-9]*/comm; do
        { IFS= read -r name < "$comm"; } 2>/dev/null || continue
        case "$name" in
            master)
                postfix=$((postfix + 1))
                # 옵션 전체를 보고서에 옮기지 않고 표준 기동 형식만 확인한다.
                command_exec LC_ALL=C awk -v RS='\0' '
                    NR==1 && /^\/usr\/(lib\/postfix\/sbin|libexec\/postfix)\/master$/ { found=1; next }
                    /^-[ws]$/ { next }
                    { other=1 }
                    END { exit !(found && !other) }
                ' "${comm%comm}cmdline" 2>/dev/null || return 1
                ;;
            smtpd)
                # Postfix가 접속마다 만드는 프로세스와 OpenSMTPD를 구분한다.
                [[ "${comm%comm}exe" -ef /usr/lib/postfix/sbin/smtpd || "${comm%comm}exe" -ef /usr/libexec/postfix/smtpd ]] || return 1
                ;;
            sendmail|sendmail-mta)
                command_read -0 "${comm%comm}cmdline"
                title=""
                { IFS= read -r -d '' title <"${comm%comm}cmdline"; } 2>/dev/null
                case "$title" in
                    "sendmail: "*"accepting connections"*) ;;
                    "sendmail: "*) continue ;;
                esac
                sendmail=$((sendmail + 1))
                pid="${comm%/comm}"; pid="${pid##*/}"
                if [[ "$title" == "sendmail: "* ]]; then
                    # 실행 중인 Sendmail은 표시 이름을 바꾸므로 기동 인수를 PID 파일에서 읽는다.
                    for title in /run/sendmail.pid /run/sendmail/mta/sendmail.pid; do
                        [[ -f "$title" ]] || continue
                        daemon=$(command_exec awk -v pid="$pid" 'NR==1 && $1 != pid { exit } NR==2 { print }' "$title" 2>/dev/null)
                        [[ -z "$daemon" ]] || break
                    done
                else
                    daemon=$(command_exec tr '\0' ' ' <"${comm%comm}cmdline" 2>/dev/null)
                fi
                ;;
            exim*|qmail-send|qmail-smtpd|opensmtpd) return 1 ;;
        esac
    done
    if (( postfix == 1 && sendmail == 0 )); then
        [[ -f /etc/postfix/main.cf && -r /etc/postfix/main.cf &&
           -f /etc/postfix/master.cf && -r /etc/postfix/master.cf ]] || return 1
        directory=$(command_exec postconf -h config_directory 2>/dev/null) &&
            [[ "$directory" == /etc/postfix ]] || return 1
        multi=$(command_exec postconf -h multi_instance_directories 2>/dev/null) &&
            [[ -z "$multi" ]] || return 1
        printf Postfix
    elif (( postfix == 0 && sendmail == 1 )); then
        line=" $daemon "
        [[ "$line" =~ ^\ (/usr/(sbin|lib|lib/sm[.]bin)/)?sendmail(-mta|[.]sendmail)?(\ (-b[dD]|-q[0-9]+[smhdw]?|-Am|-L\ [A-Za-z0-9_-]+))+\ +$ &&
           "$line" =~ \ -b[dD]\  ]] || return 1
        [[ -f /etc/mail/sendmail.cf && -r /etc/mail/sendmail.cf &&
           ! -e /etc/sendmail.cf && ! -L /etc/sendmail.cf ]] || return 1
        printf Sendmail
    else
        return 1
    fi
}

linux_postsuper_policy() {
    local file="$1" directory metadata owner mode listing
    directory=$(command_exec postconf -h command_directory 2>/dev/null) &&
        [[ "$directory/postsuper" == "$file" && -f "$file" ]] || return 1
    metadata=$(command_exec stat -Lc '%u:%a' -- "$file" 2>/dev/null) &&
        [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4})$ ]] || return 1
    owner=${BASH_REMATCH[1]} mode=${BASH_REMATCH[2]}
    evidence+="- $file: 소유자 UID $owner, 권한 $mode"$'\n'
    if (( 8#$mode & 1 )); then
        violations=$((violations+1))
    elif [[ "$owner" != 0 ]] ||
         ! listing=$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null) ||
         [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
        evidence+="- $file: 소유자 또는 확장 ACL 확인 필요"$'\n'
        return 1
    fi
}

# U-48: Postfix는 EXPN을 제공하지 않으므로 VRFY 설정만 본다.
judge_smtp_commands() {
    local product setting overrides
    product=$(linux_mail_product) || return 0
    if [[ "$product" == Postfix ]]; then
        setting=$(command_exec postconf -h disable_vrfy_command 2>/dev/null) &&
            overrides=$(command_postconf_overrides vrfy 2>/dev/null) || return 0
        if [[ -n "$overrides" ]]; then
            command_result+=$'\n'"- master.cf: 서비스별 disable_vrfy_command 확인 필요"$'\n'"$overrides"
            return 0
        fi
        command_result+=$'\n'"- 실행 중인 Postfix의 disable_vrfy_command 적용값: $setting (EXPN은 제공하지 않음)"
    else
        # 여러 번 선언했거나 짧은 형식을 쓰면 적용값을 확정하지 않는다.
        setting=$(command_exec LC_ALL=C awk '
            /^Op/ { exit 1 }
            /^O[[:space:]]+PrivacyOptions[[:space:]]*=/ {
                if (seen++) exit 1
                sub(/^[^=]*=[[:space:]]*/, "")
                options=$0
                text="," tolower($0) ","
                gsub(/[[:space:]]/, "", text)
                blocked=(text ~ /,goaway,/ || (text ~ /,noexpn,/ && text ~ /,novrfy,/))
            }
            END { print (blocked ? "yes" : "no") " " options }
        ' /etc/mail/sendmail.cf 2>/dev/null) || return 0
        command_result+=$'\n'"- 실행 중인 Sendmail의 /etc/mail/sendmail.cf PrivacyOptions: ${setting#* }"
        setting="${setting%% *}"
    fi
    case "$setting" in
        yes)
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 ${product}에서 EXPN과 VRFY 명령이 제한되어 있습니다."
            ;;
        no)
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="실행 중인 ${product}에서 EXPN 또는 VRFY 명령이 제한되어 있지 않습니다."
            ;;
    esac
}
