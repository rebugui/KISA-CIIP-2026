#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-62
# @Category    : UNIX > 6. 로그 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (하)
# @Title       : 로그인 시 경고 메시지 설정
# @Description : 서버 접속 시 법적 책임 및 경고 문구가 포함된 배너 출력 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/linux_mail_policy.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_sshd_scope.sh" || exit 1

audit_linux_inet_services() {
    local names="$1" port_pattern="$2" daemon_pattern="$3"
    shift 3
    local services=("$@")
    diagnosis_result="GOOD"
    status="양호"
    inspection_summary="확인한 기본 설정과 서비스 상태에서 대상 서비스가 활성화되어 있지 않습니다."
    local service file config listeners
    local enabled=0 unresolved=0
    local inetd_enabled=0 inetd_numeric=0 xinetd_scope=0

    command_read_files /etc/inetd.conf /etc/xinetd.conf
    if [[ -e /etc/inetd.conf || -L /etc/inetd.conf ]]; then
        if [[ -f /etc/inetd.conf ]] && config="$(command_exec awk -v names="$names" -v ports="$port_pattern" -v daemons="$daemon_pattern" '
            /^[[:space:]]*#/ { next }
            {
                service = $1
                sub(/^.+:/, "", service)
                if (service ~ ("^(" names ")(/(tcp|udp)6?)?$")) n++
                else if (NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/ &&
                         service ~ /^[0-9]+$/ && (service + 0) ~ ("^(" ports ")$")) numeric++
                else if (daemons != "" && NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/) {
                    program = $6
                    sub(/^.*\//, "", program)
                    if (program == "tcpd" && NF >= 7) { program = $7; sub(/^.*\//, "", program) }
                    if (program ~ daemons) n++
                }
            }
            END { print n+0, numeric+0 }
        ' /etc/inetd.conf 2>/dev/null)"; then
            read -r inetd_enabled inetd_numeric <<< "$config"
            enabled=$((enabled + inetd_enabled))
            unresolved=$((unresolved + inetd_numeric))
        else
            unresolved=$((unresolved + 1))
        fi
    fi
    if [[ -e /etc/xinetd.conf || -L /etc/xinetd.conf ]]; then
        if [[ ! -f /etc/xinetd.conf ]] || ! xinetd_scope="$(command_exec awk -v names="$names" -v standard="/etc/xinetd.d" '
            { sub(/#.*/, "") }
            $1 == "include" { n++ }
            $1 == "includedir" {
                sub(/\/+$/, "", $2)
                if ($2 != standard) n++
            }
            $1 == "service" {
                sub(/\{$/, "", $2)
                if ($2 ~ ("^(" names ")$")) n++
            }
            END { print n+0 }
        ' /etc/xinetd.conf 2>/dev/null)"; then
            xinetd_scope=1
        fi
        unresolved=$((unresolved + xinetd_scope))
    fi
    local xinetd_disabled=" " xinetd_no=0 xinetd_running=0 tcp_only=0
    if [[ -f /etc/xinetd.conf ]]; then
        xinetd_disabled=" $(command_exec awk '
            { sub(/#.*/, "") }
            $1 == "defaults" { defaults=1 }
            defaults && $1 == "disabled" && ($2 == "=" || $2 == "+=") { for (i=3; i<=NF; i++) printf "%s ", $i }
            /}/ { defaults=0 }
        ' /etc/xinetd.conf 2>/dev/null) " || xinetd_disabled=" "
    fi
    # r 계열은 TCP 서비스이며 UDP 512~514는 다른 서비스이다.
    [[ "$port_pattern" != '512|513|514' ]] || tcp_only=1
    local directory_unresolved=0
    if [[ ! -x /etc ]] || { [[ -e /etc/xinetd.d || -L /etc/xinetd.d ]] &&
        [[ ! -d /etc/xinetd.d || ! -x /etc/xinetd.d ]]; }; then
        directory_unresolved=1
        unresolved=$((unresolved + 1))
    fi
    # 파일 이름이 아니라 /etc/xinetd.d의 모든 파일에서 service 구역 이름을 읽는다.
    local state_line state_name
    if (( ! directory_unresolved )); then
        for file in /etc/xinetd.d/*; do
            [[ -e "$file" || -L "$file" ]] || continue
            case "${file##*/}" in *.*|*~) continue ;; esac
            command_read_files "$file"
            if [[ -f "$file" ]] && config="$(command_exec awk -v names="$names" -v base="${file##*/}" -v services="${services[*]}" '
                BEGIN { n=split(services, list, " "); for (i=1; i<=n; i++) listed[list[i]]=1 }
                function wanted(name) { return name ~ ("^(" names ")$") || (name in listed) }
                function close_block() {
                    if (current != "" && wanted(current)) print current, (state == "" ? "?" : state)
                    current=""; state=""
                }
                { sub(/#.*/, "") }
                $1 == "service" { close_block(); current=tolower($2); sub(/[{]$/, "", current); blocks++; next }
                $1 ~ /^}/ { close_block(); next }
                tolower($0) ~ /^[[:space:]]*disable[[:space:]]*=/ {
                    value=$0
                    sub(/^[^=]*=/, "", value)
                    gsub(/[[:space:]]/, "", value)
                    state=(state == "" || state == tolower(value)) ? tolower(value) : "?"
                    if (!blocks) loose=state
                }
                END {
                    close_block()
                    if (!blocks && wanted(base)) print base, (loose == "" ? "?" : loose)
                }
            ' "$file" 2>/dev/null)"; then
                while read -r state_name state_line; do
                    case "$state_line" in
                        ""|yes) ;;
                        no)
                            if [[ "$xinetd_disabled" == *" $state_name "* ]]; then
                                :
                            elif [[ "$names" == telnet ]]; then
                                xinetd_no=$((xinetd_no + 1))
                            else
                                enabled=$((enabled + 1))
                            fi
                            ;;
                        *) unresolved=$((unresolved + 1)) ;;
                    esac
                done <<< "$config"
            else
                unresolved=$((unresolved + 1))
            fi
        done
    fi
    local configured=$enabled
    for service in "${services[@]}"; do
        local state_rc=0
        command_exec systemctl is-active --quiet "$service.service" "$service.socket" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) enabled=$((enabled + 1)) ;;
            3|4|127) ;;
            *) if [[ -n "$daemon_pattern" && -r /proc/1/comm ]]; then command_read /proc/1/comm; fi
               if [[ -z "$daemon_pattern" || ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then unresolved=$((unresolved + 1)); fi ;;
        esac
    done

    local process_file process_name
    banner_daemon=""
    if [[ -n "$daemon_pattern" && -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" =~ $daemon_pattern ]]; then
                if [[ -z "$banner_daemon" ]]; then banner_daemon="$process_name"; else banner_daemon=mixed; fi
                enabled=$((enabled + 1))
            fi
        done
    fi

    if (( xinetd_no > 0 )) && [[ -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" == xinetd ]]; then
                xinetd_running=1
            fi
        done
    fi

    local ports=0 port_error=""
    if listeners="$(command_exec ss -H -tuln 2>/dev/null)"; then
        if ! ports="$(awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '!(tcp_only && $1 ~ /^udp/) && $5 ~ (":(" ports ")$") { n++ } END { print n+0 }' <<< "$listeners")" || [[ ! "$ports" =~ ^[0-9]+$ ]]; then
            ports=0
            port_error="확인 불가 (ss 출력 집계 실패)"
            unresolved=$((unresolved + 1))
        fi
    elif [[ -r /proc/net/tcp && -r /proc/net/udp ]]; then
        local -a tables=(/proc/net/tcp /proc/net/udp)
        for file in /proc/net/tcp6 /proc/net/udp6; do
            [[ ! -r "$file" ]] || tables+=("$file")
        done
        if ! ports="$(command_exec awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '
            function hex_to_dec(value,    i, digit, sum) {
                value=toupper(value)
                for (i=1; i<=length(value); i++) {
                    digit=index("0123456789ABCDEF", substr(value,i,1))-1
                    if (digit < 0) return -1
                    sum=sum*16+digit
                }
                return sum
            }
            tcp_only && FILENAME ~ /udp6?$/ { next }
            FNR > 1 && ($4 == "0A" || (FILENAME ~ /udp6?$/ && $3 ~ /^0+:0000$/)) {
                split($2, address, ":")
                if (hex_to_dec(address[2]) ~ ("^(" ports ")$")) n++
            }
            END { print n+0 }
        ' "${tables[@]}" 2>/dev/null)"; then
            ports=0
            port_error="확인 불가 (ss 및 /proc/net 조회 실패)"
            unresolved=$((unresolved + 1))
        fi
    else
        port_error="확인 불가 (ss 실패, /proc/net 접근 불가)"
        unresolved=$((unresolved + 1))
    fi
    # 중지된 xinetd의 telnet 설정은 서비스를 제공하지 않는다. 확인할 수 없으면 수동진단.
    if (( xinetd_no > 0 )); then
        if (( xinetd_running )); then
            enabled=$((enabled + xinetd_no))
        elif (( EUID != 0 || ports > 0 )) || [[ ! -r /proc/self/comm ]]; then
            unresolved=$((unresolved + xinetd_no))
        fi
    fi
    command_result="활성 근거 ${enabled}건, 확인이 필요한 설정 ${unresolved}건, 기본 포트(${port_pattern//|/, }) 수신 ${port_error:-${ports}건}"
    if (( directory_unresolved )); then
        command_result+=" / /etc/xinetd.d 경로 접근 불가: 디렉터리 검색 권한과 설정 파일 확인 필요"
    fi
    if (( inetd_numeric > 0 )); then
        command_result+=" / inetd 숫자 포트의 서비스 확인 필요"
    fi
    if (( xinetd_scope > 0 )); then
        command_result+=" / xinetd 추가 설정 범위 확인 필요"
    fi
    if (( configured || unresolved || xinetd_no || EUID != 0 )); then banner_daemon=""; fi
    if (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="대상 서비스가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( unresolved > 0 || ports > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="대상 서비스의 실제 설정 또는 기본 포트를 사용 중인 서비스를 확인하세요."
    fi

}


ITEM_ID="U-62"
ITEM_NAME="로그인 시 경고 메시지 설정"
SEVERITY="(하)"

GUIDELINE_PURPOSE="비인가자들에게 서버에 대한 불필요한 정보를 제공하지 않고, 서버 접속 시 관계자만 접속해야한다는 경각심을 심어 주기 위함"
GUIDELINE_THREAT="로그온 시 경고 메시지가 설정되어 있지 않을 경우, 기본 설정 값엔 서버 OS 버전 및 서비스 버전이 비인가자에게 노출되어 해당 정보를 통해 서비스의 취약점을 이용하여 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정된 경우"
GUIDELINE_CRITERIA_BAD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="Telnet,FTP,SMTP,DNS 서비스를 사용하는 경우 설정 파일을 통해 로그온 시 경고 메시지 설정"


# Warning·경고만으로는 정기 점검 안내와 접근 제한을 구분할 수 없다.
BANNER_WARNING_PATTERN='unauthori[sz]ed|authori[sz]ed (users?|personnel|access|use) only|prohibited'
BANNER_WARNING_PATTERN+='|(restricted to|only) authori[sz]ed (users?|personnel|persons?|access|use)([[:space:][:punct:]]|$)|무단|(접속|접근)(을|를)?[[:space:]]*금(지|합)'
BANNER_WARNING_PATTERN+='|(허가|인가)(된|받은)[[:space:]]*(사용자|관계자)만($|(이)?[[:space:]])|불법.*처벌'

# Classify file evidence without exposing the message in the report.
banner_file_status() {
    local file="$1" result
    if [[ -L "$file" && ! -e "$file" || ! -x "${file%/*}/" ]]; then
        printf '%s' '조회 불가'
    elif [[ ! -e "$file" ]]; then
        printf '%s' '없음'
    elif [[ ! -f "$file" ]]; then
        printf '%s' '일반 파일 아님'
    else
        result=0
        command_exec grep -qiE "$BANNER_WARNING_PATTERN" "$file" 2>/dev/null || result=$?
        case "$result" in
            0) printf '%s' '경고 문구 확인' ;;
            1)
                if command_exec grep -q '[^[:space:]]' "$file" 2>/dev/null; then
                    printf '%s' '경고 문구 확인 필요'
                elif (( $? == 1 )); then
                    printf '%s' '없음'
                else
                    printf '%s' '조회 불가'
                fi ;;
            *) printf '%s' '조회 불가' ;;
        esac
    fi
}

audit_banner_service() {
    local label="$1"
    shift
    audit_linux_inet_services "$@"
    if [[ "$diagnosis_result" != GOOD ]]; then
        service_checks=$((service_checks + 1))
        service_targets=$((service_targets + 1))
    fi
    service_evidence+=$'\n'"- ${label} 서비스: ${command_result}"
}

# GNU inetutils-telnetd does not use /etc/issue.net for its built-in greeting.
telnet_banner_evidence() {
    local config=/etc/inetd.conf package modes mode
    [[ -e "$config" ]] || return 0
    package=$(command_exec dpkg-query -W -f='${db:Status-Status}' inetutils-telnetd 2>/dev/null)
    if [[ ! -f "$config" ]] || ! modes=$(command_exec awk -v gnu="$package" '
        /^[[:space:]]*#/ { next }
        {
            service = $1
            sub(/^.+:/, "", service)
            if (service !~ /^telnet(\/tcp6?)?$/) next
            if (gnu != "installed" || !($6 == "/usr/sbin/telnetd" ||
                 ($6 == "/usr/sbin/tcpd" && $7 == "/usr/sbin/telnetd"))) {
                print "unknown"
                next
            }
            hide=custom=other=0
            for (i=8; i<=NF; i++) {
                if ($i ~ /^#/) break
                if ($i == "-h" || $i == "--no-hostinfo") hide=1
                else if ($i ~ /^(-E|--exec-login)/) custom=1
                else other=1
            }
            if (custom) print "custom"
            else if (other) print "unknown"
            else if (hide) print "hidden"
            else print "default"
        }
    ' "$config" 2>/dev/null); then
        printf '\n- Telnet(inetd) 배너: 확인 불가 (설정 조회 실패)'
        return
    fi
    while IFS= read -r mode; do
        case "$mode" in
            default) printf '\n- Telnet(inetd) 배너: GNU 기본 호스트 인사말' ;;
            hidden) printf '\n- Telnet(inetd) 배너: GNU 호스트 인사말 숨김, 실제 경고 문구 검토 필요' ;;
            custom) printf '\n- Telnet(inetd) 배너: GNU 사용자 지정 로그인 프로그램의 경고 문구 검토 필요' ;;
            unknown) printf '\n- Telnet(inetd) 배너: 실제 배너 검토 필요' ;;
        esac
    done <<< "$modes"
}

# Use each running BIND instance's configuration and report counts only.
bind_banner_evidence() {
    local comm name config versions arg
    local -a args=()
    local count=0 warnings=0 missing=0 other=0 unresolved=0 index
    command_processes
    for comm in /proc/[0-9]*/comm; do
        if ! { IFS= read -r name < "$comm"; } 2>/dev/null || [[ "$name" != named ]]; then
            continue
        fi
        count=$((count + 1))
        args=()
        # RedHat BIND package default; explicit -c below always takes precedence.
        config=/etc/named.conf
        command_read -0 "${comm%/comm}/cmdline"
        if ! { while IFS= read -r -d '' arg || [[ -n "$arg" ]]; do args+=("$arg"); done < "${comm%/comm}/cmdline"; } 2>/dev/null || (( ${#args[@]} == 0 )); then
            unresolved=$((unresolved + 1))
            continue
        fi
        for ((index=1; index<${#args[@]}; index++)); do
            arg=${args[index]}
            case "$arg" in
                -t|-t?*) config=""; break ;;
                -c) config=${args[index+1]-}; index=$((index + 1)) ;;
                -c?*) config=${arg#-c} ;;
            esac
        done
        if [[ "$config" != /* || ! -f "$config" ]] ||
           ! versions=$(set -o pipefail; command_exec named-checkconf -p -x "$config" 2>/dev/null |
               awk '$1 == "version" { print }' 2>/dev/null); then
            unresolved=$((unresolved + 1))
        elif [[ -z "$versions" ]]; then
            missing=$((missing + 1))
        elif [[ "$versions" != *$'\n'* ]] && grep -qiE "$BANNER_WARNING_PATTERN" <<< "$versions"; then
            warnings=$((warnings + 1))
        else
            other=$((other + 1))
        fi
    done
    if [[ "${banner_daemon:-}" == named ]] && (( count == 1 && warnings == 1 )); then
        service_checks=$((service_checks-1))
    fi
    printf -v bind_line -- '- BIND 실행: %d개 (경고 문구 %d개, version 설정 없음 %d개, 문구 검토 필요 %d개, 조회 불가 %d개)' \
        "$count" "$warnings" "$missing" "$other" "$unresolved"
    if [[ $# == 0 ]]; then printf '%s' "$bind_line"; fi
}


# Read a standalone vsftpd instance's selected config and summarize its banner.
vsftpd_banner_status() {
    local config="$1" settings banner_file banner
    if [[ "$config" != /* || ! -f "$config" ]] ||
       ! settings=$(command_exec awk '
           /^banner_file=/ { file=substr($0, index($0, "=")+1) }
           /^ftpd_banner=/ { banner=substr($0, index($0, "=")+1) }
           END { print file; printf "%s", banner }
       ' "$config" 2>/dev/null); then
        printf '%s' '조회 불가'
        return
    fi

    if [[ "$settings" != *$'\n'* ]]; then
        banner_file="$settings"
        banner=""
    else
        banner_file=${settings%%$'\n'*}
        banner=${settings#*$'\n'}
    fi
    if [[ -n "$banner_file" ]]; then
        if [[ "$banner_file" == /* ]]; then
            printf '파일 배너 %s' "$(banner_file_status "$banner_file")"
        else
            printf '%s' '상대 경로 배너 파일 검토 필요'
        fi
    elif [[ -z "$banner" ]]; then
        printf '%s' '기본 인사말'
    elif grep -qiE "$BANNER_WARNING_PATTERN" <<< "$banner"; then
        printf '%s' '인라인 경고 문구 확인'
    else
        printf '%s' '인라인 문구 검토 필요'
    fi
}

vsftpd_banner_evidence() {
    local comm name result
    local -a args=()
    command_processes
    for comm in /proc/[0-9]*/comm; do
        if ! { IFS= read -r name < "$comm"; } 2>/dev/null || [[ "$name" != vsftpd ]]; then
            continue
        fi
        args=()
        command_read -0 "${comm%/comm}/cmdline"
        if ! { while IFS= read -r -d '' arg || [[ -n "$arg" ]]; do args+=("$arg"); done < "${comm%/comm}/cmdline"; } 2>/dev/null || (( ${#args[@]} == 0 )); then
            result="조회 불가"
        elif (( ${#args[@]} == 1 )); then
            result=$(vsftpd_banner_status /etc/vsftpd.conf)
        elif (( ${#args[@]} == 2 )) && [[ "${args[1]}" == /* ]]; then
            result=$(vsftpd_banner_status "${args[1]}")
        else
            result="사용자 지정 기동 인자 검토 필요"
        fi
        if [[ "$banner_daemon" == vsftpd && ( "$result" == '파일 배너 경고 문구 확인' || "$result" == '인라인 경고 문구 확인' ) ]]; then
            service_checks=$((service_checks-1))
            banner_daemon=""
        fi
        service_evidence+=$'\n'"- vsftpd FTP 배너: $result"
    done
}

# DisplayLogin paths can depend on the user and configuration context.
proftpd_banner_evidence() {
    local config directives directive path result
    local includes=0 configured=0
    for config in /etc/proftpd/proftpd.conf /etc/proftpd.conf; do
        [[ -e "$config" ]] || continue
        if [[ ! -f "$config" ]] || ! directives=$(command_exec awk '
            tolower($1) == "include" { print "include"; next }
            tolower($1) == "displaylogin" {
                sub(/^[[:space:]]*[^[:space:]]+/, "")
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
                print "display " $0
            }
        ' "$config" 2>/dev/null); then
            printf '\n- ProFTPD 표준 설정: 확인 불가 (조회 실패)'
            continue
        fi
        includes=0
        configured=0
        while IFS= read -r directive; do
            case "$directive" in
                include) includes=$((includes + 1)) ;;
                'display '*)
                    configured=$((configured + 1))
                    path=${directive#display }
                    if [[ "$path" == \"*\" ]]; then
                        path=${path:1:${#path}-2}
                    elif [[ "$path" == *[[:space:]]* ]]; then
                        path=""
                    fi
                    result="사용자 또는 설정 문맥 검토 필요"
                    if [[ "$path" == /* && "$path" != *%* ]]; then
                        result=$(banner_file_status "$path")
                    fi
                    printf '\n- ProFTPD DisplayLogin 파일: %s' "$result"
                    ;;
            esac
        done <<< "$directives"
        printf '\n- ProFTPD 표준 설정: DisplayLogin 선언 %d개, Include 선언 %d개' "$configured" "$includes"
    done
}

sendmail_banner_evidence() {
    local config="/etc/mail/sendmail.cf" banner result
    local debian_default='=$j Sendmail $v/$Z; $b; (No UCE/UBE) $?{client_addr}logging access from: ${client_name}(${client_resolve})-$_$.'
    [[ -e "$config" ]] || return 0
    if [[ ! -f "$config" ]] || ! banner=$(command_exec awk '
        /^O[[:space:]]+SmtpGreetingMessage[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, "")
            count++
            value=$0
        }
        /^De/ { legacy=1 }
        END {
            if (legacy || count > 1) exit 2
            if (count == 1) print "=" value
        }
    ' "$config" 2>/dev/null); then
        result="설정 조회 불가 또는 중복·레거시 설정 검토 필요"
    elif [[ -z "$banner" || "$banner" == '=$j Sendmail $v ready at $b' ||
            "$banner" == '=$j Sendmail $v/$Z; $b' || "$banner" == "$debian_default" ]]; then
        result="기본 인사말"
    elif [[ "$banner" != *'$'* ]] && grep -qiE "$BANNER_WARNING_PATTERN" <<< "${banner#=}"; then
        result="경고 문구 확인"
    else
        result="문구 검토 필요"
    fi
    if [[ "$mail_product" == Sendmail && "$result" == '경고 문구 확인' ]]; then service_checks=$((service_checks-1)); fi
    service_evidence+=$'\n'"- Sendmail 표준 설정 SMTP 배너: $result"
}

# Classify the standard SMTP banner separately from the recorded output.
smtp_banner_evidence() {
    local label="$1" banner defaults overrides
    local result="조회 불가"

    case "$label" in
        Postfix)
            command -v postconf >/dev/null 2>&1 || { smtp_evidence='- postconf: 명령 없음'; return 0; }
            if banner=$(command_exec postconf -h smtpd_banner 2>/dev/null) &&
               defaults=$(command_exec postconf -d -h smtpd_banner 2>/dev/null) &&
               overrides=$(command_postconf_overrides banner 2>/dev/null); then
                if grep -qE '/smtpd_banner[[:space:]]*=' <<< "$overrides"; then
                    smtp_evidence='- Postfix smtpd_banner: 서비스별 재정의 검토 필요'
                    return 0
                fi
                result="문구 검토 필요"
            fi
            ;;
        Exim)
            if [[ -z "$exim_command" ]]; then
                exim_command=exim4
                command -v exim4 >/dev/null 2>&1 || exim_command=exim
                command -v "$exim_command" >/dev/null 2>&1 || { smtp_evidence='- exim4·exim: 명령 없음'; return 0; }
            fi
            defaults='$smtp_active_hostname ESMTP Exim $version_number $tod_full'
            if banner=$(command_exec "$exim_command" -bP smtp_banner 2>/dev/null) && [[ "$banner" == 'smtp_banner = '* ]]; then
                banner=${banner#smtp_banner = }
                result="문구 검토 필요"
            fi
            ;;
    esac
    if [[ "$result" == '문구 검토 필요' ]]; then
        if [[ "$banner" == "$defaults" || ( "$label" == Postfix && "$banner" == '$myhostname ESMTP $mail_name (Debian/GNU)' ) ]]; then
            result="기본 인사말"
        elif [[ "$banner" != *'$'* ]] && grep -qiE "$BANNER_WARNING_PATTERN" <<< "$banner"; then
            result="경고 문구 확인"
        fi
    fi
    if [[ "$mail_product" == "$label" && "$result" == '경고 문구 확인' ]]; then service_checks=$((service_checks-1)); fi
    smtp_evidence="- $label 표준 설정 SMTP 배너: $result"
}


diagnose() {
    local status="" inspection_summary="" command_result=""
    local service_evidence="" service_checks=0 service_targets=0 banner_daemon="" bind_line="" mail_product=""
    local issue motd issue_net ssh_banner="" ssh_config ssh ssh_empty=0
    issue=$(banner_file_status /etc/issue)
    motd=$(banner_file_status /etc/motd)
    issue_net=$(banner_file_status /etc/issue.net)
    ssh="설정 조회 불가 또는 미설치"
    if command -v sshd >/dev/null 2>&1 && ssh_config=$(command_exec sshd -T 2>/dev/null); then
        ssh_banner=$(awk '$1 == "banner" { sub(/^[^[:space:]]+[[:space:]]+/, ""); print; exit }' <<< "$ssh_config")
        ssh="배너 미설정"
        if [[ -n "$ssh_banner" && "$ssh_banner" != none ]]; then
            ssh=$(banner_file_status "$ssh_banner")
        fi
    elif ! command -v sshd >/dev/null 2>&1; then
        ssh="sshd 명령 없음"
    fi

    audit_banner_service Telnet 'telnet' '23' '^(telnetd|in[.]telnetd)$' telnet telnetd
    service_evidence+="$(telnet_banner_evidence)"
    audit_banner_service FTP 'ftp' '21|990' '^(vsftpd|proftpd|pure-ftpd|in[.]ftpd|ftpd)$' ftp vsftpd proftpd pure-ftpd
    vsftpd_banner_evidence
    service_evidence+="$(proftpd_banner_evidence)"
    audit_banner_service SMTP 'smtp|submission|smtps' '25|465|587' '^(master|sendmail|exim|exim4)$' smtp postfix exim4 sendmail
    local smtp_product smtp_evidence exim_command=""
    if [[ "$banner_daemon" == master || "$banner_daemon" == sendmail ]]; then
        mail_product=$(linux_mail_product) || mail_product=""
    elif [[ "$banner_daemon" =~ ^(exim|exim4|mixed)$ ]] && exim_command=$(linux_exim_command); then
        mail_product=Exim
    fi
    for smtp_product in Postfix Exim; do
        smtp_evidence=""
        smtp_banner_evidence "$smtp_product"
        if [[ -n "$smtp_evidence" ]]; then
            service_evidence+=$'\n'"$smtp_evidence"
        fi
    done
    sendmail_banner_evidence
    audit_banner_service DNS 'domain' '53' '^(named|unbound|dnsmasq|knotd|pdns_server)$' bind9 named unbound dnsmasq knot pdns

    bind_banner_evidence collect
    service_evidence+=$'\n'"$bind_line"
    command_result="- /etc/issue: ${issue}"$'\n'"- /etc/motd: ${motd}"$'\n'"- /etc/issue.net(Telnet): ${issue_net}"
    command_result+=$'\n'"- SSH 배너: ${ssh}${service_evidence}"
    local ssh_requires_review=0
    if [[ -e /etc/ssh/sshd_config || -L /etc/ssh/sshd_config ]] || command -v sshd >/dev/null 2>&1; then
        if [[ "$ssh" != '경고 문구 확인' && "$ssh_banner" != none && "$ssh" != 없음 ]]; then
            ssh_requires_review=1
        elif ! ciip_sshd_scope /etc/ssh/sshd_config true; then
            # Match가 있으면 접속 조건에 따라 배너가 달라져 sshd -T 값만으로 판정할 수 없다.
            ssh_requires_review=1
            command_result+=$'\n'"- SSH Include·Match: 적용 범위 및 접속 조건별 배너 확인 필요"
        elif ! ciip_sshd_standard_launch; then
            ssh_requires_review=1
            command_result+=$'\n'"- 실행 중인 SSH: 표준 설정이 아닌 설정 파일이나 배너 인수를 쓰는지 확인 필요"
        elif [[ "$ssh_banner" == none || "$ssh" == 없음 ]]; then
            ssh_empty=1
            ssh_requires_review=1
        fi
    else
        ssh_empty=1
    fi

    # 로그인 화면에는 이 폴더의 문구도 나온다. 자동으로 만드는 motd.dynamic은 경고 문구가 있을 때만 센다.
    local banner_file banner_state banner_extra="" banner_display
    for banner_file in /{etc,run,usr/lib}/{motd,issue}.d/* /run/motd.dynamic; do
        [[ -f "$banner_file" || -L "$banner_file" && ! -e "$banner_file" ]] || continue
        banner_state=$(banner_file_status "$banner_file")
        [[ "$banner_state" != 없음 && ( "$banner_file" != /run/motd.dynamic || "$banner_state" == '경고 문구 확인' ) ]] || continue
        ciip_display_name banner_display "$banner_file"
        banner_extra+=$'\n'"- $banner_display: $banner_state"
    done
    command_result+="$banner_extra"

    if [[ "$issue" == '경고 문구 확인' && "$motd" == '경고 문구 확인' ]] &&
       (( service_checks == 0 && ssh_requires_review == 0 )) &&
       command -v ss >/dev/null 2>&1 && command_exec ss -H -tuln >/dev/null 2>&1; then
        diagnosis_result="GOOD"
        status="양호"
        if (( service_targets )); then
            inspection_summary="서버와 확인한 대상 서비스에 접근 경고 문구가 설정되어 있습니다."
        else
            inspection_summary="표준 서버 경고 문구를 확인했습니다. 확인 범위에서 추가 서비스 경고 문구 검토 대상이 발견되지 않았습니다."
        fi
    elif [[ "$issue" == 없음 && "$motd" == 없음 && "$issue_net" == 없음 && -z "$banner_extra" ]] &&
         (( ssh_empty && EUID == 0 && service_targets == 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="서버의 issue·motd·issue.net과 SSH 배너에 문구가 없습니다."
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="서버 및 사용 중인 서비스에 실제로 적용되는 경고 메시지를 항목별 증거와 함께 확인하세요."
    fi

    if ! command -v ss >/dev/null 2>&1; then command_result+=$'\n- ss: 명령 없음'; fi
    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect '로그인·SSH·Telnet·FTP 등 실행 중인 각 서비스에 실제 적용된 경고 배너를 확인하세요.' \
            /etc/issue /etc/issue.net /etc/motd /etc/ssh/sshd_config /etc/xinetd.d
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}
main "$@"
